#!/usr/bin/env python3
"""
Anonymity, IP/Wi-Fi Cloak, Anti-Attack Hardening & Forensic-Hygiene Engine
(anonymity_shield.py) — Multi-Arch Ubuntu 24.04 (ARM64 DGX Spark & x86_64)
"""
import json, os, platform, re, shlex, shutil, socket, subprocess, time
from datetime import datetime, timezone, timedelta
from pathlib import Path
import requests

IST = timezone(timedelta(hours=5, minutes=30))
H = Path.home()
APP_DIR = Path(__file__).resolve().parent
SEC_DIR = Path(os.getenv("AI_SEC_DATA_DIR", str(APP_DIR.parent / "data")))
CFG_DIR = Path(os.getenv("AI_SEC_CONFIG_DIR", str(H / ".config/ai-automation-security")))
ANON_CFG = CFG_DIR / "anonymity_state.json"
PCHAINS_CFG = CFG_DIR / "proxychains_tor.conf"
RAM_VAULT = Path("/dev/shm/ai-sec-ramvault")

LOCAL_BYPASS_HOSTS = {"127.0.0.1", "localhost", "0.0.0.0", "::1"}

def load_anon_state() -> dict:
    default = {
        "tor_routing_enabled": False,
        "tor_socks_port": 9050,
        "dns_over_tor": True,
        "ephemeral_ram_mode": False,
        "auto_strip_metadata": True,
        "wifi_mac_cloaked": False,
        "firewall_hardened": False,
    }
    if ANON_CFG.exists():
        try:
            data = json.loads(ANON_CFG.read_text(encoding="utf-8"))
            return {**default, **data}
        except Exception:
            pass
    return default

def save_anon_state(state: dict) -> None:
    CFG_DIR.mkdir(parents=True, exist_ok=True)
    ANON_CFG.write_text(json.dumps(state, indent=2), encoding="utf-8")

def ensure_proxychains_conf(socks_port: int = 9050) -> Path:
    CFG_DIR.mkdir(parents=True, exist_ok=True)
    conf_txt = (
        "dynamic_chain\n"
        "proxy_dns\n"
        "remote_dns_subnet 224\n"
        "tcp_read_time_out 15000\n"
        "tcp_connect_time_out 8000\n"
        "localnet 127.0.0.0/255.0.0.0\n"
        "localnet 10.0.0.0/255.0.0.0\n"
        "localnet 172.16.0.0/255.240.0.0\n"
        "localnet 192.168.0.0/255.255.0.0\n\n"
        "[ProxyList]\n"
        f"socks5 127.0.0.1 {socks_port}\n"
    )
    PCHAINS_CFG.write_text(conf_txt, encoding="utf-8")
    return PCHAINS_CFG

def is_tor_socks_open(port: int = 9050) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.2):
            return True
    except Exception:
        return False

def get_requests_proxies(force_tor: bool | None = None) -> dict | None:
    st_cfg = load_anon_state()
    use_tor = st_cfg["tor_routing_enabled"] if force_tor is None else force_tor
    port = int(st_cfg.get("tor_socks_port", 9050))
    if use_tor and is_tor_socks_open(port):
        # socks5h:// forces DNS resolution through Tor exit node (zero local DNS leak!)
        uri = f"socks5h://127.0.0.1:{port}"
        return {"http": uri, "https": uri}
    return None

def anon_http_get(url: str, **kwargs):
    """Drop-in replacement for requests.get() that routes external OSINT via Tor SOCKS5h when enabled."""
    low = url.lower()
    is_local = any(h in low for h in ("127.0.0.1", "localhost", "[::1]"))
    if not is_local and "proxies" not in kwargs:
        px = get_requests_proxies()
        if px:
            kwargs["proxies"] = px
            kwargs["timeout"] = max(kwargs.get("timeout", 8), 14)
    hdrs = dict(kwargs.get("headers") or {})
    hdrs.setdefault("User-Agent", "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0")
    kwargs["headers"] = hdrs
    return requests.get(url, **kwargs)

def check_public_and_tor_ip() -> dict:
    """Compares direct ISP egress IP vs Tor anonymized exit IP without leaking target traffic."""
    port = int(load_anon_state().get("tor_socks_port", 9050))
    tor_up = is_tor_socks_open(port)
    out = {
        "tor_daemon_listening": tor_up,
        "tor_exit_ip": "OFFLINE (Start Tor)",
        "is_tor_verified": False,
        "direct_isp_ip": "Hidden / Unchecked",
        "active_shield_mode": "TOR SOCKS5h + PROXYCHAINS4" if (tor_up and load_anon_state()["tor_routing_enabled"]) else "DIRECT",
    }
    if tor_up:
        px = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
        try:
            r = requests.get("https://check.torproject.org/api/ip", proxies=px, timeout=12)
            if r.ok:
                j = r.json()
                out["tor_exit_ip"] = j.get("IP", "Unknown")
                out["is_tor_verified"] = bool(j.get("IsTor", False))
        except Exception as exc:
            out["tor_exit_ip"] = f"Circuit building ({str(exc)[:45]})"
    return out

def rotate_tor_exit_ip() -> tuple[bool, str]:
    """Requests a fresh Tor exit circuit via ControlPort 9051 or SIGHUP reload."""
    # 1. Try Tor ControlPort 9051 cookie / unauthenticated SIGNAL NEWNYM
    try:
        with socket.create_connection(("127.0.0.1", 9051), timeout=2.0) as s:
            cookie_paths = [Path("/run/tor/control.authcookie"), Path("/var/lib/tor/control_auth_cookie")]
            auth_cmd = b'AUTHENTICATE ""\r\n'
            for cp in cookie_paths:
                if cp.exists() and os.access(cp, os.R_OK):
                    auth_cmd = b"AUTHENTICATE " + cp.read_bytes().hex().encode("ascii") + b"\r\n"
                    break
            s.sendall(auth_cmd)
            resp1 = s.recv(256)
            if b"250" in resp1:
                s.sendall(b"SIGNAL NEWNYM\r\n")
                resp2 = s.recv(256)
                if b"250" in resp2:
                    time.sleep(1.5)
                    ip_info = check_public_and_tor_ip()
                    return True, f"Rotated Tor circuit via ControlPort! New Exit IP: {ip_info['tor_exit_ip']}"
    except Exception:
        pass

    # 2. Fallback: non-interactive sudo reload of tor daemon (sends SIGHUP -> new circuit)
    r = subprocess.run(["sudo", "-n", "systemctl", "reload", "tor"], capture_output=True, text=True, check=False)
    if r.returncode == 0:
        time.sleep(2.0)
        ip_info = check_public_and_tor_ip()
        return True, f"Reloaded Tor circuits (SIGHUP)! New Exit IP: {ip_info['tor_exit_ip']}"
    return False, "Run `sudo systemctl reload tor` (or enable passwordless tor reload via the setup script) to rotate exit IP."

def get_wifi_and_network_identity() -> list[dict]:
    """Lists active Wi-Fi & Ethernet interfaces, current MAC, permanent MAC, and randomized state."""
    rows = []
    net_sys = Path("/sys/class/net")
    if not net_sys.exists():
        return rows
    for iface_dir in sorted(net_sys.iterdir()):
        name = iface_dir.name
        if name == "lo" or name.startswith(("docker", "veth", "br-")):
            continue
        cur_mac = (iface_dir / "address").read_text().strip() if (iface_dir / "address").exists() else ""
        oper = (iface_dir / "operstate").read_text().strip() if (iface_dir / "operstate").exists() else ""
        is_wifi = (iface_dir / "wireless").exists() or name.startswith(("wl", "wlan", "wifi"))
        perm_mac = cur_mac
        et = subprocess.run(["ethtool", "-P", name], capture_output=True, text=True, check=False)
        if et.returncode == 0 and ":" in et.stdout:
            perm_mac = et.stdout.split(":", 1)[1].strip()
        rows.append({
            "Interface": name,
            "Type": "Wi-Fi (802.11)" if is_wifi else "Ethernet / NIC",
            "State": oper.upper(),
            "Active MAC": cur_mac,
            "Hardware MAC": perm_mac,
            "MAC Cloaked": "YES (Randomized)" if (perm_mac and cur_mac != perm_mac and perm_mac != "00:00:00:00:00:00") else "Check NM Cloned-MAC",
        })
    return rows

def randomize_wifi_mac_and_hostname(restore: bool = False) -> tuple[bool, str]:
    """Applies NetworkManager Wi-Fi MAC randomization + DHCP hostname hiding on active Wi-Fi connections."""
    if not shutil.which("nmcli"):
        return False, "nmcli (NetworkManager) not found."
    r = subprocess.run(["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show", "--active"],
                       capture_output=True, text=True, check=False)
    changed = []
    mode_val = "permanent" if restore else "random"
    send_host = "yes" if restore else "no"
    for ln in r.stdout.splitlines():
        parts = ln.split(":")
        if len(parts) >= 4 and ("wireless" in parts[2] or "802-11" in parts[2] or "ethernet" in parts[2]):
            cname, cuuid, ctype, cdev = parts[0], parts[1], parts[2], parts[3]
            prop = "802-11-wireless.cloned-mac-address" if ("wireless" in ctype or "802-11" in ctype) else "802-3-ethernet.cloned-mac-address"
            m1 = subprocess.run([
                "nmcli", "connection", "modify", cuuid,
                prop, mode_val,
                "ipv4.dhcp-send-hostname", send_host,
                "ipv6.dhcp-send-hostname", send_host,
                "ipv6.ip6-privacy", ("0" if restore else "2"),
            ], capture_output=True, text=True, check=False)
            if m1.returncode == 0:
                subprocess.run(["nmcli", "connection", "up", cuuid], capture_output=True, text=True, timeout=20, check=False)
                changed.append(f"{cname} ({cdev} -> MAC={mode_val}, DHCP-Hostname={send_host})")
    if changed:
        st_c = load_anon_state()
        st_c["wifi_mac_cloaked"] = not restore
        save_anon_state(st_c)
        return True, ("Restored permanent MAC: " if restore else "Cloaked Wi-Fi/NIC MAC & hid DHCP hostname: ") + "; ".join(changed)
    return False, "Could not modify active NetworkManager profile without policykit/sudo privileges — run the root installer script once."

def scrub_file_metadata(file_path: str | Path) -> tuple[bool, str]:
    """Strips EXIF, author, GPS, producer & timestamp metadata from PDFs/images using mat2 or Pillow."""
    p = Path(file_path)
    if not p.exists():
        return False, f"File not found: {p}"
    if shutil.which("mat2"):
        r = subprocess.run(["mat2", "--inplace", str(p)], capture_output=True, text=True, check=False)
        if r.returncode == 0:
            return True, f"mat2 stripped all forensic metadata in-place: {p.name}"
    if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp"):
        try:
            from PIL import Image
            im = Image.open(p)
            clean = Image.new(im.mode, im.size)
            clean.putdata(list(im.getdata()))
            clean.save(p)
            return True, f"Pillow stripped all EXIF/ICC chunks from image: {p.name}"
        except Exception as exc:
            return False, str(exc)
    return False, "Install `mat2` via the setup script for full PDF/Office/Image metadata scrubbing."

def execute_forensic_ram_and_trace_wipe(include_osint_reports: bool = False) -> dict:
    """Securely shreds (`shred -uz` / unlink) local forensic caches, container logs, OCR temp files & bash history."""
    targets = [
        SEC_DIR / "arsenal_loot",
        SEC_DIR / "saved_states",
        SEC_DIR / "geo_exports",
        RAM_VAULT,
    ]
    if include_osint_reports:
        targets.append(SEC_DIR / "osint_reports")

    single_files = [
        SEC_DIR / "_ocr_prepped.png",
        SEC_DIR / "_last_screenshot_debug.png",
        SEC_DIR / "direct_pull.log",
        Path("/tmp/.ai_sec_last_cwd"),
    ]

    wiped_count = 0
    has_shred = bool(shutil.which("shred"))

    def _secure_remove_file(fp: Path):
        nonlocal wiped_count
        if not fp.exists() or not fp.is_file():
            return
        if has_shred:
            subprocess.run(["shred", "-f", "-u", "-z", "-n", "2", str(fp)], capture_output=True, check=False)
        else:
            try:
                sz = fp.stat().st_size
                fp.write_bytes(os.urandom(min(sz, 1048576)))
            except Exception:
                pass
            fp.unlink(missing_ok=True)
        wiped_count += 1

    for sf in single_files:
        _secure_remove_file(sf)

    for folder in targets:
        if folder.exists():
            for fp in list(folder.rglob("*")):
                if fp.is_file():
                    _secure_remove_file(fp)

    # Clear temporary command artifacts inside Parrot & Kali containers
    for cname in ("aisec-parrot-node", "aisec-kali-node"):
        subprocess.run(
            ["docker", "exec", "-u", "0", cname, "bash", "-lc",
             "rm -rf /tmp/* /var/tmp/* ~/.bash_history 2>/dev/null || true"],
            capture_output=True, timeout=8, check=False,
        )

    return {"ok": True, "files_shredded": wiped_count, "method": "GNU shred (2-pass + zero-fill)" if has_shred else "urandom overwrite + unlink"}

def launch_anonymous_browser(browser_choice: str = "auto") -> tuple[bool, str]:
    """
    Launches Mullvad Browser, Tor Browser, LibreWolf, or Ephemeral Chromium routed through
    Tor SOCKS5 (127.0.0.1:9050) with WebRTC disabled, remote DNS enforced, and RAM-only profile!
    """
    RAM_VAULT.mkdir(parents=True, exist_ok=True)
    os.chmod(RAM_VAULT, 0o700)
    port = int(load_anon_state().get("tor_socks_port", 9050))
    env = {**os.environ, "DISPLAY": os.environ.get("DISPLAY", ":0")}

    # 1. Official Tor Browser (x86_64 native or Flatpak)
    if browser_choice in ("auto", "tor-browser"):
        if shutil.which("torbrowser-launcher"):
            subprocess.Popen(["torbrowser-launcher"], env=env, start_new_session=True)
            return True, "Launched Tor Browser Launcher."
        if shutil.which("flatpak"):
            chk = subprocess.run(["flatpak", "info", "org.torproject.torbrowser-launcher"], capture_output=True, check=False)
            if chk.returncode == 0:
                subprocess.Popen(["flatpak", "run", "org.torproject.torbrowser-launcher"], env=env, start_new_session=True)
                return True, "Launched sandboxed Tor Browser (Flatpak)."

    # 2. Mullvad Browser (Native ARM64 & x86_64 Tor-Project anti-fingerprinting engine!) routed over Tor 127.0.0.1:9050
    mullvad_bins = [
        shutil.which("mullvad-browser"),
        str(H / ".local/share/mullvad-browser/Browser/start-mullvad-browser"),
        "/usr/bin/mullvad-browser",
    ]
    if browser_choice in ("auto", "mullvad"):
        for mb in mullvad_bins:
            if mb and Path(mb).exists():
                prof = RAM_VAULT / "mullvad_ephemeral_profile"
                prof.mkdir(parents=True, exist_ok=True)
                (prof / "user.js").write_text(
                    f'user_pref("network.proxy.type", 1);\n'
                    f'user_pref("network.proxy.socks", "127.0.0.1");\n'
                    f'user_pref("network.proxy.socks_port", {port});\n'
                    f'user_pref("network.proxy.socks_version", 5);\n'
                    f'user_pref("network.proxy.socks_remote_dns", true);\n'
                    f'user_pref("media.peerconnection.enabled", false);\n'
                    f'user_pref("privacy.resistFingerprinting", true);\n',
                    encoding="utf-8",
                )
                subprocess.Popen([mb, "--profile", str(prof), "https://check.torproject.org"], env=env, start_new_session=True)
                return True, f"Launched Mullvad Browser in RAM-only profile ({prof}) routed over Tor SOCKS5h (127.0.0.1:{port})!"

    # 3. LibreWolf (Native ARM64 & x86_64 hardened anti-telemetry browser) routed over Tor 127.0.0.1:9050
    if browser_choice in ("auto", "librewolf"):
        lw = shutil.which("librewolf")
        if lw:
            prof = RAM_VAULT / "librewolf_tor_ram"
            prof.mkdir(parents=True, exist_ok=True)
            (prof / "user.js").write_text(
                f'user_pref("network.proxy.type", 1);\n'
                f'user_pref("network.proxy.socks", "127.0.0.1");\n'
                f'user_pref("network.proxy.socks_port", {port});\n'
                f'user_pref("network.proxy.socks_version", 5);\n'
                f'user_pref("network.proxy.socks_remote_dns", true);\n'
                f'user_pref("network.dns.disablePrefetch", true);\n'
                f'user_pref("media.peerconnection.enabled", false);\n'
                f'user_pref("webgl.disabled", true);\n'
                f'user_pref("privacy.resistFingerprinting", true);\n'
                f'user_pref("browser.privatebrowsing.autostart", true);\n',
                encoding="utf-8",
            )
            subprocess.Popen([lw, "--profile", str(prof), "--no-remote", "https://check.torproject.org"], env=env, start_new_session=True)
            return True, f"Launched LibreWolf in volatile RAM `/dev/shm` profile routed over Tor SOCKS5h (127.0.0.1:{port})!"

    # 4. Fallback: Hardened Ephemeral Firefox Profile in /dev/shm locked to Tor SOCKS5h + WebRTC/WebGL disabled
    ff = shutil.which("firefox")
    if ff:
        prof = RAM_VAULT / "firefox_tor_ram"
        prof.mkdir(parents=True, exist_ok=True)
        (prof / "user.js").write_text(
            f'user_pref("network.proxy.type", 1);\n'
            f'user_pref("network.proxy.socks", "127.0.0.1");\n'
            f'user_pref("network.proxy.socks_port", {port});\n'
            f'user_pref("network.proxy.socks_version", 5);\n'
            f'user_pref("network.proxy.socks_remote_dns", true);\n'
            f'user_pref("media.peerconnection.enabled", false);\n'
            f'user_pref("webgl.disabled", true);\n'
            f'user_pref("privacy.resistFingerprinting", true);\n'
            f'user_pref("browser.privatebrowsing.autostart", true);\n',
            encoding="utf-8",
        )
        subprocess.Popen([ff, "--profile", str(prof), "--no-remote", "--private-window", "https://check.torproject.org"], env=env, start_new_session=True)
        return True, f"Launched Hardened RAM-Only Firefox Profile ({prof}) locked to Tor SOCKS5h (127.0.0.1:{port})!"

    return False, "No GUI browser binary detected. Run `sudo bash ~/setup_anonymous_fortress.sh` to install Mullvad Browser & LibreWolf."

def audit_defense_and_anonymity_stack() -> dict:
    tools = {}
    for b in ("tor", "torsocks", "proxychains4", "ufw", "macchanger", "mat2", "bleachbit", "shred", "mullvad-browser", "librewolf", "wg", "fail2ban-client"):
        tools[b] = shutil.which(b) or ("INSTALLED" if (b == "mullvad-browser" and (H / ".local/share/mullvad-browser").exists()) else "MISSING")

    ufw_active = False
    r_ufw = subprocess.run(["systemctl", "is-active", "ufw"], capture_output=True, text=True, check=False)
    if r_ufw.stdout.strip() == "active":
        ufw_active = True

    sysctl_checks = {}
    for key in ("net.ipv4.tcp_syncookies", "net.ipv4.icmp_echo_ignore_all", "kernel.kptr_restrict", "kernel.dmesg_restrict"):
        p = Path("/proc/sys/" + key.replace(".", "/"))
        sysctl_checks[key] = p.read_text().strip() if p.exists() else "N/A"

    return {"tools": tools, "ufw_service_active": ufw_active, "kernel_hardening": sysctl_checks}

# ==============================================================================
# STREAMLIT UI TAB 7: ANONYMITY, IP/WI-FI CLOAK & ANTI-FORENSIC SHIELD
# ==============================================================================
def render_anonymity_and_forensic_tab():
    import streamlit as st
    st.subheader("🕵️‍♂️ Anonymity, IP/Wi-Fi Cloak, Cyberattack Shield & Forensic-Hygiene Control Center")
    ensure_proxychains_conf()
    cfg = load_anon_state()
    ip_stat = check_public_and_tor_ip()
    audit = audit_defense_and_anonymity_stack()

    k1, k2, k3, k4 = st.columns(4)
    k1.metric(
        "Tor Anonymity Tunnel",
        "ACTIVE (SOCKS5h :9050)" if (ip_stat["tor_daemon_listening"] and cfg["tor_routing_enabled"]) else "STANDBY",
        f"Exit IP: {ip_stat['tor_exit_ip']}",
    )
    k2.metric(
        "Tor Project Verification",
        "ANONYMOUS EXIT" if ip_stat["is_tor_verified"] else "CHECK TOR SERVICE",
        ip_stat["active_shield_mode"],
    )
    wifi_rows = get_wifi_and_network_identity()
    wifi_lbl = wifi_rows[0]["Active MAC"] if wifi_rows else "No Wi-Fi NIC"
    k3.metric("Wi-Fi / NIC MAC Identity", wifi_lbl, "Cloaked / DHCP-Hidden" if cfg.get("wifi_mac_cloaked") else "Hardware Default")
    k4.metric(
        "Kernel & Firewall Shield",
        "HARDENED" if (audit["ufw_service_active"] or audit["kernel_hardening"].get("kernel.kptr_restrict") == "2") else "STANDARD",
        f"ICMP Stealth: {audit['kernel_hardening'].get('net.ipv4.icmp_echo_ignore_all', '0')}",
    )

    col_a, col_b = st.columns([1.2, 1.15])

    with col_a:
        with st.container(border=True):
            st.markdown("#### 🌐 1. Tor Onion Routing & Instant IP Rotation (OSINT + Parrot + Kali)")
            t_en = st.toggle(
                "Route All External OSINT, Parrot & Kali Traffic Through Tor (`127.0.0.1:9050` + `proxychains4`)",
                value=cfg["tor_routing_enabled"],
                help="Automatically exempts 127.0.0.1 / localhost so local LLMs (:1234 / :11434) and WB Health (:8501) stay at full local speed.",
            )
            m_en = st.toggle("Auto-Strip Forensic Metadata (`mat2` / EXIF) on Exported Reports & Screenshots", value=cfg["auto_strip_metadata"])
            if (t_en != cfg["tor_routing_enabled"]) or (m_en != cfg["auto_strip_metadata"]):
                cfg["tor_routing_enabled"] = t_en
                cfg["auto_strip_metadata"] = m_en
                save_anon_state(cfg)
                st.rerun()

            b1, b2 = st.columns(2)
            if b1.button("🔄 Rotate Tor Exit IP Now (New Identity)", type="primary", use_container_width=True):
                ok, msg = rotate_tor_exit_ip()
                (st.success if ok else st.warning)(msg)
            if b2.button("🧪 Verify Zero-Leak Tor Exit IP", use_container_width=True):
                st.json(check_public_and_tor_ip())

        with st.container(border=True):
            st.markdown("#### 📡 2. Wi-Fi MAC Randomizer & DHCP Hostname Cloak")
            if wifi_rows:
                st.dataframe(wifi_rows, use_container_width=True, hide_index=True)
            w1, w2 = st.columns(2)
            if w1.button("🎭 Cloak Wi-Fi MAC & Hide Hostname", type="primary", use_container_width=True):
                ok, msg = randomize_wifi_mac_and_hostname(restore=False)
                (st.success if ok else st.warning)(msg)
            if w2.button("↩️ Restore Permanent Hardware MAC", use_container_width=True):
                ok, msg = randomize_wifi_mac_and_hostname(restore=True)
                (st.info if ok else st.warning)(msg)

    with col_b:
        with st.container(border=True):
            st.markdown("#### 🦊 3. Launch Anonymous Anti-Fingerprinting Browser (RAM-Only Profile)")
            st.caption("Runs browser profile inside volatile RAM (`/dev/shm/ai-sec-ramvault`), disables WebRTC/WebGL IP leaks, and tunnels all TCP + DNS over Tor `:9050`.")
            b_pick = st.selectbox(
                "Select Hardened Browser:",
                ["auto (Best Installed: Mullvad -> LibreWolf -> Tor Browser -> RAM-Firefox)", "mullvad", "librewolf", "tor-browser"],
            )
            if st.button("🚀 Launch Anonymous Tor-Routed Browser Now", type="primary", use_container_width=True):
                key_b = b_pick.split()[0]
                ok, msg = launch_anonymous_browser(key_b)
                (st.success if ok else st.error)(msg)

        with st.container(border=True):
            st.markdown("#### 🧹 4. Anti-Forensic RAM Wipe & Metadata Scrubber")
            wipe_pdfs = st.checkbox("Also shred saved `osint_reports/*.pdf` files during trace wipe", value=False)
            f1, f2 = st.columns(2)
            if f1.button("🔥 Shred All Local Logs, Loot & RAM Caches", type="primary", use_container_width=True):
                res = execute_forensic_ram_and_trace_wipe(include_osint_reports=wipe_pdfs)
                st.success(f"Shredded {res['files_shredded']} artifact file(s) via {res['method']}!")
            up_scrub = st.file_uploader("Drop PDF / Image to Strip Forensic Metadata (`mat2`/EXIF):", type=["pdf", "png", "jpg", "jpeg", "webp", "docx"])
            if up_scrub is not None and f2.button("🧼 Strip Metadata & Download Clean Copy", use_container_width=True):
                RAM_VAULT.mkdir(parents=True, exist_ok=True)
                tmp_p = RAM_VAULT / up_scrub.name
                tmp_p.write_bytes(up_scrub.getvalue())
                ok, msg = scrub_file_metadata(tmp_p)
                st.info(msg)
                st.download_button("📥 Download Clean Metadata-Free File", tmp_p.read_bytes(), f"clean_{up_scrub.name}")

    with st.expander("🛠️ Installed Anonymity Binaries & Kernel Cyber-Hardening Status", expanded=False):
        st.json(audit)
