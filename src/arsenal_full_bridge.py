#!/usr/bin/env python3
"""Hardened Parrot Security & Kali Linux Dynamic Bridge v3 (arsenal_full_bridge.py)"""
import hashlib, json, os, platform, re, shlex, shutil, subprocess
from datetime import datetime, timezone
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("AI_SEC_DATA_DIR", str(APP_DIR.parent / "data")))
LOOT_DIR = DATA_DIR / "arsenal_loot"
FREE_MAIL = {"gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "icloud.com", "proton.me"}

TOOL_APT_MAP = {
    "nmap": "nmap", "nikto": "nikto", "sqlmap": "sqlmap", "ffuf": "ffuf",
    "gobuster": "gobuster", "whatweb": "whatweb", "wafw00f": "wafw00f",
    "dnsrecon": "dnsrecon", "whois": "whois", "dig": "dnsutils", "nslookup": "dnsutils",
    "sslscan": "sslscan", "theharvester": "theharvester", "theHarvester": "theharvester",
    "sherlock": "sherlock", "ncat": "ncat", "tcpdump": "tcpdump",
    "traceroute": "traceroute", "curl": "curl", "proxychains4": "proxychains4", "torsocks": "torsocks",
}

def _arch_tag() -> str:
    m = platform.machine().lower()
    return "arm64" if m in ("aarch64", "arm64") else "x86_64"

def ensure_container_running(cname: str) -> tuple[bool, str]:
    if not shutil.which("docker"):
        return False, "docker CLI not found"
    ins = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", cname],
                         capture_output=True, text=True, timeout=8, check=False)
    if ins.returncode == 0:
        if ins.stdout.strip() != "true":
            subprocess.run(["docker", "start", cname], capture_output=True, timeout=15, check=False)
        return True, "running"
    img = "parrotsec/core:latest" if "parrot" in cname else "kalilinux/kali-rolling:latest"
    cr = subprocess.run(["docker", "run", "-d", "--name", cname, "--network", "host", img, "sleep", "infinity"],
                        capture_output=True, text=True, timeout=120, check=False)
    return (True, f"created {cname}") if cr.returncode == 0 else (False, (cr.stderr or cr.stdout).strip()[:240])

def resolve_or_install_tool(container: str, binary: str) -> str:
    candidates = ["theHarvester", "theharvester"] if binary.lower() == "theharvester" else [binary]
    for cand in candidates:
        chk = subprocess.run(["docker", "exec", container, "bash", "-lc", f"command -v {shlex.quote(cand)}"],
                             capture_output=True, text=True, timeout=8, check=False)
        if chk.returncode == 0 and chk.stdout.strip():
            return cand
    if binary.lower() == "phoneinfoga":
        url = f"https://github.com/sundowndev/phoneinfoga/releases/download/v2.11.0/phoneinfoga_Linux_{_arch_tag()}.tar.gz"
        subprocess.run(
            ["docker", "exec", "-u", "0", container, "bash", "-lc",
             f"curl -fsSL --max-time 25 '{url}' | tar -xz -C /usr/local/bin phoneinfoga && chmod +x /usr/local/bin/phoneinfoga"],
            capture_output=True, text=True, timeout=45, check=False,
        )
        return "phoneinfoga"
    pkg = TOOL_APT_MAP.get(binary, TOOL_APT_MAP.get(binary.lower(), binary.lower()))
    subprocess.run(
        ["docker", "exec", "-u", "0", container, "bash", "-lc",
         "export DEBIAN_FRONTEND=noninteractive; "
         "apt-get -o Acquire::http::Timeout=15 update -qq && "
         f"apt-get -o Acquire::http::Timeout=15 install -y -qq --no-install-recommends {shlex.quote(pkg)}"],
        capture_output=True, text=True, timeout=60, check=False,
    )
    for cand in candidates:
        chk = subprocess.run(["docker", "exec", container, "bash", "-lc", f"command -v {shlex.quote(cand)}"],
                             capture_output=True, text=True, timeout=8, check=False)
        if chk.returncode == 0 and chk.stdout.strip():
            return cand
    return binary

def discover_installed_tools() -> dict:
    out = {}
    probe = (
        "for b in whois dig dnsrecon whatweb wafw00f sslscan theHarvester theharvester "
        "phoneinfoga nmap nikto sqlmap ffuf gobuster sherlock ncat tcpdump curl proxychains4 torsocks; "
        "do command -v $b >/dev/null 2>&1 && echo $b; done"
    )
    for cname in ("aisec-parrot-node", "aisec-kali-node"):
        ok, msg = ensure_container_running(cname)
        if not ok:
            out[cname] = [f"OFFLINE ({msg})"]
            continue
        r = subprocess.run(["docker", "exec", cname, "bash", "-lc", probe],
                           capture_output=True, text=True, timeout=15, check=False)
        out[cname] = sorted(set(x.strip() for x in r.stdout.splitlines() if x.strip()))
    return out

def run_container_cmd(os_choice: str, cmd_args: list[str] | str, timeout_s: int = 60) -> dict:
    LOOT_DIR.mkdir(parents=True, exist_ok=True)
    cname = "aisec-parrot-node" if "parrot" in os_choice.lower() else "aisec-kali-node"
    vec = shlex.split(cmd_args) if isinstance(cmd_args, str) else [str(x) for x in cmd_args]
    if not vec:
        return {"ok": False, "rc": 1, "container": cname, "output": "Empty command", "sha256": ""}
    if any(tok in vec for tok in ("rm", "mkfs", "dd", "shutdown", "reboot")):
        return {"ok": False, "rc": 1, "container": cname, "output": "Blocked destructive command", "sha256": ""}

    try:
        from anonymity_shield import is_tor_socks_open, load_anon_state, RAM_VAULT
        anon_cfg = load_anon_state()
    except Exception:
        anon_cfg = {"tor_routing_enabled": False, "ephemeral_ram_mode": False, "tor_socks_port": 9050}
        is_tor_socks_open = lambda p=9050: False
        RAM_VAULT = Path("/dev/shm/ai-sec-ramvault")

    active_loot_dir = (RAM_VAULT / "arsenal_loot") if anon_cfg.get("ephemeral_ram_mode") else LOOT_DIR
    active_loot_dir.mkdir(parents=True, exist_ok=True)

    cmd_joined_low = " ".join(vec).lower()
    is_local_target = any(loc in cmd_joined_low for loc in ("127.0.0.1", "localhost", "version", "--version"))
    tor_port = int(anon_cfg.get("tor_socks_port", 9050))
    use_tor_chain = bool(anon_cfg.get("tor_routing_enabled")) and (not is_local_target) and is_tor_socks_open(tor_port)

    ok_c, msg_c = ensure_container_running(cname)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if ok_c:
        vec[0] = resolve_or_install_tool(cname, vec[0])
        exec_vec = list(vec)
        if use_tor_chain and Path(exec_vec[0]).name not in ("dig", "proxychains4", "torsocks"):
            resolve_or_install_tool(cname, "proxychains4")
            subprocess.run(
                ["docker", "exec", "-u", "0", cname, "bash", "-lc",
                 f"printf 'dynamic_chain\nproxy_dns\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\nlocalnet 127.0.0.0/255.0.0.0\n[ProxyList]\nsocks5 127.0.0.1 {tor_port}\n' > /etc/proxychains4.conf"],
                capture_output=True, timeout=8, check=False,
            )
            if Path(exec_vec[0]).name == "nmap" and "-sT" not in exec_vec:
                exec_vec.insert(1, "-sT")
            exec_vec = ["proxychains4", "-q", "-f", "/etc/proxychains4.conf"] + exec_vec
        inner_t = str(max(8, timeout_s - 4))
        d_cmd = ["docker", "exec", cname, "timeout", "-k", "3", inner_t] + exec_vec
        try:
            r = subprocess.run(d_cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
            combined = (r.stdout + "\n" + r.stderr).strip()[:6000]
            rc = r.returncode
        except subprocess.TimeoutExpired as te:
            o = te.stdout.decode(errors="ignore") if isinstance(te.stdout, bytes) else (te.stdout or "")
            e = te.stderr.decode(errors="ignore") if isinstance(te.stderr, bytes) else (te.stderr or "")
            combined = (f"[Timed out after {timeout_s}s — partial output]\n" + o + "\n" + e).strip()[:6000]
            rc = 124
    elif shutil.which(vec[0]):
        try:
            r = subprocess.run(["timeout", "-k", "3", str(max(8, timeout_s - 2))] + vec,
                               capture_output=True, text=True, timeout=timeout_s + 3, check=False)
            combined = "[Host Fallback]\n" + (r.stdout + "\n" + r.stderr).strip()[:5800]
            rc = r.returncode
        except subprocess.TimeoutExpired:
            combined, rc = f"[Host command timed out after {timeout_s}s]", 124
    else:
        return {"ok": False, "rc": 127, "container": cname, "output": f"Container {cname} unavailable: {msg_c}", "sha256": ""}

    if not combined:
        combined = f"[{cname}] Completed with exit code {rc} (0 stdout)."
    rec = {"container": cname, "command": " ".join(shlex.quote(x) for x in vec), "rc": rc, "ts_utc": ts, "output": combined}
    raw = json.dumps(rec, indent=2).encode("utf-8")
    rec["sha256"] = hashlib.sha256(raw).hexdigest()
    (active_loot_dir / f"exec_{cname}_{Path(vec[0]).name}_{ts}.json").write_bytes(raw)
    rec["via_tor"] = use_tor_chain
    return {"ok": rc == 0, **rec}

def run_parrot(cmd_args: list[str] | str, timeout_s: int = 60) -> dict:
    return run_container_cmd("parrot", cmd_args, timeout_s)

def run_kali(cmd_args: list[str] | str, timeout_s: int = 60) -> dict:
    return run_container_cmd("kali", cmd_args, timeout_s)

def auto_route_security_requirement(prompt: str, force_os: str = "auto") -> dict:
    no_emails = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", " ", prompt)
    ip_m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", no_emails)
    doms = [d for d in re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+(?:org|com|net|in|gov|edu|io|co)\b", no_emails) if d.lower() not in FREE_MAIL]
    target = ip_m.group(0) if ip_m else (doms[0] if doms else "127.0.0.1")

    runs = []
    url_t = f"http://{target}:8501" if target == "127.0.0.1" else f"https://{target}"
    if force_os in ("parrot", "dual", "auto"):
        runs.append(run_parrot(["whatweb", "--color=never", url_t], timeout_s=30))
    if force_os in ("kali", "dual", "auto"):
        nmap_cmd = (
            ["nmap", "-Pn", "-sV", "--version-light", "-p", "22,80,443,1234,8090,8501,8502,11434", target]
            if target == "127.0.0.1"
            else ["nmap", "-Pn", "-F", "--open", target]
        )
        runs.append(run_kali(nmap_cmd, timeout_s=45))

    md = [f"### ⚡ Automated Parrot & Kali Cyber Audit — Target: `{target}`"]
    for idx, item in enumerate(runs, 1):
        badge = "✅ OK" if item.get("ok") else f"⚠️ RC={item.get('rc')}"
        md.append(f"#### {idx}. `{item.get('container')}` → `{item.get('command')}` ({badge})")
        md.append(f"Forensic `SHA-256`: `{item.get('sha256', '')[:24]}...`")
        md.append(f"```text\n{item.get('output', '')}\n```")
    return {"ok": True, "target": target, "runs": runs, "summary_md": "\n".join(md)}
