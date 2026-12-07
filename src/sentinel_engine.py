#!/usr/bin/env python3
"""
Silent Sentinel Integrity Watchdog & Active Perimeter Defense (sentinel_engine.py)
- SHA-256 Golden Baseline file-integrity verification & drift self-healing
- Local listening port & suspicious connection sweep
- Optional active containment helper (UFW / audit trace via Parrot & Kali)
"""
import argparse, hashlib, json, os, re, shutil, socket, subprocess
from datetime import datetime, timezone
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("AI_SEC_DATA_DIR", str(APP_DIR.parent / "data")))
BASELINE_FILE = DATA_DIR / "sentinel_baseline.json"
STATE_FILE = DATA_DIR / "sentinel_status.json"

WATCHED_FILES = [
    "security_app.py",
    "extensions_hub.py",
    "osint_geo_bridge.py",
    "osint_pdf_builder.py",
    "arsenal_full_bridge.py",
    "anonymity_shield.py",
    "sentinel_engine.py",
    "auto_script_studio.py",
]

def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def reset_golden_baseline() -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    hashes = {}
    backups_dir = DATA_DIR / "golden_backups"
    backups_dir.mkdir(parents=True, exist_ok=True)
    for fn in WATCHED_FILES:
        fp = APP_DIR / fn
        if fp.exists():
            hashes[fn] = _sha256_file(fp)
            (backups_dir / fn).write_bytes(fp.read_bytes())
    payload = {
        "locked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": hashes,
    }
    BASELINE_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"[OK] Golden baseline locked for {len(hashes)} files")
    return payload

def get_sentinel_status() -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not BASELINE_FILE.exists():
        reset_golden_baseline()
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    default_st = {
        "active": True,
        "last_sweep_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "incidents": [],
        "pilferage": [],
        "healed": [],
        "vulns_fixed": [],
        "blocked_ips": [],
    }
    STATE_FILE.write_text(json.dumps(default_st, indent=2), encoding="utf-8")
    return default_st

def run_sentinel_sweep(auto_counter: bool = True) -> dict:
    st_data = get_sentinel_status()
    if not BASELINE_FILE.exists():
        reset_golden_baseline()
    base = json.loads(BASELINE_FILE.read_text(encoding="utf-8")).get("files", {})
    backups_dir = DATA_DIR / "golden_backups"

    drift_events = []
    for fn, expected_sha in base.items():
        fp = APP_DIR / fn
        if not fp.exists() or _sha256_file(fp) != expected_sha:
            bkp = backups_dir / fn
            if auto_counter and bkp.exists():
                fp.write_bytes(bkp.read_bytes())
                msg = f"Restored tampered/drifted module: {fn}"
                drift_events.append(msg)
                st_data.setdefault("healed", []).append({"ts": datetime.now(timezone.utc).isoformat(), "action": msg})
            else:
                drift_events.append(f"Integrity drift detected on {fn}")

    # Inspect listening TCP sockets via `ss -tuln` if available
    listening_ports = []
    if shutil.which("ss"):
        r = subprocess.run(["ss", "-tuln"], capture_output=True, text=True, timeout=5, check=False)
        listening_ports = [ln.strip() for ln in r.stdout.splitlines()[1:25] if ln.strip()]

    st_data["active"] = True
    st_data["last_sweep_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    st_data["listening_sample"] = listening_ports[:12]
    st_data["recent_drift"] = drift_events
    STATE_FILE.write_text(json.dumps(st_data, indent=2), encoding="utf-8")
    return st_data

def trigger_manual_countermeasure(target_ip: str, reason: str = "Manual operator containment") -> dict:
    ip_clean = target_ip.strip()
    if not re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", ip_clean) or ip_clean.startswith(("127.", "0.")):
        return {"ok": False, "error": "Provide a valid external IPv4 address (loopback cannot be blocked)."}

    st_data = get_sentinel_status()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ufw_note = "Logged for containment (run `sudo ufw deny from <IP>` to enforce kernel drop)"
    if shutil.which("ufw") and os.geteuid() == 0:
        r = subprocess.run(["ufw", "insert", "1", "deny", "from", ip_clean, "to", "any"], capture_output=True, text=True, check=False)
        if r.returncode == 0:
            ufw_note = f"UFW rule inserted: deny from {ip_clean}"

    whois_summary = ""
    try:
        from arsenal_full_bridge import run_parrot
        w_r = run_parrot(["whois", ip_clean], timeout_s=20)
        whois_summary = (w_r.get("output") or "")[:1200]
    except Exception:
        pass

    record = {"ip": ip_clean, "ts_utc": ts, "reason": reason, "containment": ufw_note, "attribution_excerpt": whois_summary}
    if ip_clean not in st_data.get("blocked_ips", []):
        st_data.setdefault("blocked_ips", []).append(ip_clean)
    st_data.setdefault("incidents", []).append(record)
    STATE_FILE.write_text(json.dumps(st_data, indent=2), encoding="utf-8")
    return {"ok": True, **record}

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Silent Sentinel Integrity Watchdog")
    ap.add_argument("--reset-baseline", action="store_true", help="Lock current src/*.py SHA-256 hashes as golden baseline")
    ap.add_argument("--sweep", action="store_true", help="Run an immediate integrity & port sweep")
    args = ap.parse_args()
    if args.reset_baseline:
        reset_golden_baseline()
    elif args.sweep:
        print(json.dumps(run_sentinel_sweep(), indent=2))
    else:
        print(json.dumps(get_sentinel_status(), indent=2))
