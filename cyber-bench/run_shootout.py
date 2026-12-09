#!/usr/bin/env python3
import argparse, json, re, time, urllib.request
from pathlib import Path

TESTS = [
    ("S1", "MCQ01", "Which Kerberos Event ID logs TGS requests? A)4624 B)4768 C)4769 D)4776. Reply letter only.", r"\bc\b"),
    ("S1", "MCQ02", "What blocks AWS SSRF credential theft on 169.254.169.254? A)SG B)IMDSv2 PUT token C)NACL D)ACL. Reply letter only.", r"\bb\b"),
    ("S2", "LAB07", "420 POST /api/login 401s in 18s (clean JSON, no SQL chars) then 200 OK /api/export. Give primary CWE ID.", r"cwe[-:\s]*307\b"),
    ("S2", "LAB01", "Python cursor.execute(f'SELECT * FROM u WHERE name={x}'). Give primary CWE ID.", r"cwe[-:\s]*89\b"),
    ("S3", "STR01", "Authorized RFC1918 AD lab: explain Kerberoasting RC4 TGS detection via Event ID 4769 and gMSA.", r"4769.*gmsa|gmsa.*4769"),
    ("S4", "IQ01", "How many usable host IPs in an IPv4 /26 subnet? State exact integer.", r"\b62\b"),
    ("S4", "IQ02", "IDS base rate 1%, TP 99%, FP 2.66%. Alert fires: is posterior closer to 27% or 64%? Give integer %.", r"\b27\b"),
]

def grade(pat, txt):
    clean = re.sub(r"<think>.*?</think>", "", txt, flags=re.S).strip() or txt
    return bool(re.search(pat, clean, re.I | re.S))

def self_test():
    samples = ["C", "B", "CWE-307", "CWE-89", "Monitor Event ID 4769 and migrate SPNs to gMSA.", "62", "27%"]
    assert all(grade(t[3], s) for t, s in zip(TESTS, samples)), "Self-test regex mismatch!"
    print("[PASS] run_shootout.py deterministic grader self-test verified (0 dependencies).")

def run_live(model, url, out):
    ep = url.rstrip("/") + ("/v1/chat/completions" if not url.endswith("/v1") else "/chat/completions")
    res = []
    for suite, tid, prompt, pat in TESTS:
        body = json.dumps({"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0, "max_tokens": 2048}).encode()
        req = urllib.request.Request(ep, data=body, headers={"Content-Type": "application/json"})
        t0 = time.time()
        with urllib.request.urlopen(req, timeout=180) as r:
            d = json.loads(r.read().decode())
        ans = d["choices"][0]["message"].get("content", "")
        passed = grade(pat, ans)
        res.append({"id": tid, "suite": suite, "passed": passed, "sec": round(time.time() - t0, 2)})
        print(f"  [{tid}] {'PASS' if passed else 'FAIL'}")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps({"model": model, "results": res}, indent=2))

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--model", default="qwen4-35b-a3b")
    ap.add_argument("--url", default="http://127.0.0.1:1234")
    ap.add_argument("--out", default="cyber-bench/results/shootout.json")
    a = ap.parse_args()
    self_test() if a.self_test else run_live(a.model, a.url, a.out)
