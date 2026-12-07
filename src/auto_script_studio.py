#!/usr/bin/env python3
"""
Autonomous AST-Verified Security Script Studio (auto_script_studio.py)
Generates, syntax-checks, executes, and self-repairs Python security/OSINT automation scripts
using local OpenAI-compatible LLMs (LM Studio :1234, Ollama :11434, llama.cpp :8080).
"""
import ast, os, re, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path
import requests

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("AI_SEC_DATA_DIR", str(APP_DIR.parent / "data")))
STUDIO_WORKSPACES = DATA_DIR / "studio_workspaces"
FENCE = chr(96) * 3

def _discover_live_llm(preferred: str = "") -> tuple[str, str]:
    clean_pref = (preferred or "").split(" [")[0].strip()
    fallback: tuple[str, str] = ("", "")
    for ep in ("http://127.0.0.1:1234/v1", "http://127.0.0.1:11434/v1", "http://127.0.0.1:8080/v1"):
        try:
            r = requests.get(f"{ep}/models", timeout=0.35)
            if r.ok:
                ids = [m.get("id", "") for m in r.json().get("data", []) if m.get("id") and "embed" not in m.get("id", "").lower()]
                if ids:
                    if not fallback[0]:
                        fallback = (ep, ids[0])
                    if clean_pref in ids:
                        return ep, clean_pref
                    for mid in ids:
                        if clean_pref and (clean_pref.lower() in mid.lower() or mid.lower() in clean_pref.lower()):
                            return ep, mid
        except Exception:
            continue
    return fallback

def _extract_python_code(text: str) -> str:
    cleaned = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S).strip()
    if FENCE in cleaned:
        parts = cleaned.split(FENCE)
        for i in range(1, len(parts), 2):
            blk = parts[i].strip()
            lines = blk.splitlines()
            if lines and lines[0].strip().lower() in ("python", "py", "python3"):
                return "\n".join(lines[1:]).strip()
            return blk
    return cleaned

def _ask_llm(ep: str, model_id: str, prompt: str) -> str:
    sys_p = (
        "You are an expert Python 3.12 Cybersecurity & OSINT Automation Engineer. "
        "Output ONLY a complete, standalone, runnable Python 3 script inside a ```python fenced block. "
        "Never use placeholders or `...`."
    )
    payload = {
        "model": model_id,
        "temperature": 0.12,
        "max_tokens": 1600,
        "messages": [
            {"role": "system", "content": sys_p},
            {"role": "user", "content": "/no_think\n" + prompt},
        ],
    }
    r = requests.post(f"{ep}/chat/completions", json=payload, timeout=(10, 480))
    r.raise_for_status()
    return _extract_python_code(r.json()["choices"][0]["message"]["content"])

def generate_and_run_script(project_name: str, spec: str, model_choice: str, execute: bool = True) -> dict:
    ep, mid = _discover_live_llm(model_choice)
    if not ep:
        return {"ok": False, "error": "No running local LLM server detected on :1234 (LM Studio), :11434 (Ollama), or :8080."}

    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", (project_name or "sec-automation")).strip("-") or "workspace"
    ws_dir = STUDIO_WORKSPACES / slug
    ws_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    script_path = ws_dir / f"auto_{slug}_{ts}.py"

    repaired = False
    try:
        code = _ask_llm(ep, mid, spec)
    except Exception as exc:
        return {"ok": False, "error": f"LLM generation error ({ep} / {mid}): {exc}"}

    # AST Check + 1 automatic self-repair pass if needed
    try:
        ast.parse(code)
    except SyntaxError as syn_err:
        try:
            repair_q = f"Fix this Python SyntaxError ({syn_err}) and output the complete runnable script:\n```python\n{code}\n```"
            code = _ask_llm(ep, mid, repair_q)
            ast.parse(code)
            repaired = True
        except Exception as exc2:
            return {"ok": False, "error": f"Syntax repair failed: {exc2}", "code": code}

    script_path.write_text(code, encoding="utf-8")
    script_path.chmod(0o755)

    out_stdout, out_stderr, rc = "", "", 0
    if execute:
        env = {**os.environ, "PYTHONPATH": str(APP_DIR)}
        try:
            r = subprocess.run([sys.executable, str(script_path)], cwd=str(ws_dir), env=env,
                               capture_output=True, text=True, timeout=75, check=False)
            out_stdout, out_stderr, rc = r.stdout[:6000], r.stderr[:4000], r.returncode
            if rc != 0 and not repaired:
                fix_rt = (
                    f"My script exited with code {rc} and stderr:\n```\n{out_stderr[-2000:]}\n```\n"
                    f"Original script:\n```python\n{code}\n```\nFix the runtime bug and return the full Python script."
                )
                code2 = _ask_llm(ep, mid, fix_rt)
                ast.parse(code2)
                script_path.write_text(code2, encoding="utf-8")
                code = code2
                repaired = True
                r2 = subprocess.run([sys.executable, str(script_path)], cwd=str(ws_dir), env=env,
                                    capture_output=True, text=True, timeout=75, check=False)
                out_stdout, out_stderr, rc = r2.stdout[:6000], r2.stderr[:4000], r2.returncode
        except subprocess.TimeoutExpired:
            out_stderr, rc = "[Execution timed out after 75s]", 124

    return {
        "ok": True,
        "script_path": str(script_path),
        "model_used": f"{mid} @ {ep}",
        "repaired": repaired,
        "code": code,
        "returncode": rc,
        "exec_stdout": out_stdout,
        "exec_stderr": out_stderr,
    }
