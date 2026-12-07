#!/usr/bin/env python3
"""
Hardware Inspector & Local LLM Readiness Binder (model_pull_hub.py)
Open-Source Portable Edition — Supports Ollama (:11434), LM Studio (:1234), and llama.cpp (:8080).
"""
import json, os, platform, shutil, subprocess
from pathlib import Path
import requests

H = Path.home()

def spark_hw_summary() -> dict:
    """Returns cross-platform system RAM, CPU architecture, and GPU summary."""
    total_gib, avail_gib = 16.0, 8.0
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        raw = meminfo.read_text(encoding="utf-8", errors="ignore")
        mt = re.search(r"MemTotal:\s+(\d+)\s+kB", raw) if "re" in globals() else None
        for ln in raw.splitlines():
            if ln.startswith("MemTotal:"):
                total_gib = round(int(ln.split()[1]) / (1024 * 1024), 1)
            elif ln.startswith("MemAvailable:"):
                avail_gib = round(int(ln.split()[1]) / (1024 * 1024), 1)

    gpu_name = platform.machine()
    if shutil.which("nvidia-smi"):
        try:
            r = subprocess.run(
                ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
                capture_output=True, text=True, timeout=3, check=False,
            )
            if r.returncode == 0 and r.stdout.strip():
                gpu_name = r.stdout.splitlines()[0].strip()
        except Exception:
            pass

    return {
        "total_ram_gib": total_gib,
        "avail_ram_gib": avail_gib,
        "arch": platform.machine(),
        "gpu": gpu_name,
    }

def ensure_dropdown_model_ready(model_identifier: str, context_length: int = 32768) -> str:
    """Ensures the selected model is active in LM Studio (:1234) or Ollama (:11434)."""
    clean = model_identifier.split(" [")[0].strip()

    # Check already loaded models across standard OpenAI-compatible local servers
    for ep in ("http://127.0.0.1:1234/v1", "http://127.0.0.1:11434/v1", "http://127.0.0.1:8080/v1"):
        try:
            r = requests.get(f"{ep}/models", timeout=0.35)
            if r.ok:
                ids = [m.get("id", "") for m in r.json().get("data", []) if m.get("id")]
                if clean in ids:
                    return clean
        except Exception:
            continue

    # Try LM Studio CLI if installed
    lms_bin = H / ".lmstudio/bin/lms"
    if lms_bin.exists():
        subprocess.run([str(lms_bin), "server", "start"], capture_output=True, timeout=8, check=False)
        subprocess.run(
            [str(lms_bin), "load", clean, "--identifier", clean, "--gpu", "max", "--context-length", str(context_length), "-y"],
            capture_output=True, timeout=30, check=False,
        )
        return clean

    # Try Ollama CLI if installed
    if shutil.which("ollama"):
        subprocess.run(["ollama", "pull", clean], capture_output=True, timeout=30, check=False)
    return clean
