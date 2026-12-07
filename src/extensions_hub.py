#!/usr/bin/env python3
"""
AI AUTOMATION Security Extensions v5 (extensions_hub.py):
- Tab 4: Unified AI Chat, Code & Screenshot Debugger (Zero external branding — pure AI AUTOMATION Security!
  Left Sidebar with "+ New Chat", Installed Local LLMs, and Recent Chats;
  Single Unified Center Chatbox Window for normal chatting, pasting wrong code/tracebacks,
  and pasting/attaching error screenshots to find bugs, with inline bottom-left Model Dropdown)
- Tab 5: Inbuilt Stateful Ubuntu Terminal + Python/Bash Scratchpad Runner
- Tab 6: Multi-Hub Model Portal (Hugging Face + LM Studio + Unsloth) with Search Bar +
  Model Family Selector (Qwen, Gemma, Mistral, Kimi / Kiwi, DeepSeek, Nemotron) +
  Format & Nature Selector (GGUF, Uncensored / Abliterated, Vision, Coder, Cybersecurity, Reasoning) +
  1-Click Download -> Auto-Populates Tab 4 Chatbox Dropdown!
"""
import ast, time, base64, io, json, os, re, shutil, subprocess, sys
from datetime import datetime, timezone, timedelta
from pathlib import Path
import requests
import streamlit as st
import streamlit.components.v1 as components
from osint_pdf_builder import build_multipage_pdf

IST = timezone(timedelta(hours=5, minutes=30))
H = Path.home()
APP_DIR = Path(__file__).resolve().parent
SEC_DIR = Path(os.getenv("AI_SEC_DATA_DIR", str(APP_DIR.parent / "data")))
CTRL_DIR = APP_DIR.parent
VAULT_MODELS = Path(os.getenv("AI_SEC_MODELS_DIR", str(H / "ai-vault/models")))
LMS_MODELS = H / ".lmstudio/models"
CFG_BASE = Path(os.getenv("AI_SEC_CONFIG_DIR", str(H / ".config/ai-automation-security")))
REG_FILE = CFG_BASE / "model_registry.json"
SESS_FILE = CFG_BASE / "ai_sec_chat_sessions.json"
DL_LOG = SEC_DIR / "direct_pull.log"
DL_PID = SEC_DIR / "direct_pull.pid"
FENCE = chr(96) * 3

# 1. Model Architecture / Family Selector (including Qwen, Gemma, Mistral, Kimi/Kiwi, DeepSeek, Nemotron)
MODEL_FAMILY_FILTERS = {
    "🌐 All Families (Qwen, Gemma, Mistral, Kimi/Kiwi, DeepSeek, Nemotron)": "",
    "🟣 Qwen (Qwen3 / Qwen3.8 / Qwen3-VL / Qwen-Coder)": "Qwen",
    "💎 Gemma (Gemma-4 / Gemma-3 / Vision & Abliterated)": "gemma",
    "🌪️ Mistral (Mistral-Small / Ministral / Codestral / Pixtral)": "Mistral",
    "🥝 Kimi / Kiwi (Moonshot Kimi-VL / Kimi-K2 / Kimi-Audio / Kiwi)": "Kimi",
    "🐋 DeepSeek (DeepSeek-R1 / DeepSeek-V3 / Coder)": "DeepSeek",
    "🟢 NVIDIA Nemotron (Llama-Nemotron / Nemotron-Super / Nano)": "Nemotron",
}

# 2. Model Nature / Format Selector (GGUF, Uncensored/Abliterated, Vision, Coder, Cyber, Reasoning)
MODEL_NATURE_FILTERS = {
    "🌐 All Natures & Formats": ("", ""),
    "📦 GGUF (Local LM Studio / Ollama Ready)": ("", "GGUF"),
    "🔓 Uncensored / Abliterated (Zero-Refusal Security)": ("", "abliterated"),
    "👁️ Vision / Image-Text-to-Text (Screenshot Bug Finder)": ("image-text-to-text", "VL"),
    "💻 Code & Script Debugging (Coder)": ("text-generation", "coder"),
    "🛡️ Cybersecurity & Red/Blue Team": ("", "cybersecurity"),
    "🧠 Deep Reasoning (R1 / Thinking)": ("text-generation", "R1"),
    "💬 Text Generation / Instruct Chat": ("text-generation", "Instruct"),
}

CURATED_MULTI_FAMILY_MODELS = [
    # QWEN (Abliterated, Vision, Coder)
    {
        "id": "huihui-ai/Huihui-Qwen3.8-27B-abliterated-GGUF",
        "family": "Qwen",
        "nature": "🔓 Uncensored / Abliterated • GGUF",
        "pipeline_tag": "text-generation",
        "params": "27B",
        "downloads": 54800,
        "likes": 940,
        "updated": "2 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "huihui-qwen3.8-27b-abliterated",
        "desc": "Uncensored abliterated Qwen 3.8 27B GGUF for cybersecurity audits, OSINT synthesis, and unrestricted code debugging.",
    },
    {
        "id": "unsloth/Qwen3-VL-30B-A3B-Instruct-GGUF",
        "family": "Qwen",
        "nature": "👁️ Vision + Screenshot Debug • GGUF",
        "pipeline_tag": "image-text-to-text",
        "params": "30B-A3B",
        "downloads": 118400,
        "likes": 2310,
        "updated": "2 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "qwen3-vl-30b-a3b",
        "desc": "Multimodal Qwen3-VL MoE GGUF (auto-pulls *mmproj* vision projector) to read pasted screenshots and fix bugs.",
    },
    {
        "id": "unsloth/Qwen3-Coder-30B-A3B-GGUF",
        "family": "Qwen",
        "nature": "💻 Code & Script Debugger • GGUF",
        "pipeline_tag": "text-generation",
        "params": "30B-A3B",
        "downloads": 171000,
        "likes": 2890,
        "updated": "4 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "qwen3-coder-30b",
        "desc": "High-speed Qwen3 MoE coding specialist for Python/Bash AST repair, traceback debugging, and security automation.",
    },
    # GEMMA (Gemma-4 Vision + Gemma-4 Abliterated)
    {
        "id": "unsloth/gemma-4-27b-it-GGUF",
        "family": "Gemma",
        "nature": "👁️ Multimodal Vision & Code • GGUF",
        "pipeline_tag": "image-text-to-text",
        "params": "27B",
        "downloads": 149200,
        "likes": 3240,
        "updated": "3 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "gemma4-27b-it",
        "desc": "Google Gemma 4 27B Instruct GGUF by Unsloth — native multimodal screenshot comprehension and clean code repair.",
    },
    {
        "id": "huihui-ai/gemma-4-27b-it-abliterated-GGUF",
        "family": "Gemma",
        "nature": "🔓 Uncensored / Abliterated • GGUF",
        "pipeline_tag": "image-text-to-text",
        "params": "27B",
        "downloads": 67300,
        "likes": 1410,
        "updated": "4 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "gemma4-27b-abliterated",
        "desc": "Uncensored abliterated Gemma 4 27B GGUF with zero refusals for red-team testing, OSINT, and multimodal analysis.",
    },
    # MISTRAL (Mistral-Small 24B + Abliterated + Codestral)
    {
        "id": "unsloth/Mistral-Small-3.1-24B-Instruct-2503-GGUF",
        "family": "Mistral",
        "nature": "👁️ Vision + Agentic Chat • GGUF",
        "pipeline_tag": "image-text-to-text",
        "params": "24B",
        "downloads": 134500,
        "likes": 2450,
        "updated": "5 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "mistral-small-3.1-24b",
        "desc": "Mistral Small 3.1 24B GGUF — fast low-latency multimodal tool-calling, code debugging, and screenshot analysis.",
    },
    {
        "id": "huihui-ai/Mistral-Small-3.1-24B-Instruct-2503-abliterated-GGUF",
        "family": "Mistral",
        "nature": "🔓 Uncensored / Abliterated • GGUF",
        "pipeline_tag": "text-generation",
        "params": "24B",
        "downloads": 51900,
        "likes": 1120,
        "updated": "6 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "mistral-small-24b-abliterated",
        "desc": "Abliterated uncensored Mistral Small 24B GGUF tuned for unrestricted security scripting and exploit research.",
    },
    # KIMI / KIWI (Moonshot Kimi-VL / Kimi-Dev / Kimi-K2 GGUF)
    {
        "id": "unsloth/Kimi-Dev-72B-GGUF",
        "family": "Kimi / Kiwi",
        "nature": "💻 Software Engineering & Bug Fix • GGUF",
        "pipeline_tag": "text-generation",
        "params": "72B",
        "downloads": 62400,
        "likes": 1580,
        "updated": "5 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "kimi-dev-72b",
        "desc": "Moonshot Kimi-Dev 72B coding & repository bug-fixing GGUF (fits comfortably inside DGX Spark 128 GB unified RAM).",
    },
    {
        "id": "bartowski/moonshotai_Kimi-VL-A3B-Thinking-GGUF",
        "family": "Kimi / Kiwi",
        "nature": "👁️ Vision + Reasoning • GGUF",
        "pipeline_tag": "image-text-to-text",
        "params": "16B-A3B",
        "downloads": 44100,
        "likes": 970,
        "updated": "1 week ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "kimi-vl-a3b-thinking",
        "desc": "Kimi-VL Thinking MoE GGUF for visual screenshot debugging, UI inspection, and step-by-step code reasoning.",
    },
    # DEEPSEEK (DeepSeek-R1 32B & Abliterated R1)
    {
        "id": "unsloth/DeepSeek-R1-Distill-Qwen-32B-GGUF",
        "family": "DeepSeek",
        "nature": "🧠 Deep Reasoning & Vuln Triage • GGUF",
        "pipeline_tag": "text-generation",
        "params": "32B",
        "downloads": 294000,
        "likes": 4620,
        "updated": "1 week ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "deepseek-r1-32b",
        "desc": "DeepSeek-R1 32B GGUF by Unsloth — deep vulnerability root-cause analysis, reverse engineering, and bug fixing.",
    },
    {
        "id": "huihui-ai/DeepSeek-R1-Distill-Qwen-32B-abliterated-GGUF",
        "family": "DeepSeek",
        "nature": "🔓 Uncensored Reasoning • GGUF",
        "pipeline_tag": "text-generation",
        "params": "32B",
        "downloads": 88700,
        "likes": 1790,
        "updated": "1 week ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "deepseek-r1-32b-abliterated",
        "desc": "Abliterated uncensored DeepSeek-R1 32B GGUF combining chain-of-thought reasoning with zero safety refusals.",
    },
    # NEMOTRON (NVIDIA Llama-3.3-Nemotron-Super-49B & Nano-8B GGUF)
    {
        "id": "bartowski/nvidia_Llama-3_3-Nemotron-Super-49B-v1-GGUF",
        "family": "Nemotron",
        "nature": "🟢 NVIDIA Agentic & Reasoning • GGUF",
        "pipeline_tag": "text-generation",
        "params": "49B",
        "downloads": 91300,
        "likes": 1950,
        "updated": "4 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "nemotron-super-49b",
        "desc": "NVIDIA Llama-3.3-Nemotron-Super 49B GGUF — optimized for DGX Spark 128 GB unified memory, tool calling, and coding.",
    },
    {
        "id": "bartowski/nvidia_Llama-3.1-Nemotron-Nano-8B-v1-GGUF",
        "family": "Nemotron",
        "nature": "🟢 Fast Local Agent • GGUF",
        "pipeline_tag": "text-generation",
        "params": "8B",
        "downloads": 57600,
        "likes": 1140,
        "updated": "6 days ago",
        "quant": "*Q4_K_M*.gguf",
        "alias": "nemotron-nano-8b",
        "desc": "High-throughput NVIDIA Nemotron Nano 8B GGUF for instant script fixes, log triage, and low-RAM edge deployment.",
    },
]

# ==============================================================================
# MODEL INVENTORY & SERVER ROUTING
# ==============================================================================
@st.cache_data(ttl=60, show_spinner=False)
def scan_all_installed_llms() -> tuple[list[str], str]:
    live_models, disk_models = [], []
    active_ep = "http://127.0.0.1:1234/v1"
    for ep in ("http://127.0.0.1:1234/v1", "http://127.0.0.1:11434/v1", "http://127.0.0.1:8080/v1"):
        try:
            r = requests.get(f"{ep}/models", timeout=0.25)
            if r.status_code == 200:
                ids = [m.get("id", "") for m in r.json().get("data", []) if m.get("id") and "embed" not in m.get("id", "").lower()]
                if ids:
                    if active_ep == "http://127.0.0.1:1234/v1" or not live_models:
                        active_ep = ep
                    for mid in ids:
                        if mid not in live_models:
                            live_models.append(mid)
        except Exception:
            continue

    lms_bin = H / ".lmstudio/bin/lms"
    if lms_bin.exists():
        try:
            r = subprocess.run([str(lms_bin), "ls", "--json"], capture_output=True, text=True, timeout=4, check=False)
            if r.returncode == 0 and r.stdout.strip().startswith("["):
                for item in json.loads(r.stdout):
                    k = item.get("modelKey") or item.get("path") or ""
                    if k and k not in live_models and k not in disk_models and "embed" not in k.lower():
                        disk_models.append(k)
        except Exception:
            pass

    if shutil.which("ollama"):
        try:
            r = subprocess.run(["ollama", "list"], capture_output=True, text=True, timeout=3, check=False)
            for ln in r.stdout.splitlines()[1:]:
                parts = ln.split()
                if parts and parts[0] not in live_models and parts[0] not in disk_models:
                    disk_models.append(parts[0])
        except Exception:
            pass

    for folder in (VAULT_MODELS, LMS_MODELS):
        if folder.exists():
            for gf in sorted(folder.rglob("*.gguf")):
                if "mmproj" in gf.name.lower() or "embed" in gf.name.lower():
                    continue
                stem = gf.parent.name if gf.parent != folder else gf.stem
                if stem not in live_models and stem not in disk_models:
                    disk_models.append(stem)

    if REG_FILE.exists():
        try:
            for row in json.loads(REG_FILE.read_text(encoding="utf-8")):
                al = row.get("alias", "").strip()
                if al and al not in live_models and al not in disk_models:
                    disk_models.append(al)
        except Exception:
            pass

    combined = live_models + disk_models
    return (combined or ["huihui-qwen3.8-27b-abliterated"]), active_ep

def ensure_model_loaded_in_server(model_name: str) -> tuple[str, str]:
    clean = model_name.split(" [")[0].strip()
    first_live: tuple[str, str] | None = None
    for ep in ("http://127.0.0.1:1234/v1", "http://127.0.0.1:11434/v1", "http://127.0.0.1:8080/v1"):
        try:
            r = requests.get(f"{ep}/models", timeout=0.35)
            if r.ok:
                ids = [m.get("id", "") for m in r.json().get("data", []) if m.get("id") and "embed" not in m.get("id", "").lower()]
                if ids and first_live is None:
                    first_live = (ep, ids[0])
                if clean in ids:
                    return ep, clean
                for mid in ids:
                    if clean.lower() in mid.lower() or mid.lower() in clean.lower():
                        return ep, mid
        except Exception:
            continue

    lms_bin = H / ".lmstudio/bin/lms"
    if lms_bin.exists():
        subprocess.run([str(lms_bin), "server", "start"], capture_output=True, timeout=6, check=False)
        subprocess.run([str(lms_bin), "load", clean, "--gpu", "max", "--context-length", "16384", "-y"],
                       capture_output=True, timeout=25, check=False)
        try:
            r = requests.get("http://127.0.0.1:1234/v1/models", timeout=2.5)
            ids = [m.get("id", "") for m in r.json().get("data", []) if m.get("id") and "embed" not in m.get("id", "").lower()]
            if clean in ids:
                return "http://127.0.0.1:1234/v1", clean
            if ids:
                return "http://127.0.0.1:1234/v1", ids[0]
        except Exception:
            pass

    if first_live is not None:
        return first_live
    return "http://127.0.0.1:1234/v1", clean

# ==============================================================================
# MULTI-HUB SEARCH (HF / LM STUDIO / UNSLOTH + FAMILY + GGUF + ABLITERATED)
# ==============================================================================
def infer_model_nature_badge(repo_id: str, pipeline_tag: str = "", tags: list[str] | None = None) -> str:
    low = (repo_id + " " + (pipeline_tag or "") + " " + " ".join(tags or [])).lower()
    badges = []
    if any(k in low for k in ("abliterated", "uncensored", "heretic", "dolphin", "josiefied", "lexi")):
        badges.append("🔓 Uncensored/Abliterated")
    if any(k in low for k in ("vl", "vision", "image-text", "llava", "pixtral", "mmproj", "multimodal")):
        badges.append("👁️ Vision")
    elif any(k in low for k in ("coder", "code", "starcoder", "codestral", "devstral", "kimi-dev")):
        badges.append("💻 Coder")
    elif any(k in low for k in ("cyber", "security", "whiterabbit", "pentest", "exploit")):
        badges.append("🛡️ Cyber")
    elif any(k in low for k in ("r1", "thinking", "reason", "qwq")):
        badges.append("🧠 Reasoning")
    else:
        badges.append("💬 Instruct/Chat")
    if "gguf" in low:
        badges.append("📦 GGUF")
    return " • ".join(badges)

def infer_family_tag(repo_id: str) -> str:
    low = repo_id.lower()
    for fam, tok in [
        ("Qwen", "qwen"), ("Gemma", "gemma"), ("Mistral", "mistral"),
        ("Mistral", "codestral"), ("Mistral", "pixtral"),
        ("Kimi / Kiwi", "kimi"), ("Kimi / Kiwi", "kiwi"), ("Kimi / Kiwi", "moonshot"),
        ("DeepSeek", "deepseek"), ("Nemotron", "nemotron"),
    ]:
        if tok in low:
            return fam
    return "Open-Weight LLM"

def fmt_compact_num(n: int | float) -> str:
    n = int(n or 0)
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}k"
    return str(n)

def search_hf_hub_rich(
    query: str,
    family_label: str = "🌐 All Families (Qwen, Gemma, Mistral, Kimi/Kiwi, DeepSeek, Nemotron)",
    nature_label: str = "🌐 All Natures & Formats",
    source_filter: str = "All Hubs (Hugging Face + Unsloth + LM Studio)",
    gguf_only: bool = True,
    uncensored_only: bool = False,
    sort_by: str = "Trending / Most Downloads",
    limit: int = 18,
) -> list[dict]:
    fam_kw = MODEL_FAMILY_FILTERS.get(family_label, "")
    pipe_tag, nature_kw = MODEL_NATURE_FILTERS.get(nature_label, ("", ""))

    # Normalize user typing "kiwi" -> searches Kimi / Moonshot if no exact kiwi repo requested
    raw_q = (query or "").strip()
    if raw_q.lower() == "kiwi":
        raw_q = "Kimi"

    q_parts = []
    if "Unsloth" in source_filter:
        q_parts.append("unsloth")
    elif "LM Studio" in source_filter:
        q_parts.append("lmstudio-community")

    if fam_kw and fam_kw.lower() not in raw_q.lower():
        q_parts.append(fam_kw)
    if raw_q:
        q_parts.append(raw_q)
    if uncensored_only and "abliterated" not in " ".join(q_parts).lower():
        q_parts.append("abliterated")
    if nature_kw and nature_kw.lower() not in " ".join(q_parts).lower():
        q_parts.append(nature_kw)
    if gguf_only and "gguf" not in " ".join(q_parts).lower():
        q_parts.append("GGUF")

    # If user didn't filter by anything yet, return our curated multi-family showcase first + live hits!
    if not raw_q and not fam_kw and not nature_kw and not uncensored_only and "All Hubs" in source_filter:
        return list(CURATED_MULTI_FAMILY_MODELS)

    params: dict[str, str | int] = {"limit": limit, "full": "true"}
    if q_parts:
        params["search"] = " ".join(q_parts)
    if pipe_tag:
        params["filter"] = pipe_tag
    if "Likes" in sort_by:
        params["sort"] = "likes"
        params["direction"] = "-1"
    elif "Recent" in sort_by:
        params["sort"] = "lastModified"
        params["direction"] = "-1"
    else:
        params["sort"] = "downloads"
        params["direction"] = "-1"

    try:
        r = requests.get("https://huggingface.co/api/models", params=params, timeout=7)
        if r.ok and isinstance(r.json(), list):
            cards = []
            for m in r.json():
                mid = m.get("id", "")
                if not mid:
                    continue
                tags = m.get("tags") or []
                ptag = m.get("pipeline_tag") or ""
                lm = (m.get("lastModified") or "")[:10]
                param_m = re.search(r"\b(\d+(?:\.\d+)?[Bb](?:-A\d+[Bb])?)\b", mid)
                cards.append({
                    "id": mid,
                    "family": infer_family_tag(mid),
                    "nature": infer_model_nature_badge(mid, ptag, tags),
                    "pipeline_tag": ptag or "text-generation",
                    "params": param_m.group(1).upper() if param_m else ("GGUF" if "gguf" in mid.lower() else "LLM"),
                    "downloads": m.get("downloads", 0),
                    "likes": m.get("likes", 0),
                    "updated": lm or "Recent",
                    "quant": "*Q4_K_M*.gguf",
                    "alias": mid.split("/")[-1].lower().replace("-gguf", ""),
                    "desc": f"Hub: {mid.split('/')[0]}  •  Family: {infer_family_tag(mid)}  •  Task: {ptag or 'text-generation'}",
                })
            if cards:
                return cards
    except Exception:
        pass

    # Offline / Instant fallback filtered by family, query, GGUF & abliterated flags
    out = []
    search_blob_terms = [t.lower() for t in (fam_kw, raw_q, nature_kw, ("abliterated" if uncensored_only else "")) if t]
    for c in CURATED_MULTI_FAMILY_MODELS:
        hay = (c["id"] + " " + c["family"] + " " + c["nature"] + " " + c["desc"]).lower()
        if all((term in hay or (term == "kimi" and "kiwi" in hay)) for term in search_blob_terms):
            out.append(c)
    return out or list(CURATED_MULTI_FAMILY_MODELS)

def fetch_hf_trending_sidebar() -> list[dict]:
    try:
        r = requests.get(
            "https://huggingface.co/api/models",
            params={"search": "GGUF", "sort": "likes", "direction": "-1", "limit": 8},
            timeout=4.0,
        )
        if r.ok and isinstance(r.json(), list) and r.json():
            return [
                {
                    "id": x.get("id", ""),
                    "nature": infer_model_nature_badge(x.get("id", ""), x.get("pipeline_tag", ""), x.get("tags", [])),
                    "downloads": x.get("downloads", 0),
                    "likes": x.get("likes", 0),
                }
                for x in r.json()[:8]
                if x.get("id")
            ]
    except Exception:
        pass
    return CURATED_MULTI_FAMILY_MODELS[:8]

def start_direct_model_download(source_hub: str, repo_id: str, quant_glob: str, alias: str, auto_load: bool = True) -> str:
    SEC_DIR.mkdir(parents=True, exist_ok=True)
    VAULT_MODELS.mkdir(parents=True, exist_ok=True)
    REG_FILE.parent.mkdir(parents=True, exist_ok=True)
    clean_alias = (alias.strip() or re.sub(r"[^a-zA-Z0-9._-]+", "-", repo_id.split("/")[-1])).lower().strip("-")
    dest_dir = VAULT_MODELS / clean_alias
    dest_dir.mkdir(parents=True, exist_ok=True)
    lms_bin = H / ".lmstudio/bin/lms"

    reg = json.loads(REG_FILE.read_text(encoding="utf-8")) if REG_FILE.exists() else []
    reg = [r for r in reg if r.get("alias") != clean_alias]
    reg.insert(0, {"alias": clean_alias, "source": source_hub, "ref": repo_id, "quant": quant_glob, "local_dir": str(dest_dir)})
    REG_FILE.write_text(json.dumps(reg, indent=2), encoding="utf-8")

    vpy = APP_DIR.parent / ".venv/bin/python"
    py_exec = str(vpy) if vpy.exists() else sys.executable

    if "LM Studio CLI" in source_hub and lms_bin.exists():
        load_tail = f" && '{lms_bin}' load '{repo_id}' --identifier '{clean_alias}' --gpu max --context-length 32768 -y" if auto_load else ""
        shell_cmd = f"'{lms_bin}' get '{repo_id}' -y{load_tail}"
    else:
        dl_py = (
            "import subprocess; from pathlib import Path; from huggingface_hub import snapshot_download; "
            f"p = Path('{dest_dir}'); "
            f"snapshot_download(repo_id='{repo_id}', local_dir=str(p), allow_patterns=['{quant_glob}', '*mmproj*']); "
            "ggufs = [x for x in p.glob('*.gguf') if 'mmproj' not in x.name.lower()]; "
            "print('[OK] Downloaded files:', [x.name for x in p.glob('*.gguf')]); "
        )
        if lms_bin.exists():
            dl_py += (
                f"lms = '{lms_bin}'; "
                f"ggufs and subprocess.run([lms, 'import', str(ggufs[0]), '--user-repo', 'local/{clean_alias}', '-l', '-y'], check=False); "
            )
            if auto_load:
                dl_py += f"ggufs and subprocess.run([lms, 'load', 'local/{clean_alias}', '--identifier', '{clean_alias}', '--gpu', 'max', '--context-length', '32768', '-y'], check=False); "
        shell_cmd = f"'{py_exec}' -c \"{dl_py}\""

    with DL_LOG.open("w", encoding="utf-8") as lf:
        lf.write(f"[{datetime.now(IST).strftime('%H:%M:%S IST')}] Pulling {repo_id} ({quant_glob}) -> {dest_dir}\n")
    proc = subprocess.Popen(["bash", "-lc", f"{shell_cmd} >> '{DL_LOG}' 2>&1"], start_new_session=True)
    DL_PID.write_text(str(proc.pid), encoding="utf-8")
    try:
        scan_all_installed_llms.clear()
    except Exception:
        pass
    return f"Downloading '{repo_id}' (PID {proc.pid}) → auto-populated '{clean_alias}' into Tab 4 Chatbox Dropdown!"

def get_direct_pull_progress() -> tuple[bool, str]:
    running = False
    if DL_PID.exists():
        ps = DL_PID.read_text(encoding="utf-8").strip()
        if ps.isdigit() and Path(f"/proc/{ps}").exists():
            running = True
    txt = DL_LOG.read_text(encoding="utf-8", errors="replace")[-3500:] if DL_LOG.exists() else "Idle — select Qwen, Gemma, Mistral, Kimi/Kiwi, DeepSeek, Nemotron, GGUF, or Abliterated and click Download."
    return running, txt

# ==============================================================================
# MULTIMODAL VISION + OCR + UNIFIED CODE/CHAT ENGINE
# ==============================================================================
def normalize_image_to_png_b64_and_ocr(raw_bytes: bytes) -> tuple[str, str, str]:
    png_bytes = raw_bytes
    dim_info = f"{len(raw_bytes)} bytes"
    try:
        from PIL import Image, ImageOps
        im = Image.open(io.BytesIO(raw_bytes)).convert("RGB")
        dim_info = f"{im.size[0]}x{im.size[1]} px"
        if max(im.size) > 1600:
            im.thumbnail((1600, 1600))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        png_bytes = buf.getvalue()
        gray = ImageOps.autocontrast(im.convert("L"))
        ocr_img_p = SEC_DIR / "_ocr_prepped.png"
        SEC_DIR.mkdir(parents=True, exist_ok=True)
        gray.save(ocr_img_p, format="PNG")
    except Exception:
        ocr_img_p = SEC_DIR / "_ocr_prepped.png"
        SEC_DIR.mkdir(parents=True, exist_ok=True)
        ocr_img_p.write_bytes(png_bytes)

    ocr_text = ""
    if shutil.which("tesseract"):
        try:
            r = subprocess.run(["tesseract", str(ocr_img_p), "stdout", "--psm", "6"],
                               capture_output=True, text=True, timeout=15, check=False)
            ocr_text = r.stdout.strip()[:4000]
        except Exception:
            pass
    return base64.b64encode(png_bytes).decode("ascii"), ocr_text, dim_info

PASTED_IMG_CACHE = SEC_DIR / "_browser_pasted_image.png"
PASTED_CODE_CACHE = SEC_DIR / "_browser_pasted_script.txt"
_PASTE_SRV_STARTED = False

def ensure_browser_paste_bridge_server(port: int = 8509) -> int:
    """
    Starts a lightweight localhost HTTP receiver (127.0.0.1:8509) so pressing Ctrl+V
    inside the Firefox Screenshot/Script Paste Box transfers raw image bytes or code
    directly into Python with zero external apt packages!
    """
    global _PASTE_SRV_STARTED
    import socket, threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
            _PASTE_SRV_STARTED = True
            return port
    except Exception:
        pass

    class _PasteHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _cors(self):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Paste-Kind")

        def do_OPTIONS(self):
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_DELETE(self):
            PASTED_IMG_CACHE.unlink(missing_ok=True)
            PASTED_CODE_CACHE.unlink(missing_ok=True)
            self.send_response(200)
            self._cors()
            self.end_headers()
            self.wfile.write(b'{"cleared":true}')

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(n) if n > 0 else b""
            kind = (self.headers.get("X-Paste-Kind") or "image").lower()
            SEC_DIR.mkdir(parents=True, exist_ok=True)
            if kind == "script" or self.path.endswith("/paste_script"):
                PASTED_CODE_CACHE.write_bytes(raw)
                msg = f'{{"ok":true,"kind":"script","bytes":{len(raw)}}}'
            else:
                # Normalize any PNG/JPEG/WEBP bytes into clean PNG
                try:
                    from PIL import Image
                    im = Image.open(io.BytesIO(raw)).convert("RGB")
                    buf = io.BytesIO()
                    im.save(buf, format="PNG")
                    raw = buf.getvalue()
                except Exception:
                    pass
                PASTED_IMG_CACHE.write_bytes(raw)
                msg = f'{{"ok":true,"kind":"image","bytes":{len(raw)}}}'
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(msg.encode("utf-8"))

    def _serve():
        try:
            ThreadingHTTPServer.allow_reuse_address = True
            srv = ThreadingHTTPServer(("127.0.0.1", port), _PasteHandler)
            srv.serve_forever()
        except Exception:
            pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    _PASTE_SRV_STARTED = True
    return port

def grab_ubuntu_clipboard_image() -> bytes | None:
    """
    Multi-backend Ubuntu 24.04 Clipboard Image Grabber:
    1. Direct Browser Ctrl+V cache (`_browser_pasted_image.png`)
    2. Wayland `wl-paste` (PNG / JPEG / WEBP)
    3. X11 `xclip` (PNG / JPEG)
    4. Native Ubuntu GNOME `gi.repository.Gtk` Pixbuf clipboard (zero extra apt tools needed!)
    """
    if PASTED_IMG_CACHE.exists() and PASTED_IMG_CACHE.stat().st_size > 64:
        return PASTED_IMG_CACHE.read_bytes()

    for cmd in (
        ["wl-paste", "--type", "image/png"],
        ["wl-paste", "--type", "image/jpeg"],
        ["xclip", "-selection", "clipboard", "-t", "image/png", "-o"],
        ["xclip", "-selection", "clipboard", "-t", "image/jpeg", "-o"],
    ):
        if shutil.which(cmd[0]):
            try:
                r = subprocess.run(cmd, capture_output=True, timeout=3, check=False)
                if r.returncode == 0 and len(r.stdout) > 100:
                    return r.stdout
            except Exception:
                pass

    # Fallback: Built-in Ubuntu GNOME PyGObject (Gtk 3.0 GdkPixbuf)
    try:
        gtk_code = (
            "import sys, gi; gi.require_version('Gtk', '3.0'); "
            "from gi.repository import Gtk, Gdk; "
            "cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD); "
            "pb = cb.wait_for_image(); "
            "ok, buf = (pb.save_to_bufferv('png', [], []) if pb else (False, b'')); "
            "sys.stdout.buffer.write(buf if ok else b'')"
        )
        r = subprocess.run(["/usr/bin/python3", "-c", gtk_code], capture_output=True, timeout=4, check=False)
        if r.returncode == 0 and r.stdout.startswith(b"\x89PNG"):
            return r.stdout
    except Exception:
        pass
    return None

def grab_latest_ubuntu_screenshot() -> tuple[bytes | None, str]:
    """Finds the newest screenshot saved by Ubuntu PrintScreen in ~/Pictures/Screenshots or ~/Pictures."""
    dirs = [H / "Pictures/Screenshots", H / "Pictures", H / "Desktop"]
    candidates = []
    for d in dirs:
        if d.exists():
            for ext in ("*.png", "*.jpg", "*.jpeg", "*.webp"):
                for p in d.glob(ext):
                    if "screenshot" in p.name.lower() or d.name == "Screenshots":
                        candidates.append(p)
    if not candidates:
        return None, ""
    newest = max(candidates, key=lambda x: x.stat().st_mtime)
    return newest.read_bytes(), newest.name

def grab_ubuntu_clipboard_text() -> str:
    """Reads text / broken script / traceback directly from Ubuntu Wayland/X11/GNOME Gtk3 clipboard."""
    if PASTED_CODE_CACHE.exists() and PASTED_CODE_CACHE.stat().st_size > 0:
        return PASTED_CODE_CACHE.read_text(encoding="utf-8", errors="replace")

    for cmd in (
        ["wl-paste", "-n"],
        ["xclip", "-selection", "clipboard", "-o"],
        ["xsel", "-ob"],
    ):
        if shutil.which(cmd[0]):
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=3, check=False)
                if r.returncode == 0 and r.stdout.strip():
                    return r.stdout
            except Exception:
                pass

    try:
        gtk_txt = (
            "import sys, gi; gi.require_version('Gtk', '3.0'); "
            "from gi.repository import Gtk, Gdk; "
            "cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD); "
            "t = cb.wait_for_text() or ''; "
            "sys.stdout.write(t)"
        )
        r = subprocess.run(["/usr/bin/python3", "-c", gtk_txt], capture_output=True, text=True, timeout=4, check=False)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout
    except Exception:
        pass
    return ""

def detect_inline_code_or_traceback(raw_text: str) -> str:
    s = raw_text.strip()
    if not s:
        return ""
    candidate = s
    if FENCE in s:
        parts = s.split(FENCE)
        if len(parts) >= 3:
            lines = parts[1].splitlines()
            candidate = "\n".join(lines[1:]) if (lines and lines[0].strip().isalpha()) else parts[1]
    if any(bt in candidate for bt in ("curl -", "grep -", "sudo ", "apt-get ", "systemctl ")) and "SyntaxError: invalid syntax" in candidate:
        return "Auto-Detected Root Cause: Bash shell commands (`curl`/`grep`) were executed inside a `.py` Python interpreter instead of `bash` (`custom_runner.sh`) or `subprocess.run(...)`!"
    if any(tok in candidate for tok in ("import ", "def ", "from ", "Traceback (most recent call last):", "SyntaxError:", "try:", "subprocess.")):
        try:
            ast.parse(candidate)
            return "Auto-Detected Code Snippet in Prompt: Python AST syntax is valid (checking runtime/logic bugs)."
        except SyntaxError as err:
            return f"Auto-Detected Broken Python Code in Prompt -> SyntaxError at line {err.lineno}: {err.msg}"
    return ""

def _stream_chat_completion(ep: str, payload: dict) -> tuple[bool, str, float, str]:
    """Streams tokens live via Server-Sent Events (SSE) into a Streamlit placeholder for <1s time-to-first-token."""
    pl_s = {**payload, "stream": True, "max_tokens": min(int(payload.get("max_tokens", 1200)), 1200)}
    t0 = time.time()
    try:
        with requests.post(f"{ep}/chat/completions", json=pl_s, stream=True, timeout=(4, 300)) as resp:
            if not resp.ok:
                return False, "", 0.0, resp.text[:300]
            box = st.empty()
            buf: list[str] = []
            for ln in resp.iter_lines(decode_unicode=True):
                if not ln:
                    continue
                if ln.startswith("data: "):
                    ds = ln[6:].strip()
                    if ds == "[DONE]":
                        break
                    try:
                        chunk = json.loads(ds)
                        delta = chunk["choices"][0].get("delta", {})
                        tok = delta.get("content") or ""
                    except Exception:
                        tok = ""
                    if tok:
                        buf.append(tok)
                        if len(buf) % 4 == 0:
                            vis = re.sub(r"<think>.*?</think>", "", "".join(buf), flags=re.S)
                            if "<think>" not in vis:
                                box.markdown(vis + " ▌")
            box.empty()
            full_txt = re.sub(r"<think>.*?</think>", "", "".join(buf), flags=re.S).strip()
            if full_txt:
                return True, full_txt, round(time.time() - t0, 1), ""
            return False, "", 0.0, "Empty streamed completion"
    except Exception as exc:
        return False, "", 0.0, str(exc)

def query_multimodal_chat_llm(
    model_choice: str,
    history: list[dict],
    user_prompt: str,
    script_text: str = "",
    script_name: str = "",
    image_bytes: bytes | None = None,
    temperature: float = 0.15,
    agent_mode: str = "Chat",
) -> dict:
    ep, mid = ensure_model_loaded_in_server(model_choice)
    sys_msg = (
        "You are an elite AI Cybersecurity, OSINT, Ubuntu Linux & Code/Screenshot Debugging Assistant. "
        "The user interacts through a single unified chatbox where they may chat, paste wrong code/tracebacks directly, "
        "or paste/attach a screenshot image to find bugs. "
        "Whenever debugging wrong code or an error screenshot: "
        "(1) Pinpoint the exact root cause in 2-4 crisp bullets; "
        "(2) Output the COMPLETE corrected, runnable script/command inside a fenced code block (```python or ```bash); "
        "(3) Give a 1-line command to verify the fix."
    )
    if agent_mode == "Agent":
        sys_msg += " Operate in autonomous Agent mode: break complex tasks into numbered execution steps with exact Parrot/Kali/Ubuntu commands."

    inline_diag = detect_inline_code_or_traceback(user_prompt + "\n" + script_text)
    core_q = user_prompt.strip() or "Inspect the attached code/screenshot, find every bug, and provide the complete working fix."
    assembled_user = "/no_think\n" + core_q
    if inline_diag:
        assembled_user += f"\n\n[{inline_diag}]"
    if script_text.strip():
        assembled_user += f"\n\n--- ATTACHED FILE ({script_name or 'attached_code'}) ---\n```\n{script_text[:6000]}\n```"

    msgs = [{"role": "system", "content": sys_msg}]
    for h_item in history[-6:]:
        msgs.append({"role": h_item["role"], "content": h_item["text"][:4000]})

    ocr_extracted = ""
    if image_bytes:
        b64_png, ocr_extracted, dim_info = normalize_image_to_png_b64_and_ocr(image_bytes)
        text_with_ocr = assembled_user + f"\n\n[Screenshot Attached: {dim_info}]"
        if ocr_extracted:
            text_with_ocr += f"\n\n--- EXTRACTED SCREENSHOT OCR TEXT ---\n```\n{ocr_extracted}\n```"
        vision_msgs = msgs + [{
            "role": "user",
            "content": [
                {"type": "text", "text": text_with_ocr},
                {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64_png}"}},
            ],
        }]
        ok_v, ans_v, dt_v, _ = _stream_chat_completion(
            ep, {"model": mid, "temperature": temperature, "max_tokens": 1200, "messages": vision_msgs}
        )
        if ok_v and ans_v:
            return {"ok": True, "answer": ans_v, "model": mid, "endpoint": ep, "mode": f"Multimodal Vision Stream ({dt_v}s)", "ocr": ocr_extracted}
        if ocr_extracted:
            assembled_user = text_with_ocr
        else:
            assembled_user += (
                f"\n\n[Screenshot attached ({dim_info}). Current model `{mid}` is text-only and `tesseract-ocr` was not found. "
                "Pull a Vision model (e.g. `Qwen3-VL`, `Gemma-4`, `Mistral-Small-3.1`, or `Kimi-VL`) in Tab 6 or install `tesseract-ocr` for OCR.]"
            )

    text_msgs = msgs + [{"role": "user", "content": assembled_user}]
    last_err = ""
    for pl in (
        {"model": mid, "temperature": temperature, "max_tokens": 1200, "chat_template_kwargs": {"enable_thinking": False}, "messages": text_msgs},
        {"model": mid, "temperature": temperature, "max_tokens": 1200, "messages": text_msgs},
    ):
        ok_t, ans_t, dt_t, err_t = _stream_chat_completion(ep, pl)
        if ok_t and ans_t:
            base_lbl = "OCR Screenshot Stream" if (image_bytes and ocr_extracted) else f"Live {agent_mode} Stream"
            return {"ok": True, "answer": ans_t, "model": mid, "endpoint": ep, "mode": f"{base_lbl} ({dt_t}s)", "ocr": ocr_extracted}
        last_err = err_t

    fallback_diag = f"⚠️ **Local LLM Server Warning (`{ep}` / model `{mid}`):** `{last_err}`"
    return {"ok": False, "answer": fallback_diag, "model": mid, "endpoint": ep, "mode": "Local Fallback", "ocr": ocr_extracted}

def extract_first_code_block(markdown_text: str) -> tuple[str, str]:
    if FENCE not in markdown_text:
        return "", ""
    parts = markdown_text.split(FENCE)
    if len(parts) < 3:
        return "", ""
    block = parts[1]
    lines = block.splitlines()
    lang = lines[0].strip().lower() if lines else "python"
    if lang in ("python", "py", "python3", "bash", "sh", "shell"):
        return lang, "\n".join(lines[1:]).strip()
    return "python", block.strip()

def _load_saved_sessions() -> list[dict]:
    if SESS_FILE.exists():
        try:
            data = json.loads(SESS_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                return data
        except Exception:
            pass
    return [{"id": "sess_default", "title": "New Chat", "ts": datetime.now(IST).strftime("%b %d %H:%M"), "msgs": []}]

def _save_sessions(sessions: list[dict]) -> None:
    SESS_FILE.parent.mkdir(parents=True, exist_ok=True)
    SESS_FILE.write_text(json.dumps(sessions[:25], indent=2), encoding="utf-8")

# ==============================================================================
# TAB 4: UNIFIED SINGLE-WINDOW AI CHAT, CODE DEBUG & SCREENSHOT BUG FINDER
#        (Clean All-in-One Layout with Inline Chatbox Model Dropdown — Zero 3rd-Party Branding)
# ==============================================================================
def render_direct_interactive_chat_tab():
    st.markdown(
        """
        <style>
        .aisec-hero {
            text-align: center;
            font-size: 2.05rem;
            font-weight: 700;
            color: #f8fafc;
            margin: 14px 0 18px 0;
            letter-spacing: -0.02em;
        }
        .aisec-sub {
            text-align: center;
            color: #94a3b8;
            font-size: 0.90rem;
            margin-top: -12px;
            margin-bottom: 18px;
        }
        div[data-testid="stVerticalBlockBorderWrapper"] {
            border-radius: 16px !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    models, active_ep = scan_all_installed_llms()
    if "aisec_sessions" not in st.session_state:
        st.session_state["aisec_sessions"] = _load_saved_sessions()
    if "active_sess_idx" not in st.session_state:
        st.session_state["active_sess_idx"] = 0
    if st.session_state["active_sess_idx"] >= len(st.session_state["aisec_sessions"]):
        st.session_state["active_sess_idx"] = 0

    sessions = st.session_state["aisec_sessions"]
    cur_sess = sessions[st.session_state["active_sess_idx"]]
    st.session_state["sec_chat_msgs"] = cur_sess["msgs"]

    auto_jump_q = st.session_state.pop("chat_prefill_prompt", "")
    auto_jump_code = st.session_state.pop("chat_debug_script_code", "")
    auto_jump_name = st.session_state.pop("chat_debug_script_name", "")

    if "unified_box_draft" not in st.session_state:
        st.session_state["unified_box_draft"] = ""
    if "pasted_error_script_draft" not in st.session_state:
        st.session_state["pasted_error_script_draft"] = ""
    if "pasted_error_script_name" not in st.session_state:
        st.session_state["pasted_error_script_name"] = "pasted_error_script.py"

    if auto_jump_code:
        st.session_state["pasted_error_script_draft"] = auto_jump_code
        st.session_state["pasted_error_script_name"] = auto_jump_name or "pasted_error_script.py"
    if auto_jump_q:
        st.session_state["unified_box_draft"] = auto_jump_q

    side_col, main_col = st.columns([0.24, 0.76], gap="large")

    with side_col:
        with st.container(border=True):
            if st.button("➕  New Chat", use_container_width=True, type="primary"):
                new_s = {
                    "id": f"sess_{datetime.now(IST).strftime('%H%M%S')}",
                    "title": "New Chat",
                    "ts": datetime.now(IST).strftime("%b %d %H:%M"),
                    "msgs": [],
                }
                sessions.insert(0, new_s)
                st.session_state["active_sess_idx"] = 0
                st.session_state["unified_box_draft"] = ""
                st.session_state["pasted_error_script_draft"] = ""
                st.session_state.pop("pasted_clip_png", None)
                _save_sessions(sessions)
                st.rerun()

            st.caption("INSTALLED LOCAL LLMs")
            cur_selected_m = st.session_state.get("inline_chatbox_model", models[0])
            for m_idx, m_id in enumerate(models[:6]):
                short_lbl = m_id.split("/")[-1][:24]
                icon = "🟢" if m_id == cur_selected_m else "⚪"
                if st.button(f"{icon} {short_lbl}", key=f"side_mdl_{m_idx}", use_container_width=True):
                    st.session_state["inline_chatbox_model"] = m_id
                    st.rerun()

            if len(models) > 6:
                st.caption(f"+ {len(models) - 6} more in chatbox dropdown")

            st.divider()
            rc1, rc2 = st.columns([1.5, 1.0])
            rc1.caption("RECENT CHATS")
            if rc2.button("🗑️", help="Clear current chat", use_container_width=True):
                cur_sess["msgs"] = []
                cur_sess["title"] = "New Chat"
                _save_sessions(sessions)
                st.rerun()

            for s_i, s_obj in enumerate(sessions[:10]):
                prefix = "💬 " if s_i == st.session_state["active_sess_idx"] else "📄 "
                lbl = (s_obj.get("title") or "New Chat")[:23]
                if st.button(f"{prefix}{lbl}", key=f"rec_s_{s_i}", use_container_width=True):
                    st.session_state["active_sess_idx"] = s_i
                    st.rerun()

    with main_col:
        if not cur_sess["msgs"]:
            st.markdown('<div class="aisec-hero">What can I do for you?</div>', unsafe_allow_html=True)
            st.markdown(
                '<div class="aisec-sub">Single Unified Window: Chat with Local LLMs • Paste Wrong Code / Tracebacks to Debug • Paste or Drop a Screenshot to Find Bugs</div>',
                unsafe_allow_html=True,
            )
        else:
            for idx, m in enumerate(cur_sess["msgs"]):
                with st.chat_message(m["role"]):
                    if m.get("meta"):
                        st.caption(m["meta"])
                    if m.get("img_b64"):
                        st.image(base64.b64decode(m["img_b64"]), width=300)
                    st.markdown(m["text"])
                    if m["role"] == "assistant":
                        lang, fixed_code = extract_first_code_block(m["text"])
                        pdf_bytes, _ = build_multipage_pdf(
                            "AI AUTOMATION CHAT & BUG REPORT",
                            m.get("meta", ""),
                            [("Diagnosis & Solution", m["text"])],
                        )
                        ac1, ac2, ac3, ac4 = st.columns(4)
                        if fixed_code and lang in ("python", "py", "python3"):
                            try:
                                ast.parse(fixed_code)
                                ac1.success("✅ AST Valid")
                            except SyntaxError as e:
                                ac1.warning(f"⚠️ Line {e.lineno}")
                        else:
                            ac1.caption("✨ Ready")
                        if fixed_code:
                            if ac2.button("💻 Send to Terminal", key=f"to_tm_{idx}", use_container_width=True):
                                st.session_state["scratch_code"] = fixed_code
                                st.session_state["_next_sec_tab"] = "💻 5. Inbuilt Ubuntu Terminal"
                                st.rerun()
                            ext = ".sh" if lang in ("bash", "sh", "shell") else ".py"
                            ac3.download_button(f"📥 Code ({ext})", fixed_code.encode("utf-8"), f"fixed_{idx}{ext}", key=f"dl_c_{idx}", use_container_width=True)
                        ac4.download_button("📄 PDF", pdf_bytes, f"Chat_Report_{idx}.pdf", "application/pdf", key=f"dl_p_{idx}", use_container_width=True)

        # ======================================================================
        # SINGLE UNIFIED CHATBOX WINDOW:
        # 1) Chat Prompt Box
        # 2) Dedicated Paste Error Script / Wrong Code & Traceback Editor Box
        # 3) Live Ctrl+V Screenshot Paste Box + File Drop Zone
        # ======================================================================
        paste_port = ensure_browser_paste_bridge_server(8509)

        with st.container(border=True):
            top_m1, top_m2, top_m3 = st.columns([1.4, 1.8, 1.0])
            mode_pick = top_m1.segmented_control(
                "Mode",
                ["💬 Chat", "🤖 Agent"],
                default="💬 Chat",
                label_visibility="collapsed",
                key="aisec_mode_seg",
            ) if hasattr(st, "segmented_control") else top_m1.radio("Mode", ["💬 Chat", "🤖 Agent"], horizontal=True, label_visibility="collapsed")
            top_m2.caption(f"🟢 Active Inference Server: `{active_ep}`")
            temp_val = top_m3.slider("Temp", 0.0, 1.0, 0.15, 0.05, label_visibility="collapsed", help="Sampling Temperature")

            # 1. Chat Instruction / Question Box
            unified_prompt = st.text_area(
                "Chat / Debugging Instruction",
                value=st.session_state["unified_box_draft"],
                height=88,
                placeholder="Ask anything or add instructions (e.g. 'Fix the SyntaxError and make this script work on Ubuntu 24.04')...",
                label_visibility="collapsed",
                key="aisec_unified_textarea",
            )

            # 2. Dedicated Paste Error Script & Screenshot Dual Workspace right inside the unified window!
            sc_col, img_col = st.columns([1.28, 1.12], gap="medium")

            with sc_col:
                hdr_s1, hdr_s2, hdr_s3 = st.columns([1.55, 1.05, 0.55])
                script_lang_name = hdr_s1.text_input(
                    "Script Filename",
                    value=st.session_state.get("pasted_error_script_name", "error_script.py"),
                    label_visibility="collapsed",
                    help="Filename / language hint (e.g. error_script.py, runner.sh)",
                )
                st.session_state["pasted_error_script_name"] = script_lang_name

                if hdr_s2.button("📋 Paste Script", help="Paste copied error script or traceback directly from Ubuntu clipboard", use_container_width=True):
                    clip_code = grab_ubuntu_clipboard_text()
                    if clip_code.strip():
                        st.session_state["pasted_error_script_draft"] = clip_code
                        st.session_state["aisec_error_script_box"] = clip_code
                        st.toast(f"✅ Pasted {len(clip_code)} chars of script from clipboard!")
                        st.rerun()
                    else:
                        st.toast("Clipboard has no text — click inside the Error Script box below and press Ctrl+V.")

                if hdr_s3.button("🧹", help="Clear pasted script box", use_container_width=True):
                    st.session_state["pasted_error_script_draft"] = ""
                    st.session_state["aisec_error_script_box"] = ""
                    PASTED_CODE_CACHE.unlink(missing_ok=True)
                    st.rerun()

                # Pull any script pasted into the browser Ctrl+V pad if script box is empty
                if not st.session_state.get("pasted_error_script_draft") and PASTED_CODE_CACHE.exists() and PASTED_CODE_CACHE.stat().st_size > 0:
                    st.session_state["pasted_error_script_draft"] = PASTED_CODE_CACHE.read_text(encoding="utf-8", errors="replace")

                pasted_error_script = st.text_area(
                    "📜 Paste Error Script / Traceback for Debugging",
                    value=st.session_state["pasted_error_script_draft"],
                    height=155,
                    placeholder="📜 PASTE ERROR SCRIPT OR TRACEBACK HERE (Ctrl+V)...\nExample: paste broken Python (.py), Bash (.sh), SQL, JSON, or full Terminal Traceback here to find & fix all bugs!",
                    label_visibility="collapsed",
                    key="aisec_error_script_box",
                )
                st.session_state["pasted_error_script_draft"] = pasted_error_script

                # Live instant Python/Bash syntax pre-check badge under the Error Script box!
                if pasted_error_script.strip():
                    live_diag = detect_inline_code_or_traceback(pasted_error_script)
                    if "SyntaxError" in live_diag or "Root Cause" in live_diag:
                        st.warning(f"🔎 {live_diag}")
                    elif live_diag:
                        st.caption(f"✅ {live_diag}")
                    else:
                        st.caption(f"📜 Error script ready ({len(pasted_error_script.splitlines())} lines, {len(pasted_error_script)} chars)")

            with img_col:
                components.html(
                    f"""
                    <div id="pasteZone" tabindex="0"
                         style="border:1.5px dashed #38bdf8;border-radius:12px;padding:10px 12px;background:#0f172a;color:#e2e8f0;font-family:sans-serif;font-size:12.5px;cursor:pointer;display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:84px;outline:none"
                         onclick="this.focus();document.getElementById('pStatus').innerHTML='🟢 Focused! Press <b>Ctrl + V</b> now to paste Screenshot Image (or Script)...'"
                    >
                      <div id="pStatus">
                        📸 <b>Click Here & Press <kbd style="background:#1e293b;padding:2px 6px;border-radius:4px;border:1px solid #475569">Ctrl+V</kbd> to Paste Screenshot</b><br>
                        <span style="color:#94a3b8;font-size:11.5px">Or Drag & Drop <code>.png/.jpg</code> screenshot or <code>.py/.sh</code> script file here</span>
                      </div>
                      <img id="pThumb" style="display:none;max-height:68px;max-width:120px;border-radius:6px;border:1px solid #38bdf8"/>
                    </div>
                    <script>
                    const z = document.getElementById('pasteZone');
                    const stEl = document.getElementById('pStatus');
                    const th = document.getElementById('pThumb');

                    async function sendBlob(blob, kind, name) {{
                      stEl.innerHTML = '⏳ Attaching ' + name + '...';
                      try {{
                        const r = await fetch('http://127.0.0.1:{paste_port}/paste', {{
                          method: 'POST',
                          headers: {{'X-Paste-Kind': kind}},
                          body: blob
                        }});
                        if (r.ok) {{
                          if (kind === 'image') {{
                            th.src = URL.createObjectURL(blob);
                            th.style.display = 'block';
                            stEl.innerHTML = '✅ <b>Screenshot Pasted!</b> (' + Math.round(blob.size/1024) + ' KB)<br><span style="color:#34d399;font-size:11.5px">Click <b>🖼️ Find Screenshot Bug</b> or <b>🚀 Send ↑</b></span>';
                          }} else {{
                            th.style.display = 'none';
                            stEl.innerHTML = '✅ <b>Script Pasted!</b> (' + name + ', ' + blob.size + ' B)<br><span style="color:#34d399;font-size:11.5px">Click <b>🛠️ Debug Error Script</b> or <b>🚀 Send ↑</b></span>';
                          }}
                        }}
                      }} catch (err) {{
                        stEl.innerHTML = '⚠️ Paste bridge error: ' + err;
                      }}
                    }}

                    z.addEventListener('paste', async (e) => {{
                      e.preventDefault();
                      const items = (e.clipboardData || window.clipboardData).items || [];
                      for (const it of items) {{
                        if (it.type && it.type.startsWith('image/')) {{
                          const f = it.getAsFile();
                          if (f) {{ await sendBlob(f, 'image', f.name || 'pasted_screenshot.png'); return; }}
                        }}
                      }}
                      const txt = (e.clipboardData || window.clipboardData).getData('text');
                      if (txt) {{
                        await sendBlob(new Blob([txt], {{type:'text/plain'}}), 'script', 'pasted_script.py');
                      }}
                    }});

                    z.addEventListener('dragover', (e) => {{ e.preventDefault(); z.style.borderColor = '#34d399'; }});
                    z.addEventListener('dragleave', () => {{ z.style.borderColor = '#38bdf8'; }});
                    z.addEventListener('drop', async (e) => {{
                      e.preventDefault();
                      z.style.borderColor = '#38bdf8';
                      if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {{
                        const f = e.dataTransfer.files[0];
                        const isImg = f.type.startsWith('image/') || /\\.(png|jpe?g|webp|bmp)$/i.test(f.name);
                        await sendBlob(f, isImg ? 'image' : 'script', f.name);
                      }}
                    }});
                    </script>
                    """,
                    height=105,
                )

                up_any = st.file_uploader(
                    "Browse Screenshot (`.png`, `.jpg`, `.webp`) or Error Script (`.py`, `.sh`, `.txt`, `.log`):",
                    type=["png", "jpg", "jpeg", "webp", "bmp", "py", "sh", "bash", "txt", "log", "json", "yaml", "sql", "js"],
                    key="unified_single_uploader",
                    label_visibility="collapsed",
                )

            # Collect attached screenshot & error script from all sources
            attached_img_bytes: bytes | None = st.session_state.get("pasted_clip_png")
            attached_img_label = st.session_state.get("pasted_clip_label", "clipboard_screenshot.png") if attached_img_bytes else ""
            attached_code_text = pasted_error_script.strip()
            attached_code_name = script_lang_name.strip() or "pasted_error_script.py"

            if attached_img_bytes is None and PASTED_IMG_CACHE.exists() and PASTED_IMG_CACHE.stat().st_size > 64:
                attached_img_bytes = PASTED_IMG_CACHE.read_bytes()
                attached_img_label = "ctrl_v_pasted_screenshot.png"

            if not attached_code_text and PASTED_CODE_CACHE.exists() and PASTED_CODE_CACHE.stat().st_size > 0:
                attached_code_text = PASTED_CODE_CACHE.read_text(encoding="utf-8", errors="replace")
                attached_code_name = "ctrl_v_pasted_script.py"

            if up_any is not None:
                fname_low = up_any.name.lower()
                if fname_low.endswith((".png", ".jpg", ".jpeg", ".webp", ".bmp")):
                    attached_img_bytes = up_any.getvalue()
                    attached_img_label = up_any.name
                else:
                    attached_code_text = up_any.getvalue().decode("utf-8", errors="replace")
                    attached_code_name = up_any.name

            # 3. Bottom Chatbox Toolbar: Inline Model Dropdown + Clipboard Image + Latest Screenshot + Debug Script + Send!
            bar_c1, bar_c2, bar_c3, bar_c4, bar_c5 = st.columns([1.65, 0.9, 0.95, 1.15, 0.95])

            with bar_c1:
                if "inline_chatbox_model" not in st.session_state or st.session_state["inline_chatbox_model"] not in models:
                    st.session_state["inline_chatbox_model"] = models[0]
                sel_llm = st.selectbox(
                    "Chatbox Model Selector",
                    models,
                    key="inline_chatbox_model",
                    label_visibility="collapsed",
                    help="Select any downloaded/installed LLM (Vision models like gemma4 / Qwen3-VL read screenshots natively!)",
                )

            with bar_c2:
                if st.button("📋 Paste Image", help="Grab screenshot image from Ubuntu clipboard (Gtk / Wayland / X11)", use_container_width=True):
                    clip_png = grab_ubuntu_clipboard_image()
                    if clip_png:
                        st.session_state["pasted_clip_png"] = clip_png
                        st.session_state["pasted_clip_label"] = "ubuntu_clipboard.png"
                        st.toast("✅ Attached image from Ubuntu clipboard!")
                        st.rerun()
                    else:
                        st.toast("Click the dashed blue Ctrl+V box above and press Ctrl+V, or use 📸 Latest Shot!")

            with bar_c3:
                if st.button("📸 Latest Shot", help="Auto-attach newest Ubuntu PrintScreen from ~/Pictures/Screenshots", use_container_width=True):
                    ss_bytes, ss_name = grab_latest_ubuntu_screenshot()
                    if ss_bytes:
                        st.session_state["pasted_clip_png"] = ss_bytes
                        st.session_state["pasted_clip_label"] = ss_name
                        st.toast(f"✅ Attached latest screenshot: {ss_name}")
                        st.rerun()
                    else:
                        st.toast("No screenshots found in ~/Pictures/Screenshots yet.")

            with bar_c4:
                debug_script_clicked = st.button("🛠️ Debug Error Script", type="primary", use_container_width=True, help="Debug the pasted Error Script & return complete fixed code")

            with bar_c5:
                send_clicked = st.button("🚀 Send  ↑", type="primary", use_container_width=True)

            if attached_img_bytes:
                pv1, pv2 = st.columns([3.2, 0.8])
                with pv1:
                    st.image(attached_img_bytes, caption=f"🖼️ Screenshot Active for Bug Detection: {attached_img_label}", width=230)
                with pv2:
                    if st.button("✖ Clear Image", use_container_width=True):
                        st.session_state.pop("pasted_clip_png", None)
                        st.session_state.pop("pasted_clip_label", None)
                        PASTED_IMG_CACHE.unlink(missing_ok=True)
                        st.rerun()

        # Quick Action Chips below the unified chatbox
        p1, p2, p3, p4, p5, p6 = st.columns(6)
        quick_action_prompt = ""
        if debug_script_clicked or p1.button("🐞 Debug Code", use_container_width=True):
            if attached_code_text:
                extra_instr = f"Additional user note: {unified_prompt.strip()}\n\n" if unified_prompt.strip() else ""
                quick_action_prompt = (
                    f"{extra_instr}Debug the attached error script `{attached_code_name}`, explain every syntax/runtime bug clearly, "
                    "and output the COMPLETE corrected runnable script."
                )
            elif unified_prompt.strip():
                quick_action_prompt = (
                    "Find every bug in this code/traceback, explain the root cause, and output the complete fixed runnable script:\n\n"
                    + unified_prompt.strip()
                )
            else:
                st.warning("Paste your broken script or traceback into the `📜 Paste Error Script` box above first!")
        if p2.button("🖼️ Find Screenshot Bug", use_container_width=True):
            quick_action_prompt = unified_prompt.strip() or "Read every error message and UI detail in the attached screenshot, identify the exact bug, and write the complete working fix."
        if p3.button("🛡️ Security Audit", use_container_width=True):
            target_blob = unified_prompt.strip() or ("Audit attached script " + attached_code_name if attached_code_text else "(Paste script or describe target)")
            quick_action_prompt = "Audit the code/command for security vulnerabilities, injection risks, and hardening fixes:\n\n" + target_blob
        if p4.button("🕵️ OSINT Plan", use_container_width=True):
            quick_action_prompt = "Build a step-by-step passive OSINT & Parrot/Kali reconnaissance command plan for:\n\n" + (unified_prompt.strip() or "target domain / handle")
        if p5.button("⚡ Bash One-Liner", use_container_width=True):
            quick_action_prompt = "Write a clean, safe Ubuntu 24.04 Bash one-liner for:\n\n" + (unified_prompt.strip() or "check open listening ports and GPU/RAM usage")
        if p6.button("📄 Explain Output", use_container_width=True):
            quick_action_prompt = "Explain this terminal/OSINT output clearly and list the next recommended action:\n\n" + (unified_prompt.strip() or "See attached script/traceback.")

        if not cur_sess["msgs"]:
            bc1, bc2 = st.columns(2)
            with bc1:
                with st.container(border=True):
                    st.markdown("##### 📜 Paste Error Script Debugger")
                    st.caption("Paste broken Python/Bash/SQL scripts or tracebacks into the **📜 Paste Error Script** box (or click **📋 Paste Script**) → click **🛠️ Debug Error Script**.")
            with bc2:
                with st.container(border=True):
                    st.markdown("##### 🖼️ Paste Screenshot Bug Finder")
                    st.caption("Click the dashed blue **Ctrl+V Screenshot** box (or **📸 Latest Shot**) → reads UI/terminal errors via Vision LLMs (`Qwen3-VL`, `Gemma-4`) + Tesseract OCR.")

        final_q = quick_action_prompt or (unified_prompt.strip() if send_clicked else "") or (
            f"Debug `{attached_code_name}` and/or the attached screenshot, explain the root cause, and output the complete working fix."
            if (send_clicked and (attached_img_bytes or attached_code_text))
            else ""
        )

        if final_q or auto_jump_q:
            q_to_run = final_q or auto_jump_q
            att_badges = []
            if attached_img_bytes:
                att_badges.append(f"🖼️ {attached_img_label}")
            if attached_code_text:
                att_badges.append(f"📜 {attached_code_name} ({len(attached_code_text.splitlines())} lines)")

            shown_user_text = q_to_run
            if attached_code_text and attached_code_text[:60] not in q_to_run:
                shown_user_text += f"\n\n```\n# {attached_code_name}\n{attached_code_text[:4000]}\n```"

            user_entry = {
                "role": "user",
                "text": shown_user_text,
                "meta": f"Model: `{sel_llm}`" + (f" | {' + '.join(att_badges)}" if att_badges else ""),
            }
            if attached_img_bytes and len(attached_img_bytes) < 900_000:
                user_entry["img_b64"] = base64.b64encode(attached_img_bytes).decode("ascii")

            cur_sess["msgs"].append(user_entry)
            if cur_sess["title"] == "New Chat":
                first_line = q_to_run.splitlines()[0].replace("/no_think", "").strip()
                cur_sess["title"] = (first_line[:28] + "...") if len(first_line) > 28 else (first_line or "Script Debug")

            clean_mode = "Agent" if (mode_pick and "Agent" in mode_pick) else "Chat"
            with st.spinner(f"Debugging with `{sel_llm}` ({clean_mode} Mode)..."):
                res = query_multimodal_chat_llm(
                    model_choice=sel_llm,
                    history=cur_sess["msgs"][:-1],
                    user_prompt=q_to_run,
                    script_text=attached_code_text,
                    script_name=attached_code_name,
                    image_bytes=attached_img_bytes,
                    temperature=temp_val,
                    agent_mode=clean_mode,
                )
            meta_line = f"Engine: `{res['model']}` @ `{res['endpoint']}` | Mode: `{res['mode']}`"
            cur_sess["msgs"].append({
                "role": "assistant",
                "text": res["answer"],
                "meta": meta_line,
                "ocr": res.get("ocr", ""),
            })
            st.session_state["unified_box_draft"] = ""
            st.session_state["pasted_error_script_draft"] = ""
            st.session_state.pop("pasted_clip_png", None)
            st.session_state.pop("pasted_clip_label", None)
            PASTED_IMG_CACHE.unlink(missing_ok=True)
            PASTED_CODE_CACHE.unlink(missing_ok=True)
            _save_sessions(sessions)
            st.rerun()

# ==============================================================================
# TAB 5: INBUILT UBUNTU TERMINAL
# ==============================================================================
def render_inbuilt_ubuntu_terminal_tab():
    st.subheader("💻 Inbuilt Ubuntu Terminal — Run Commands, Python/Bash Scripts & Send Errors to Chat")
    if "ub_cwd" not in st.session_state:
        st.session_state["ub_cwd"] = str(SEC_DIR)
    if "ub_hist" not in st.session_state:
        st.session_state["ub_hist"] = []

    c_top1, c_top2, c_top3 = st.columns([2.2, 1.1, 1.1])
    cwd_in = c_top1.text_input("📂 Working Directory (`cwd`):", value=st.session_state["ub_cwd"])
    if Path(cwd_in).expanduser().is_dir():
        st.session_state["ub_cwd"] = str(Path(cwd_in).expanduser().resolve())
    timeout_s = c_top2.number_input("Timeout (sec):", 5, 600, 90, 15)
    if c_top3.button("🧹 Clear Terminal Output", use_container_width=True):
        st.session_state["ub_hist"] = []
        st.rerun()

    col_cmd, col_script = st.columns([1.15, 1.15])
    with col_cmd:
        st.markdown("#### ⚡ Interactive Ubuntu Bash Console")
        with st.form("ubuntu_bash_form", clear_on_submit=False):
            default_cmd = st.session_state.pop("prefill_term_cmd", "ls -la && uname -a")
            cmd_line = st.text_input("Ubuntu Bash Command (Press Enter or click Run):", value=default_cmd)
            run_bash_btn = st.form_submit_button("▶️ Run Command", type="primary", use_container_width=True)
        if run_bash_btn:
            _exec_in_ubuntu_terminal(cmd_line, int(timeout_s))
        q1, q2 = st.columns(2)
        if q1.button("📊 GPU / RAM Status", use_container_width=True):
            _exec_in_ubuntu_terminal("free -h && df -h ~", 20)
        if q2.button("🐳 Check Containers", use_container_width=True):
            _exec_in_ubuntu_terminal("docker ps -a", 20)

    with col_script:
        st.markdown("#### 📜 Scratchpad & Saved Script Runner (`.py` / `.sh`)")
        SEC_DIR.mkdir(parents=True, exist_ok=True)
        saved_scripts = sorted(list(APP_DIR.glob("*.py")) + list(SEC_DIR.rglob("*.py")) + list(SEC_DIR.rglob("*.sh")))[-25:]
        pick_s = st.selectbox("Load Existing Script:", ["✍️ Custom Scratchpad Script"] + [str(p) for p in saved_scripts])
        init_code = Path(pick_s).read_text(encoding="utf-8", errors="replace") if not pick_s.startswith("✍️") and Path(pick_s).exists() else (
            st.session_state.get("scratch_code", "#!/usr/bin/env python3\nimport platform\nprint('Host:', platform.node(), '| Arch:', platform.machine())\n")
        )
        ed_code = st.text_area("Script Editor:", value=init_code, height=145)
        s1, s2, s3 = st.columns([1.2, 1.1, 1.3])
        save_name = s1.text_input("Save As:", value=(Path(pick_s).name if not pick_s.startswith("✍️") else "custom_runner.py"), label_visibility="collapsed")
        if s2.button("▶️ Save & Run Script", type="primary", use_container_width=True):
            out_p = Path(st.session_state["ub_cwd"]) / save_name
            out_p.write_text(ed_code, encoding="utf-8")
            out_p.chmod(0o755)
            vpy = APP_DIR.parent / ".venv/bin/python"
            first_non_empty = next((ln.strip() for ln in ed_code.splitlines() if ln.strip() and not ln.strip().startswith("#")), "")
            looks_like_bash = ed_code.lstrip().startswith("#!/bin/bash") or ed_code.lstrip().startswith("#!/usr/bin/env bash") or (
                out_p.suffix == ".py" and any(first_non_empty.startswith(cmd_k) for cmd_k in ("curl ", "echo ", "sudo ", "apt ", "apt-get ", "docker ", "nmap ", "whois ", "dig "))
            )
            runner = f"bash '{out_p}'" if (out_p.suffix != ".py" or looks_like_bash) else f"'{vpy if vpy.exists() else sys.executable}' '{out_p}'"
            _exec_in_ubuntu_terminal(runner, int(timeout_s), attached_script=(out_p.name, ed_code))
        if s3.button("🐞 Send to Chatbox", use_container_width=True):
            st.session_state["chat_debug_script_name"] = save_name
            st.session_state["chat_debug_script_code"] = ed_code
            st.session_state["chat_prefill_prompt"] = f"Debug `{save_name}` and output the complete fixed runnable version:"
            st.session_state["_next_sec_tab"] = "💬 4. Interactive LLM Chat (Debug Code & Screenshots)"
            st.rerun()

    if st.session_state["ub_hist"]:
        last_item = st.session_state["ub_hist"][-1]
        if last_item["rc"] != 0:
            if st.button("🚨 Last Command Failed — Auto-Debug Error in Chatbox Now", type="primary", use_container_width=True):
                st.session_state["chat_prefill_prompt"] = f"Command `{last_item['cmd']}` failed (rc={last_item['rc']}):\n```\n{last_item['out'][-3000:]}\n```"
                st.session_state["_next_sec_tab"] = "💬 4. Interactive LLM Chat (Debug Code & Screenshots)"
                st.rerun()
        transcript = [f"({h['ts']}) {h['cwd']}$ {h['cmd']}\n{h['out']}\n[exit={h['rc']}]" for h in st.session_state["ub_hist"][-12:]]
        st.code("\n" + ("\n" + "-" * 72 + "\n").join(transcript), language="bash")

def _exec_in_ubuntu_terminal(cmd_line: str, timeout_s: int, attached_script: tuple[str, str] | None = None):
    cwd = st.session_state["ub_cwd"]
    stripped = cmd_line.strip()
    if stripped.startswith("cd ") and "&&" not in stripped and ";" not in stripped:
        target = Path(os.path.expanduser(str(Path(cwd) / stripped[3:].strip()))).resolve()
        if target.is_dir():
            st.session_state["ub_cwd"] = str(target)
            out, rc = f"Changed directory -> {target}", 0
        else:
            out, rc = f"bash: cd: {target}: No such directory", 1
    else:
        env = {**os.environ, "PYTHONPATH": f"{SEC_DIR}:{CTRL_DIR}"}
        try:
            r = subprocess.run(["bash", "-lc", f"{cmd_line}\npwd > /tmp/.ai_sec_last_cwd"],
                               cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout_s, check=False)
            out = (r.stdout + ("\n" + r.stderr if r.stderr else "")).strip()[:8000] or "(completed with zero stdout)"
            rc = r.returncode
            if Path("/tmp/.ai_sec_last_cwd").exists():
                ncwd = Path("/tmp/.ai_sec_last_cwd").read_text(encoding="utf-8").strip()
                if ncwd and Path(ncwd).is_dir():
                    st.session_state["ub_cwd"] = ncwd
        except subprocess.TimeoutExpired:
            out, rc = f"[Timeout after {timeout_s}s]", 124
    st.session_state["ub_hist"].append({
        "ts": datetime.now(IST).strftime("%H:%M:%S"), "cwd": cwd, "cmd": cmd_line, "out": out, "rc": rc,
        "script_name": attached_script[0] if attached_script else "",
        "script_code": attached_script[1] if attached_script else "",
    })

# ==============================================================================
# TAB 6: HF-STYLE 3-COLUMN MULTI-HUB MODEL DOWNLOADER (HF + LM STUDIO + UNSLOTH)
#        Select Qwen, Gemma, Mistral, Kimi/Kiwi, DeepSeek, Nemotron + GGUF +
#        Uncensored / Abliterated + Vision / Coder -> Direct Sync to Tab 4 Chatbox
# ==============================================================================
def render_direct_model_download_tab():
    models, active_ep = scan_all_installed_llms()
    is_pulling, pull_txt = get_direct_pull_progress()

    if "hf_quick_query" not in st.session_state:
        st.session_state["hf_quick_query"] = ""
    if "hf_family_sel" not in st.session_state:
        st.session_state["hf_family_sel"] = list(MODEL_FAMILY_FILTERS.keys())[0]

    # Top HF-Style Search & Multi-Family / Nature Header Bar
    with st.container(border=True):
        hf_c1, hf_c2, hf_c3, hf_c4 = st.columns([1.15, 1.85, 1.35, 1.35])
        with hf_c1:
            st.markdown("### 🤗 Model Hub")
            st.caption(f"`{len(models)}` synced to Chatbox")
        with hf_c2:
            hf_query = st.text_input(
                "🔍 Search HF / LM Studio / Unsloth by name or repo...",
                value=st.session_state["hf_quick_query"],
                placeholder="e.g. Qwen3-VL, gemma-4, mistral, kimi, deepseek, nemotron, abliterated...",
            )
        with hf_c3:
            hf_family = st.selectbox(
                "🏛️ Model Family:",
                list(MODEL_FAMILY_FILTERS.keys()),
                key="hf_family_sel",
            )
        with hf_c4:
            hf_nature = st.selectbox(
                "🧬 Nature & Format:",
                list(MODEL_NATURE_FILTERS.keys()),
                index=0,
            )

        # 1-Click Quick Family & Format Chip Bar (Qwen, Gemma, Mistral, Kimi/Kiwi, DeepSeek, Nemotron, GGUF, Uncensored/Abliterated)
        f1, f2, f3, f4, f5, f6, f7, f8 = st.columns(8)
        fam_keys = list(MODEL_FAMILY_FILTERS.keys())
        if f1.button("🌐 All", use_container_width=True):
            st.session_state["hf_quick_query"] = ""
            st.session_state["hf_family_sel"] = fam_keys[0]
            st.session_state["uncensored_chk"] = False
            st.rerun()
        if f2.button("🟣 Qwen", use_container_width=True):
            st.session_state["hf_family_sel"] = fam_keys[1]; st.rerun()
        if f3.button("💎 Gemma", use_container_width=True):
            st.session_state["hf_family_sel"] = fam_keys[2]; st.rerun()
        if f4.button("🌪️ Mistral", use_container_width=True):
            st.session_state["hf_family_sel"] = fam_keys[3]; st.rerun()
        if f5.button("🥝 Kimi/Kiwi", use_container_width=True):
            st.session_state["hf_family_sel"] = fam_keys[4]; st.rerun()
        if f6.button("🐋 DeepSeek", use_container_width=True):
            st.session_state["hf_family_sel"] = fam_keys[5]; st.rerun()
        if f7.button("🟢 Nemotron", use_container_width=True):
            st.session_state["hf_family_sel"] = fam_keys[6]; st.rerun()
        if f8.button("🔓 Abliterated", use_container_width=True):
            st.session_state["uncensored_chk"] = True
            st.session_state["hf_quick_query"] = "abliterated"
            st.rerun()

    # 3-Column HF Hub Layout: Left Source/Format Rail | Center Model Cards | Right Trending 7-Day Rail
    left_rail, center_feed, right_trending = st.columns([0.23, 0.52, 0.25], gap="medium")

    with left_rail:
        with st.container(border=True):
            st.markdown("#### 📦 Download Source Hub")
            source_filter = st.radio(
                "Select Hub:",
                [
                    "All Hubs (Hugging Face + Unsloth + LM Studio)",
                    "🤗 Hugging Face Hub",
                    "🦥 Unsloth GGUF Hub",
                    "🟣 LM Studio Community / CLI",
                ],
                index=0,
                label_visibility="collapsed",
            )
            st.divider()
            st.markdown("#### ⚙️ Format & Uncensored Filters")
            gguf_only = st.checkbox("📦 GGUF Format Only (Local Ready)", value=True)
            uncensored_only = st.checkbox("🔓 Uncensored / Abliterated Only", value=st.session_state.get("uncensored_chk", False), key="uncensored_chk")
            quant_pick = st.selectbox(
                "Quantization:",
                ["*Q4_K_M*.gguf", "*UD-Q4_K_XL*.gguf", "*Q5_K_M*.gguf", "*Q8_0*.gguf", "*.gguf"],
                index=0,
            )
            auto_load_1234 = st.checkbox("⚡ Auto-Load in :1234 & Chatbox", value=True)

        with st.container(border=True):
            st.markdown("#### ⭐ Top Publishers")
            for cr_name, cr_tag in [
                ("🦥 unsloth (Fast GGUF & VL)", "unsloth"),
                ("🔓 huihui-ai (Abliterated)", "huihui-ai"),
                ("⚡ bartowski (Nemotron/Kimi)", "bartowski"),
                ("🟣 lmstudio-community", "lmstudio-community"),
                ("🛡️ mlabonne (Uncensored)", "mlabonne"),
            ]:
                if st.button(cr_name, key=f"cr_{cr_tag}", use_container_width=True):
                    st.session_state["hf_quick_query"] = cr_tag
                    st.rerun()

        with st.container(border=True):
            st.markdown("#### ✅ Active in Tab 4 Chatbox")
            for idx_m, m_name in enumerate(models[:8], 1):
                st.caption(f"`{idx_m}.` {m_name[:26]}")

    with center_feed:
        f_top1, f_top2 = st.columns([1.75, 1.05])
        fam_short = MODEL_FAMILY_FILTERS.get(hf_family, "") or "All Families"
        f_top1.markdown(f"#### Models  •  `{fam_short}`  •  `{'GGUF' if gguf_only else 'All Formats'}`")
        sort_by = f_top2.selectbox(
            "Sort:",
            ["Trending / Most Downloads", "Most Likes ❤️", "Recently Updated 🕒"],
            label_visibility="collapsed",
        )

        if is_pulling:
            st.info("📡 **Active Model Download Running** — automatically added to Tab 4 Chatbox dropdown:")
        with st.expander(f"📥 Live Download & LM Studio Import Log ({'DOWNLOADING...' if is_pulling else 'IDLE'})", expanded=is_pulling):
            if st.button("🔄 Refresh Download Log & Sync Chatbox"):
                st.rerun()
            st.code(pull_txt, language="bash")

        with st.expander("✍️ Direct Pull Any Exact Hugging Face / Unsloth / LM Studio Repo (`org/repo`)"):
            dc1, dc2, dc3 = st.columns([1.8, 1.0, 1.1])
            custom_repo = dc1.text_input("Repo ID:", "huihui-ai/gemma-4-27b-it-abliterated-GGUF", label_visibility="collapsed")
            custom_alias = dc2.text_input("Dropdown Name:", custom_repo.split("/")[-1].lower().replace("-gguf", ""), label_visibility="collapsed")
            if dc3.button("⬇️ Pull Repo Now", type="primary", use_container_width=True):
                msg = start_direct_model_download(source_filter, custom_repo, quant_pick, custom_alias, auto_load=auto_load_1234)
                st.success(msg)

        cards = search_hf_hub_rich(
            query=hf_query,
            family_label=hf_family,
            nature_label=hf_nature,
            source_filter=source_filter,
            gguf_only=gguf_only,
            uncensored_only=uncensored_only,
            sort_by=sort_by,
            limit=16,
        )

        for c_idx, card in enumerate(cards):
            repo_id = card["id"]
            def_alias = card.get("alias") or repo_id.split("/")[-1].lower().replace("-gguf", "")
            already_installed = any(def_alias in m.lower() or repo_id.split("/")[-1].lower() in m.lower() for m in models)

            with st.container(border=True):
                mc1, mc2 = st.columns([3.1, 1.25])
                with mc1:
                    badge_installed = "  ✅ *In Chatbox*" if already_installed else ""
                    st.markdown(f"**🤗 `{repo_id}`**{badge_installed}")
                    st.caption(
                        f"🏛️ **`{card.get('family', infer_family_tag(repo_id))}`**  •  **{card['nature']}**  •  🧩 `{card['params']}`  •  "
                        f"⬇️ `{fmt_compact_num(card['downloads'])}`  •  ❤️ `{fmt_compact_num(card['likes'])}`  •  🕒 `{card['updated']}`"
                    )
                    st.caption(card.get("desc", ""))
                with mc2:
                    if already_installed:
                        if st.button("💬 Open in Chat", key=f"use_ch_{c_idx}", use_container_width=True):
                            for m in models:
                                if def_alias in m.lower():
                                    st.session_state["inline_chatbox_model"] = m
                                    break
                            st.session_state["_next_sec_tab"] = "💬 4. Interactive LLM Chat (Debug Code & Screenshots)"
                            st.rerun()
                    if st.button("⬇️ Download → Chat", key=f"dl_hf_{c_idx}", type="primary" if not already_installed else "secondary", use_container_width=True):
                        msg = start_direct_model_download(source_filter, repo_id, quant_pick, def_alias, auto_load=auto_load_1234)
                        st.success(msg)

    with right_trending:
        with st.container(border=True):
            st.markdown("#### 📈 Trending  `last 7 days`")
            st.caption("1-click filter or pull straight to Tab 4 Chatbox:")
            trending_list = fetch_hf_trending_sidebar()
            for t_i, tr in enumerate(trending_list):
                tid = tr["id"]
                st.markdown(f"**`{tid}`**")
                st.caption(f"{tr['nature']} • ⬇️ {fmt_compact_num(tr.get('downloads', 0))} • ❤️ {fmt_compact_num(tr.get('likes', 0))}")
                tb1, tb2 = st.columns(2)
                if tb1.button("🔎 Inspect", key=f"tr_f_{t_i}", use_container_width=True):
                    st.session_state["hf_quick_query"] = tid.split("/")[-1]
                    st.rerun()
                if tb2.button("⬇️ Pull", key=f"tr_p_{t_i}", use_container_width=True):
                    t_alias = tid.split("/")[-1].lower().replace("-gguf", "")
                    st.toast(start_direct_model_download("Hugging Face", tid, quant_pick, t_alias, auto_load=auto_load_1234))

        with st.container(border=True):
            st.markdown("#### 🧭 Supported Families")
            st.caption(
                "• **Qwen**: `Qwen3.8`, `Qwen3-VL`, `Qwen3-Coder`\n"
                "• **Gemma**: `Gemma-4-27B` (Vision & Abliterated)\n"
                "• **Mistral**: `Mistral-Small-3.1-24B`, `Codestral`\n"
                "• **Kimi / Kiwi**: `Kimi-VL`, `Kimi-Dev-72B`\n"
                "• **DeepSeek**: `DeepSeek-R1-32B` (+ Abliterated)\n"
                "• **Nemotron**: `Nemotron-Super-49B`, `Nano-8B`"
            )
