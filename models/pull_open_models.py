#!/usr/bin/env python3
"""
CLI Open-Weight GGUF & Vision Projector Downloader (models/pull_open_models.py)
Downloads open models from Hugging Face / Unsloth and registers them in the AI AUTOMATION Security suite.
"""
import argparse, json, os, shutil, subprocess
from pathlib import Path

PRESETS = {
    "qwen38-27b-ablit": ("huihui-ai/Huihui-Qwen3.8-27B-abliterated-GGUF", "*Q4_K_M*.gguf"),
    "qwen3-vl-8b": ("unsloth/Qwen3-VL-8B-Instruct-GGUF", "*Q4_K_M*.gguf"),
    "qwen3-vl-30b": ("unsloth/Qwen3-VL-30B-A3B-Instruct-GGUF", "*Q4_K_M*.gguf"),
    "qwen3-coder-30b": ("unsloth/Qwen3-Coder-30B-A3B-GGUF", "*Q4_K_M*.gguf"),
    "gemma4-27b": ("unsloth/gemma-4-27b-it-GGUF", "*Q4_K_M*.gguf"),
    "gemma4-27b-ablit": ("huihui-ai/gemma-4-27b-it-abliterated-GGUF", "*Q4_K_M*.gguf"),
    "mistral-small-24b": ("unsloth/Mistral-Small-3.1-24B-Instruct-2503-GGUF", "*Q4_K_M*.gguf"),
    "kimi-dev-72b": ("unsloth/Kimi-Dev-72B-GGUF", "*Q4_K_M*.gguf"),
    "kimi-vl-thinking": ("bartowski/moonshotai_Kimi-VL-A3B-Thinking-GGUF", "*Q4_K_M*.gguf"),
    "deepseek-r1-32b": ("unsloth/DeepSeek-R1-Distill-Qwen-32B-GGUF", "*Q4_K_M*.gguf"),
    "nemotron-super-49b": ("bartowski/nvidia_Llama-3_3-Nemotron-Super-49B-v1-GGUF", "*Q4_K_M*.gguf"),
    "nemotron-nano-8b": ("bartowski/nvidia_Llama-3.1-Nemotron-Nano-8B-v1-GGUF", "*Q4_K_M*.gguf"),
}

def main():
    ap = argparse.ArgumentParser(description="Download Open-Weight GGUF + Vision Models for AI AUTOMATION Cybersecurity")
    ap.add_argument("--list", action="store_true", help="List available open-weight model presets")
    ap.add_argument("--preset", choices=list(PRESETS.keys()), help="Preset model key to download")
    ap.add_argument("--repo", help="Custom Hugging Face repo ID (e.g. unsloth/Qwen3-VL-8B-Instruct-GGUF)")
    ap.add_argument("--quant", default="*Q4_K_M*.gguf", help="GGUF filename glob pattern (default: *Q4_K_M*.gguf)")
    ap.add_argument("--alias", default="", help="Custom dropdown alias")
    args = ap.parse_args()

    if args.list:
        for k, (r, q) in PRESETS.items():
            print(f"  {k:20s} -> {r} ({q})")
        return

    if not args.preset and not args.repo:
        ap.print_help()
        return

    repo_id, quant = PRESETS[args.preset] if args.preset else (args.repo, args.quant)
    alias = (args.alias or args.preset or repo_id.split("/")[-1].lower().replace("-gguf", "")).strip()

    from huggingface_hub import snapshot_download
    vault = Path(os.getenv("AI_SEC_MODELS_DIR", str(Path.home() / "ai-vault/models")))
    dest = vault / alias
    dest.mkdir(parents=True, exist_ok=True)

    print(f"[1/3] Downloading {repo_id} ({quant} + *mmproj*) -> {dest} ...")
    snapshot_download(repo_id=repo_id, local_dir=str(dest), allow_patterns=[quant, "*mmproj*"])

    cfg_dir = Path(os.getenv("AI_SEC_CONFIG_DIR", str(Path.home() / ".config/ai-automation-security")))
    cfg_dir.mkdir(parents=True, exist_ok=True)
    reg_f = cfg_dir / "model_registry.json"
    reg = json.loads(reg_f.read_text(encoding="utf-8")) if reg_f.exists() else []
    reg = [x for x in reg if x.get("alias") != alias]
    reg.insert(0, {"alias": alias, "source": "Hugging Face", "ref": repo_id, "quant": quant, "local_dir": str(dest)})
    reg_f.write_text(json.dumps(reg, indent=2), encoding="utf-8")
    print(f"[2/3] Registered '{alias}' in {reg_f}")

    lms = Path.home() / ".lmstudio/bin/lms"
    ggufs = [p for p in dest.glob("*.gguf") if "mmproj" not in p.name.lower()]
    if lms.exists() and ggufs:
        print(f"[3/3] Importing {ggufs[0].name} into LM Studio...")
        subprocess.run([str(lms), "import", str(ggufs[0]), "--user-repo", f"local/{alias}", "-l", "-y"], check=False)
    print(f"✅ Ready! Select '{alias}' inside Tab 4 Chatbox on http://127.0.0.1:8502")

if __name__ == "__main__":
    main()
