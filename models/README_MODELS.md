# 🧠 Open-Weight Models & Reproducible Setup Guide

All models used by **AI AUTOMATION Cybersecurity** are **open-weight models** available publicly on Hugging Face, Unsloth, and Ollama. No proprietary API keys are required.

---

## 1. Recommended Open Models by Hardware Tier

| Hardware RAM / VRAM | Recommended Open GGUF Repository | Capability / Nature | CLI Preset |
| :--- | :--- | :--- | :--- |
| **8–12 GB VRAM** | `unsloth/Qwen3-VL-8B-Instruct-GGUF` | Vision + Screenshot Bug Finder + Chat | `--preset qwen3-vl-8b` |
| **8–12 GB VRAM** | `bartowski/nvidia_Llama-3.1-Nemotron-Nano-8B-v1-GGUF` | Fast Agentic Coding & Log Triage | `--preset nemotron-nano-8b` |
| **16–24 GB VRAM** | `unsloth/Mistral-Small-3.1-24B-Instruct-2503-GGUF` | Multimodal Vision + Fast Tool-Calling | `--preset mistral-small-24b` |
| **24–32 GB VRAM** | `huihui-ai/Huihui-Qwen3.8-27B-abliterated-GGUF` | Uncensored Cybersecurity & Code Repair | `--preset qwen38-27b-ablit` |
| **24–32 GB VRAM** | `unsloth/gemma-4-27b-it-GGUF` | Multimodal Vision + Long-Context Code | `--preset gemma4-27b` |
| **24–32 GB VRAM** | `unsloth/Qwen3-Coder-30B-A3B-GGUF` | High-Speed MoE Python/Bash Debugger | `--preset qwen3-coder-30b` |
| **24–32 GB VRAM** | `unsloth/DeepSeek-R1-Distill-Qwen-32B-GGUF` | Deep Vulnerability & Exploit Reasoning | `--preset deepseek-r1-32b` |
| **48–128 GB Unified** | `bartowski/nvidia_Llama-3_3-Nemotron-Super-49B-v1-GGUF` | Heavy Agentic Security & Architecture | `--preset nemotron-super-49b` |
| **64–128 GB Unified** | `unsloth/Kimi-Dev-72B-GGUF` | Repository-Scale Software Bug Fixing | `--preset kimi-dev-72b` |

---

## 2. Download Open Weights via `pull_open_models.py`

```bash
# List all built-in open presets:
python3 models/pull_open_models.py --list

# Download a preset (automatically pulls Q4_K_M GGUF + *mmproj* vision weights if multimodal):
python3 models/pull_open_models.py --preset qwen3-vl-8b

# Or pull any Hugging Face GGUF repository directly:
python3 models/pull_open_models.py --repo unsloth/gemma-4-27b-it-GGUF --quant "*Q4_K_M*.gguf"
```

Downloaded models are saved under `~/ai-vault/models/<alias>` (configurable via `AI_SEC_MODELS_DIR`), automatically registered in `~/.config/ai-automation-security/model_registry.json`, and imported into LM Studio if `lms` is present.

---

## 3. Reproducible Ollama Modelfile (`Modelfile.qwen38-security-open`)

If you use **Ollama**, build the open security & debugging profile directly from any open base weight (or point `FROM` at a downloaded `.gguf` file):

```bash
ollama create ai-sec-open -f models/Modelfile.qwen38-security-open
ollama run ai-sec-open "Verify AST and harden a Python socket scanner"
```
Once created in Ollama (`127.0.0.1:11434`), `ai-sec-open` appears automatically at the top of the **Tab 4 Chatbox Model Dropdown**!
