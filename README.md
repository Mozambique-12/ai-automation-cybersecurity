# 🛡️ AI AUTOMATION Cybersecurity & OSINT Suite

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/UI-Streamlit_1.38%2B-FF4B4B.svg)](https://streamlit.io/)
[![Architecture](https://img.shields.io/badge/Arch-x86__64_%7C_ARM64_(DGX_Spark)-10B981.svg)](INSTALL.md)
[![Local LLM](https://img.shields.io/badge/Local_LLM-Ollama_%7C_LM_Studio_%7C_GGUF-8B5CF6.svg)](models/README_MODELS.md)

**AI AUTOMATION Cybersecurity** is a 100% open-source, offline-first, multi-architecture (`x86_64` & `ARM64` / NVIDIA DGX Spark) cybersecurity auditing, precision OSINT reconnaissance, multimodal code/screenshot debugging, and network-anonymity workstation built on **Python**, **Streamlit**, **Dockerized Parrot Security & Kali Linux**, and **Open-Weight Local LLMs** (`Qwen`, `Gemma-4`, `Mistral`, `Kimi`, `DeepSeek-R1`, `Nemotron`).

> **Zero Cloud Lock-In & Zero Telemetry:** All LLM inference runs locally on your own hardware via **LM Studio (`:1234`)**, **Ollama (`:11434`)**, or **llama.cpp (`:8080`)**. All security and OSINT tools execute inside isolated local containers or over optional **Tor SOCKS5h (`:9050`) + `proxychains4`** circuits.

---

## ✨ Core Architecture & 8 Integrated Tabs

| Tab | Module | Key Capabilities |
| :--- | :--- | :--- |
| **🏠 Tab 0** | **Security Home** | Real-time RAM/GPU telemetry, active LLM server binding (`32K–128K` context), Silent Sentinel status, and 1-click module quick-launch. |
| **🛡️ Tab 1** | **CyberSecurity & Silent Defense** | Dual-container security audits (**Parrot `WhatWeb`** + **Kali `Nmap`**), **Silent Sentinel** SHA-256 golden-baseline file-integrity self-healing, listening port audits, PDF export, and active IP containment. |
| **🕵️ Tab 2** | **OSINT, Maps & PDF Report** | Deduplicated multi-target OSINT for **Domains** (`dig`, `WHOIS`, X.509 TLS SANs, `crt.sh`, `theHarvester`), **Emails** (Gravatar, GitHub commits, OpenPGP keys, `MX`/`SPF` without scanning free webmail servers), **Phones** (`phonenumbers` + DoT Telecom Circle/Carrier + curated `PhoneInfoga`), **Usernames** (direct APIs + Kali `Sherlock` with stopword filtering), **Embedded Google Maps Satellite/360° & `.KML` export**, and **Zero-Dependency Multi-Page Forensic PDF 1.4 Reports** with SHA-256 evidence hashing. |
| **🚀 Tab 3** | **Auto-Script Studio** | Autonomous Python security script generator with automatic `ast.parse()` verification, sandboxed execution, and runtime self-repair loops. |
| **💬 Tab 4** | **Unified Multimodal LLM Chat & Bug Finder** | **Real-time SSE token-streaming** unified chatbox with a dedicated **Paste Error Script / Traceback** code editor (instant AST pre-check), **live `Ctrl+V` Screenshot Paste Box** (`Gtk3`/`wl-paste`/`xclip` + drag-and-drop), 60s cached model discovery (native Vision VLM + `tesseract-ocr` fallback) with an inline bottom-left model selector and 1-click **Send to Ubuntu Terminal**. |
| **💻 Tab 5** | **Inbuilt Ubuntu Terminal** | Stateful browser-based Bash console + `.py`/`.sh` script scratchpad with 1-click failed-command forwarding straight into the Tab 4 debugger. |
| **🤗 Tab 6** | **Multi-Hub Open Model Portal** | 3-column Hugging Face / Unsloth / LM Studio downloader with live search, 1-click family chips (**Qwen, Gemma, Mistral, Kimi/Kiwi, DeepSeek, Nemotron**), and **GGUF / Uncensored-Abliterated / Vision / Coder** filters that auto-populate Tab 4's model dropdown. |
| **🕵️‍♂️ Tab 7** | **Anonymity, IP/Wi-Fi Cloak & Anti-Forensic** | Optional **Tor SOCKS5h (`:9050`) + `proxychains4`** routing for OSINT and Parrot/Kali containers (while exempting `127.0.0.1` local LLMs), 1-click Tor exit-IP rotation, NetworkManager Wi-Fi MAC randomization + DHCP hostname hiding, RAM-only (` /dev/shm`) **Mullvad / LibreWolf** browser launcher, `mat2` metadata stripper, and `shred` artifact wiper. |

---

## 🗂️ Repository Structure

```text
ai-automation-cybersecurity/
├── README.md                          # Project overview, architecture & usage guide
├── INSTALL.md                         # Detailed multi-platform installation instructions
├── CONTRIBUTING.md                    # Open-source contribution guidelines
├── SECURITY.md                        # Responsible use & vulnerability disclosure policy
├── LICENSE                            # Apache-2.0 Open-Source License
├── requirements.txt                   # Python dependencies
├── pyproject.toml                     # Python project metadata & tooling config
├── Dockerfile                         # Container image for the Streamlit suite
├── docker-compose.yml                 # 1-command stack (Dashboard + Parrot + Kali sidecars)
├── .env.example                       # Configurable environment variables
├── .github/workflows/ci.yml           # Automated AST, smoke-test & PII-leak CI workflow
├── models/
│   ├── README_MODELS.md               # Open-weight model catalog & VRAM sizing guide
│   ├── Modelfile.qwen38-security-open # Reproducible open Ollama Modelfile
│   └── pull_open_models.py            # CLI GGUF + Vision mmproj downloader (HF / Unsloth)
├── scripts/
│   ├── install.sh                     # Automated venv + Parrot/Kali Docker setup
│   ├── run.sh                         # Starts the suite on http://127.0.0.1:8502
│   └── setup_anonymity_optional.sh    # Optional system-level Tor, UFW, MAC cloak & browsers
├── src/
│   ├── security_app.py                # Main 8-tab Streamlit dashboard (:8502)
│   ├── extensions_hub.py              # Unified Chat/Screenshot Debugger, Terminal & Model Hub
│   ├── osint_geo_bridge.py            # OSINT, Telecom Circle & Google Earth/Maps KML engine
│   ├── osint_pdf_builder.py           # Pure-Python multi-page PDF 1.4 forensic report generator
│   ├── arsenal_full_bridge.py         # Timeout-hardened Parrot & Kali container bridge
│   ├── anonymity_shield.py            # Tor SOCKS5h, Wi-Fi MAC cloak & forensic scrubber
│   ├── sentinel_engine.py             # SHA-256 golden baseline integrity watchdog
│   ├── auto_script_studio.py          # Self-debugging Python security script studio
│   └── model_pull_hub.py              # Hardware RAM/GPU detector & local LLM binder
└── tests/
    └── test_smoke.py                  # Automated unit & AST verification suite
```

---

## 🚀 Quickstart (3 Commands on Ubuntu / Debian / WSL2)

```bash
# 1. Clone the repository
git clone https://github.com/<your-username>/ai-automation-cybersecurity.git
cd ai-automation-cybersecurity

# 2. Create virtual environment, install dependencies & start Parrot/Kali containers
bash scripts/install.sh

# 3. Launch the dashboard at http://127.0.0.1:8502
bash scripts/run.sh
```

Open **`http://127.0.0.1:8502`** in your browser.

---

## 🧠 Open-Weight Model Setup (100% Open & Reproducible)

This project works out-of-the-box with **any** local OpenAI-compatible server (`http://127.0.0.1:1234/v1` for LM Studio, `http://127.0.0.1:11434/v1` for Ollama, or `http://127.0.0.1:8080/v1` for `llama-server`).

### Option A — Pull Directly Inside Tab 6 (`🤗 6. Model Hub`)
Open Tab 6 in the UI, choose a model family (**Qwen**, **Gemma-4**, **Mistral**, **Kimi**, **DeepSeek**, **Nemotron**) and click **`⬇️ Download → Chat`**.

### Option B — Build the Open Security Model in Ollama (`models/Modelfile.qwen38-security-open`)
```bash
# Pull an open-weight base model and build the custom security/debugger profile:
ollama pull qwen2.5-coder:14b
ollama create ai-sec-open -f models/Modelfile.qwen38-security-open
```

### Option C — Pull Open GGUF + Vision Weights via CLI (`models/pull_open_models.py`)
```bash
# Pulls Q4_K_M GGUF (and *mmproj* vision weights for multimodal models) from Hugging Face / Unsloth:
.venv/bin/python models/pull_open_models.py --preset qwen3-vl-8b
# Or pull the 27B abliterated security model (recommended for >=24 GB VRAM / 64+ GB unified RAM):
.venv/bin/python models/pull_open_models.py --repo huihui-ai/Huihui-Qwen3.8-27B-abliterated-GGUF
```

See [`models/README_MODELS.md`](models/README_MODELS.md) for the complete hardware sizing matrix (8 GB GPUs up to 128 GB unified-memory systems).

---

## 🧪 Running Verification Tests

```bash
pytest -v
# or with standard library unittest:
python3 -m unittest discover -s tests -v
```

---

## ⚖️ Legal & Ethical Use Notice

This software and its open-weight model configurations are released strictly for **authorized cybersecurity auditing, defensive perimeter hardening, educational training, CTF research, and passive OSINT investigations** on assets you own or have explicit written permission to test. Users are solely responsible for complying with all applicable local, national, and international laws. See [`SECURITY.md`](SECURITY.md) for details.

---

## 📄 License

Released openly under the **[Apache License 2.0](LICENSE)** — free for commercial, academic, personal, and community auditing, modification, and redistribution.
