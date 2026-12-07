# 📦 Complete Installation & Deployment Guide

This guide covers installing **AI AUTOMATION Cybersecurity** from scratch on **Ubuntu 22.04 / 24.04 (`x86_64` and `ARM64` / NVIDIA DGX Spark)**, **Debian / Kali / Parrot**, **Windows WSL2**, and **Docker Compose**.

---

## 1. System Prerequisites

* **OS:** Linux (`x86_64` or `aarch64`/`arm64`), Windows 11 with WSL2 (Ubuntu 24.04), or macOS 14+.
* **Python:** Python `3.10`, `3.11`, or `3.12`.
* **Docker (Recommended for Tab 1 & Tab 2 Parrot/Kali tools):** Docker Engine `24.0+` with your user in the `docker` group (`sudo usermod -aG docker $USER`).
* **Local LLM Backend (Choose any one):**
  * [Ollama](https://ollama.com/) (`http://127.0.0.1:11434/v1`)
  * [LM Studio](https://lmstudio.ai/) (`http://127.0.0.1:1234/v1` — run `lms server start`)
  * [llama.cpp](https://github.com/ggml-org/llama.cpp) (`llama-server --port 8080`)
* **Optional System Packages (for Screenshot OCR & Clipboard Paste in Tab 4):**
  ```bash
  sudo apt-get update
  sudo apt-get install -y tesseract-ocr wl-clipboard xclip whois dnsutils nmap
  ```

---

## 2. Standard Automated Installation (Recommended)

```bash
git clone https://github.com/<your-username>/ai-automation-cybersecurity.git
cd ai-automation-cybersecurity
bash scripts/install.sh
```

What `scripts/install.sh` performs automatically:
1. Creates an isolated `.venv` Python virtual environment and installs `requirements.txt`.
2. Creates `./data/` runtime folders (excluded from Git via `.gitignore`).
3. Locks the initial **Silent Sentinel** SHA-256 golden baseline (`python3 src/sentinel_engine.py --reset-baseline`).
4. If Docker is installed, pulls and starts `aisec-parrot-node` (`parrotsec/core:latest`) and `aisec-kali-node` (`kalilinux/kali-rolling:latest`) and pre-installs `whois`, `dig`, `whatweb`, `nmap`, `theharvester`, `sherlock`, and multi-arch `phoneinfoga`.

Start the web UI:
```bash
bash scripts/run.sh
```
Visit **`http://127.0.0.1:8502`**.

---

## 3. Running as a Background `systemd` User Service (Auto-Start on Boot)

```bash
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/ai-automation-security.service << EOF
[Unit]
Description=AI AUTOMATION Cybersecurity & OSINT Suite (:8502)
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$(pwd)
Environment=PYTHONPATH=$(pwd)/src
ExecStart=$(pwd)/.venv/bin/streamlit run $(pwd)/src/security_app.py --server.address 127.0.0.1 --server.port 8502 --server.headless true
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now ai-automation-security.service
```

---

## 4. Docker Compose Deployment

To run the dashboard and both security tool sidecars via Docker Compose:

```bash
docker compose up -d --build
```
Then open **`http://127.0.0.1:8502`**.

---

## 5. Optional: Installing the Anonymity, Tor, Wi-Fi Cloak & Hardened Browser Stack (Tab 7)

Tab 7 works safely in inspection mode without root privileges. If you want full **Tor SOCKS5h (`:9050`) + `proxychains4`** routing, **Mullvad Browser / LibreWolf** RAM-only browsing, **`mat2`** forensic metadata scrubbing, and **UFW / `sysctl`** kernel hardening on Ubuntu/Debian:

```bash
sudo bash scripts/setup_anonymity_optional.sh $USER
```

> Review `scripts/setup_anonymity_optional.sh` before running on remote cloud VMs, as it enables UFW default-deny incoming (allowing SSH from RFC1918 private LAN subnets `10.0.0.0/8` and `192.168.0.0/16`).
