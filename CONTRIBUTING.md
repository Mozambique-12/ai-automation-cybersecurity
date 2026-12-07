# 🤝 Contributing to AI AUTOMATION Cybersecurity

Thank you for helping audit, improve, and expand **AI AUTOMATION Cybersecurity**!

## How to Contribute

1. **Fork & Clone** the repository:
   ```bash
   git clone https://github.com/<your-username>/ai-automation-cybersecurity.git
   cd ai-automation-cybersecurity
   ```
2. **Create a Feature Branch**:
   ```bash
   git checkout -b feat/your-feature-name
   ```
3. **Follow Security & Privacy Hygiene**:
   * Never commit personal phone numbers, email addresses, API keys, `.gguf` weights, or live scan outputs (`data/`, `*.pdf`, `*.kml`).
   * Keep all external tool calls bounded with explicit timeouts (`timeout -k 3`) and `subprocess.TimeoutExpired` handlers.
   * Ensure both `x86_64` and `arm64` (`aarch64`) Linux architectures remain supported.
4. **Run the Automated Test Suite Before Submitting**:
   ```bash
   python3 -m unittest discover -s tests -v
   ```
5. **Open a Pull Request** describing the root problem, architectural change, and test output.
