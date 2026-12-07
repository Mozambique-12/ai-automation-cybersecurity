# 🛡️ Security Policy & Responsible Use Guidelines

## Authorized & Defensive Use Only

**AI AUTOMATION Cybersecurity** is an open-source defensive auditing, passive OSINT verification, and code-debugging platform.
* Only run active port/web scans (`nmap`, `whatweb`, container commands) against **localhost (`127.0.0.1`)**, lab environments, or systems for which you hold **explicit written authorization**.
* Do not commit real investigation reports (`*.pdf`, `*.kml`, `arsenal_loot/`) to public repositories; `.gitignore` blocks `./data/` by default.

## Reporting a Vulnerability

If you discover a security bug (e.g., command injection, container escape, or proxy leak):
1. **Do not** open a public exploit issue before a patch is available.
2. Open a GitHub Security Advisory (`Security` -> `Report a vulnerability`) on the repository with reproduction steps and affected module/line numbers.
