#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

echo "=== [1/4] Creating Python Virtual Environment (.venv) ==="
python3 -m venv .venv
.venv/bin/pip install --upgrade pip -q
.venv/bin/pip install -r requirements.txt -q

echo "=== [2/4] Initializing Git-Ignored Runtime Data Directory (./data) ==="
mkdir -p data/osint_reports data/arsenal_loot data/geo_exports data/saved_states
PYTHONPATH="${ROOT_DIR}/src" .venv/bin/python src/sentinel_engine.py --reset-baseline

echo "=== [3/4] Checking Optional Parrot Security & Kali Linux Docker Sidecars ==="
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  for PAIR in "aisec-parrot-node:parrotsec/core:latest" "aisec-kali-node:kalilinux/kali-rolling:latest"; do
    CNAME="${PAIR%%:*}"
    IMG="${PAIR#*:}"
    if ! docker inspect "${CNAME}" >/dev/null 2>&1; then
      echo "  -> Starting ${CNAME} (${IMG})..."
      docker run -d --name "${CNAME}" --network host "${IMG}" sleep infinity || true
    else
      docker start "${CNAME}" >/dev/null 2>&1 || true
    fi
  done
else
  echo "  [Note] Docker daemon not accessible; tools will auto-fallback to host binaries until Docker is started."
fi

echo "=== [4/4] Running Automated Verification Suite ==="
PYTHONPATH="${ROOT_DIR}/src" .venv/bin/python -m unittest discover -s tests -v

echo ""
echo "✅ Installation complete! Launch the suite anytime with:"
echo "   bash scripts/run.sh"
