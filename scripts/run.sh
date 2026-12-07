#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

PORT="${AI_SEC_PORT:-8502}"
export PYTHONPATH="${ROOT_DIR}/src"
export AI_SEC_DATA_DIR="${AI_SEC_DATA_DIR:-${ROOT_DIR}/data}"

if [ -x ".venv/bin/streamlit" ]; then
  exec .venv/bin/streamlit run src/security_app.py --server.address 127.0.0.1 --server.port "${PORT}"
else
  exec python3 -m streamlit run src/security_app.py --server.address 127.0.0.1 --server.port "${PORT}"
fi
