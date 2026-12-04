#!/usr/bin/env bash
# Run the RAT Flea Cortex POC locally without Docker.
set -euo pipefail
cd "$(dirname "$0")/../backend"
if [ ! -d .venv ]; then
  python3 -m venv .venv
  . .venv/bin/activate
  pip install -r requirements.txt
else
  . .venv/bin/activate
fi
echo "RAT Flea Cortex -> http://localhost:${CORTEX_PORT:-8000}  (docs at /api/docs)"
exec uvicorn app.main:app --host 0.0.0.0 --port "${CORTEX_PORT:-8000}"
