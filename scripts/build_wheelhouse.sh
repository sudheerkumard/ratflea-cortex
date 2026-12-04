#!/usr/bin/env bash
# RAT Flea Cortex — build an offline Python wheelhouse for air-gapped / TLS-inspected
# customer networks. Run ONCE on a host (or CI) that can reach PyPI or your mirror.
# Downloads into backend/vendor/wheels so `docker compose build` needs no network.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p backend/vendor/wheels
echo "Downloading wheels for linux (python:3.12-slim) into backend/vendor/wheels ..."

# Use the same base image as the build so wheels match the target platform/ABI.
docker run --rm \
  -v "$PWD/backend:/w" -w /w \
  ${PIP_INDEX_URL:+-e PIP_INDEX_URL="$PIP_INDEX_URL"} \
  ${PIP_TRUSTED_HOST:+-e PIP_TRUSTED_HOST="$PIP_TRUSTED_HOST"} \
  python:3.12-slim \
  sh -c 'pip download -r requirements.txt -d vendor/wheels \
           ${PIP_INDEX_URL:+--index-url "$PIP_INDEX_URL"} \
           $(for h in ${PIP_TRUSTED_HOST:-}; do printf -- "--trusted-host %s " "$h"; done)'

echo "Done: $(ls backend/vendor/wheels | wc -l) files in backend/vendor/wheels"
echo "Now build offline anywhere:  docker compose build   (installs with --no-index)"
