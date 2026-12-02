#!/usr/bin/env bash
# Runs both reference verifiers against the vectors and checks the vectors regenerate byte for byte.
#   PYTHON=/path/to/python3   a Python with `cryptography` and `dilithium-py` (default: python3)
#   NOBLE_NODE_MODULES=...    a node_modules containing @noble/post-quantum (default: auto-detected)
# Setup for Python, once:  python3 -m venv .venv && .venv/bin/pip install cryptography dilithium-py
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
vec="$here/../vectors/manifest-vectors.json"
tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT

echo "== regenerate vectors (must be byte-identical)"
node "$here/../vectors/generar.mjs" "$tmp" 2>/dev/null
cmp -s "$tmp" "$vec" && echo "deterministic: identical" || { echo "DIFFERENT: vectors do not regenerate"; exit 1; }

echo; echo "== node verifier"
node "$here/node/verificar.mjs" "$vec"

echo; echo "== python verifier"
"${PYTHON:-python3}" -I "$here/python/verificar.py" "$vec"
