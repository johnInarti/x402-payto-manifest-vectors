#!/usr/bin/env bash
# Runs the three verifiers (Node, Python, Rust) against the vectors, checks the vectors regenerate byte for
# byte, and then runs each verifier in four SABOTAGE modes to prove the vectors catch those shortcuts.
#   PYTHON=/path/to/python3   a Python with `cryptography` and `dilithium-py` (default: python3)
#   CARGO_TARGET_DIR=/path    where cargo builds the Rust verifier (default: verificador/rust/target)
# Setup for Python, once:  python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
vec="$here/../vectors/manifest-vectors.json"
py="${PYTHON:-python3}"
tmp="$(mktemp)"; out="$(mktemp)"; fails="$(mktemp -d)"; trap 'rm -rf "$tmp" "$out" "$fails"' EXIT

echo "== regenerate vectors (must be byte-identical)"
node "$here/../vectors/generar.mjs" "$tmp" 2>/dev/null
cmp -s "$tmp" "$vec" && echo "deterministic: identical" || { echo "DIFFERENT: vectors do not regenerate"; exit 1; }

echo; echo "== node verifier"
node "$here/node/verificar.mjs" "$vec"

echo; echo "== python verifier"
"$py" -I "$here/python/verificar.py" "$vec"

echo; echo "== rust verifier (cargo build --release --locked)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$here/rust/target}"
cargo build --quiet --release --locked --manifest-path "$here/rust/Cargo.toml"
rs="$CARGO_TARGET_DIR/release/verificar"
"$rs" "$vec"

# Negative self-test. Each sabotaged verifier MUST exit non-zero and MUST fail at least the listed cases.
#   collapse-rollback    reports a cold, DNS-only floor as verified / rollback checked (flattens the two fields)
#   missing-key-as-min0  treats a missing key record as min=0 instead of stopping at step 6
#   unverified-record-accuses  counts an unverifiable key record against the payTo (refused)
#   unsupported-accuses  on an unsupported v or alg, overrides the client's #4524 result and refuses the payTo
sabotage() {
  local mode="$1" name="$2"; shift 2
  local must_fail="$*" status=0
  case "$name" in
    node)   X402_SABOTAGE="$mode" node "$here/node/verificar.mjs" "$vec" >"$out" || status=$? ;;
    python) X402_SABOTAGE="$mode" "$py" -I "$here/python/verificar.py" "$vec" >"$out" || status=$? ;;
    rust)   "$rs" "$vec" --sabotage="$mode" >"$out" || status=$? ;;
  esac
  grep -E '^(FAIL|  FAIL)' "$out" | cut -c1-140 || true
  tail -1 "$out"
  [ "$status" -ne 0 ] || { echo "SABOTAGE NOT CAUGHT: $name/$mode exited 0"; exit 1; }
  for id in $must_fail; do
    grep -qE "^FAIL  $id " "$out" || { echo "SABOTAGE NOT CAUGHT: $name/$mode did not fail $id"; exit 1; }
  done
  grep -E '^FAIL ' "$out" | awk '{print $2}' | sort >"$fails/$mode.$name"
  echo "sabotage $mode caught by the vectors ($name fails: $(grep -cE '^FAIL ' "$out") cases, including: $must_fail)"
}
COLLAPSE="valid-v7-cold-dns-floor rollback-v5-cold-min-lowered complete-absent-excluded-cold rollback-cold-then-warm"
MIN0="rollback-v5-cold-no-floor rollback-v5-warm-no-floor no-key-record stripped-record-with-valid-4524-proof"
ACCUSE="stripped-record-with-valid-4524-proof"
UNSUPPORTED="unknown-alg-with-valid-4524-proof unknown-version-with-valid-4524-proof"
for name in node python rust; do
  echo; echo "== SABOTAGE collapse-rollback ($name): must FAIL"
  sabotage collapse-rollback "$name" $COLLAPSE
  echo; echo "== SABOTAGE missing-key-as-min0 ($name): must FAIL"
  sabotage missing-key-as-min0 "$name" $MIN0
  echo; echo "== SABOTAGE unverified-record-accuses ($name): must FAIL"
  sabotage unverified-record-accuses "$name" $ACCUSE
  echo; echo "== SABOTAGE unsupported-accuses ($name): must FAIL"
  sabotage unsupported-accuses "$name" $UNSUPPORTED
done
# The three verifiers must fail exactly the same cases under each sabotage, not just "at least the listed ones".
echo; echo "== sabotage failure sets: node, python and rust must be identical"
for mode in collapse-rollback missing-key-as-min0 unverified-record-accuses unsupported-accuses; do
  for name in python rust; do
    cmp -s "$fails/$mode.node" "$fails/$mode.$name" || { echo "SABOTAGE SETS DIFFER: $mode node vs $name"; diff "$fails/$mode.node" "$fails/$mode.$name" || true; exit 1; }
  done
  echo "$mode: identical ($(tr '\n' ' ' <"$fails/$mode.node"))"
done

echo; echo "all checks passed: all three verifiers reproduce every vector, and all four sabotages are caught"
