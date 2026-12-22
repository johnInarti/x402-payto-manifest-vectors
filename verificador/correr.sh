#!/usr/bin/env bash
# Runs the three verifiers (Node, Python, Rust) against the vectors, checks the vectors regenerate byte for
# byte, and then runs each verifier in fourteen SABOTAGE modes to prove the vectors catch those shortcuts.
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

# Negative self-test. Each sabotaged verifier MUST exit non-zero and MUST fail EXACTLY the listed cases (no more,
# no fewer), and the three verifiers must fail the same set.
#   collapse-rollback    reports a cold, DNS-only floor as verified / rollback checked (flattens the two fields)
#   missing-key-as-min0  treats a missing key record as min=0 instead of stopping at step 6
#   unverified-record-accuses  counts an unverifiable key record against the payTo (refused)
#   unsupported-accuses  on an unsupported v or alg, overrides the client's #4524 result and refuses the payTo
#   manifest-overrides-4524  v1.3.0 combining: only not-checked takes the #4524 result (D1)
#   schema-before-version    v1.3.0 order: the v1 schema before the version check (C1)
#   not-checked-resets-floor  a fetch that ends without passing steps 1-8 clears highest_seen ("Client state")
#   floor-skipped        v1.4.0 behaviour: a warm or pinned client stopped at step 6 or 7 keeps rollback not-checked (D2)
#   floor-unverifiable-accuses  lets floor-unverifiable leak into a binding mismatch (D2)
#   floor-unverifiable-cold     applies floor-unverifiable to a cold client, which has no floor (D2; guards case 36)
#   floor-unverifiable-body-side  applies floor-unverifiable at steps 3 and 5 too (D2)
#   floor-unreadable-as-cold  treats a stored floor it can't read as no floor (cold) ("Client state", unreadable floor)
#   other-4524-accuses   a #4524 result other than verified or mismatch (malformed, absent, unchecked) counts as mismatch
#   other-4524-dropped   a #4524 result other than verified or mismatch is ignored, as if the client had none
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
  grep -E '^FAIL ' "$out" | awk '{print $2}' | sort >"$fails/$mode.$name"
  printf '%s\n' $must_fail | sort >"$fails/$mode.expected"
  cmp -s "$fails/$mode.expected" "$fails/$mode.$name" || {
    echo "SABOTAGE SET WRONG: $name/$mode must fail exactly: $must_fail"; diff "$fails/$mode.expected" "$fails/$mode.$name" || true; exit 1; }
  echo "sabotage $mode caught by the vectors ($name fails exactly $(wc -l <"$fails/$mode.$name" | tr -d ' ') cases: $must_fail)"
}
# v1.5.0: plus the four unreadable-highest_seen cases (their only usable floor is DNS min) and the null/absent guards.
COLLAPSE="valid-v7-cold-dns-floor rollback-v5-cold-min-lowered complete-absent-excluded-cold rollback-cold-then-warm floor-unreadable-highest-seen-string floor-unreadable-highest-seen-negative floor-unreadable-highest-seen-fraction floor-unreadable-highest-seen-too-large floor-null-is-cold floor-absent-is-cold"
# v1.5.0: the two new step-6 vectors (D2) are caught by these two modes as well. v1.5.1: so are the three stripped
# records next to a malformed, absent or unchecked #4524 result.
NEW4524="stripped-record-with-malformed-4524-proof stripped-record-with-absent-4524-proof stripped-record-with-unchecked-4524-proof"
MIN0="rollback-v5-cold-no-floor rollback-v5-warm-no-floor no-key-record stripped-record-with-valid-4524-proof record-duplicate-tag record-two-valid warm-not-checked-keeps-floor floor-unverifiable-warm-with-valid-4524-proof floor-unverifiable-pinned-no-key-record floor-unreadable-step6-with-valid-4524-proof $NEW4524"
ACCUSE="stripped-record-with-valid-4524-proof no-key-record rollback-v5-cold-no-floor rollback-v5-warm-no-floor record-duplicate-tag record-two-valid warm-not-checked-keeps-floor floor-unverifiable-warm-with-valid-4524-proof floor-unverifiable-pinned-no-key-record floor-unreadable-step6-with-valid-4524-proof $NEW4524"
UNSUPPORTED="unknown-alg-with-valid-4524-proof unknown-version-with-valid-4524-proof v2-renamed-fields-with-valid-4524-proof"
# The six D1 vectors, plus k-not-base64url-with-valid-4524-proof, which also relies on D1 rule 4, and (v1.5.0) the
# two new step-7 vectors with a #4524 proof, which rely on rule 4 too.
OVERRIDES="malformed-with-4524-mismatch bad-signature-with-4524-mismatch origin-mismatch-with-4524-mismatch not-listed-with-4524-mismatch verified-with-4524-mismatch bad-signature-with-valid-4524-proof k-not-base64url-with-valid-4524-proof floor-unverifiable-pinned-bad-key-with-valid-4524-proof cold-bad-key-with-valid-4524-proof"
SCHEMAFIRST="v2-renamed-fields v2-renamed-fields-with-valid-4524-proof v2-minimal"
# The two "Client state" vectors, plus rollback-cold-then-warm: its step 2 is refused-rollback, which also did not
# pass steps 1-8, so the floor is cleared there and step 3 comes back cold.
RESETS="warm-not-checked-keeps-floor refused-fetch-keeps-floor rollback-cold-then-warm"
# D2 (v1.5.0). Every case the rule changes: warm or pinned, stopped at step 6 (no valid key record) or step 7
# (refused-signature). Cases 1 to 79 that change, plus the three new warm or pinned D2 vectors.
D2_CHANGED="tampered-entry wrong-key no-key-record alg-mismatch mldsa65-key-hash-mismatch mldsa65-tampered rollback-v5-warm-no-floor bad-signature-with-4524-mismatch bad-signature-with-valid-4524-proof k-not-base64url k-wrong-length h-without-pub h-not-sha256 k-not-base64url-with-valid-4524-proof record-duplicate-tag record-two-valid warm-not-checked-keeps-floor"
SKIPPED="$D2_CHANGED floor-unverifiable-warm-with-valid-4524-proof floor-unverifiable-pinned-no-key-record floor-unverifiable-pinned-bad-key-with-valid-4524-proof"
# The leak into binding: every changed case except bad-signature-with-4524-mismatch, whose binding is already the
# #4524 mismatch (rule 1). floor-unverifiable-warm-with-valid-4524-proof is the stripped record next to a valid payTo.
LEAK="$(printf '%s\n' $SKIPPED | grep -vx bad-signature-with-4524-mismatch | tr '\n' ' ')"
# Cold clients stopped at step 6 or 7: case 36 must stay plain not-checked (no-key-record). v1.5.1: the three new
# stripped records are cold too.
COLD="rollback-v5-cold-no-floor stripped-record-with-valid-4524-proof cold-bad-key-with-valid-4524-proof $NEW4524"
# Warm clients stopped at step 3 or 5 (unsupported v or alg) must stay not-checked.
BODYSIDE="unknown-alg unknown-version unknown-alg-with-valid-4524-proof unknown-version-with-valid-4524-proof v2-renamed-fields v2-renamed-fields-with-valid-4524-proof v2-minimal"
# Unreadable floor: every case with a stored floor that isn't an integer in 0..2^53-1 (the null/absent guards pass).
UNREADABLE="floor-unreadable-highest-seen-string floor-unreadable-highest-seen-negative floor-unreadable-highest-seen-fraction floor-unreadable-highest-seen-too-large floor-unreadable-pinned-string floor-unreadable-step6-with-valid-4524-proof"
# v1.5.1 (Ryan Gillespie, Optitransfer): #4524 results other than verified or mismatch. Counting them as mismatch
# fails all three new cases. Ignoring them fails only malformed and absent: on a stripped record, no #4524 result
# already gives binding unchecked, so the unchecked case can't tell "passed through" from "ignored".
OTHER_ACCUSES="$NEW4524"
OTHER_DROPPED="stripped-record-with-malformed-4524-proof stripped-record-with-absent-4524-proof"
MODES="collapse-rollback missing-key-as-min0 unverified-record-accuses unsupported-accuses manifest-overrides-4524 schema-before-version not-checked-resets-floor floor-skipped floor-unverifiable-accuses floor-unverifiable-cold floor-unverifiable-body-side floor-unreadable-as-cold other-4524-accuses other-4524-dropped"
cases_for() {
  case "$1" in
    collapse-rollback) echo $COLLAPSE ;; missing-key-as-min0) echo $MIN0 ;; unverified-record-accuses) echo $ACCUSE ;;
    unsupported-accuses) echo $UNSUPPORTED ;; manifest-overrides-4524) echo $OVERRIDES ;; schema-before-version) echo $SCHEMAFIRST ;;
    not-checked-resets-floor) echo $RESETS ;; floor-skipped) echo $SKIPPED ;; floor-unverifiable-accuses) echo $LEAK ;;
    floor-unverifiable-cold) echo $COLD ;; floor-unverifiable-body-side) echo $BODYSIDE ;;
    floor-unreadable-as-cold) echo $UNREADABLE ;;
    other-4524-accuses) echo $OTHER_ACCUSES ;; other-4524-dropped) echo $OTHER_DROPPED ;;
  esac
}
for name in node python rust; do
  for mode in $MODES; do
    echo; echo "== SABOTAGE $mode ($name): must FAIL"
    sabotage "$mode" "$name" $(cases_for "$mode")
  done
done
# The three verifiers must fail exactly the same cases under each sabotage.
echo; echo "== sabotage failure sets: node, python and rust must be identical"
for mode in $MODES; do
  for name in python rust; do
    cmp -s "$fails/$mode.node" "$fails/$mode.$name" || { echo "SABOTAGE SETS DIFFER: $mode node vs $name"; diff "$fails/$mode.node" "$fails/$mode.$name" || true; exit 1; }
  done
  echo "$mode: identical ($(tr '\n' ' ' <"$fails/$mode.node"))"
done

echo; echo "all checks passed: all three verifiers reproduce every vector, and all fourteen sabotages fail exactly their cases"
