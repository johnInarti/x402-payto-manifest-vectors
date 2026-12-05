# Changelog

## v1.4.0 (2026-12-05)

The decisions published in [x402-foundation/x402#4564 (comment 7405148434)](https://github.com/x402-foundation/x402/issues/4564#issuecomment-7405148434) on the open items of `AMBIGUEDADES.md`, plus the new D1 and the "Client state" section. No objections were raised there. Besides the three verifiers in this repo, two independent implementations reproduce all 79 cases and stay at 41/41 on v1.3.0: x402-trust-guard (JavaScript, benmcalillycreative/x402-trust-board@c73eeca) and the Go verifier in x402-foundation/x402#4575.

Still open: D2 in `AMBIGUEDADES.md` (a warm client's floor bypassed when the key record can't be checked), planned for v1.5.0 with its own vectors and sabotage. It changes no result in v1.4.0.

### Changed (rules in `PROPOSAL.md`)

- **D1, new section "Combining with #4524".** (1) A #4524 `mismatch` is never lifted; (2) only `refused-rollback` and `excluded` add a mismatch; (3) `verified` and `not-checked-cold-floor` give `verified`; (4) everything else passes the #4524 result through, or keeps the table's `binding` without one. New outcome `binding-mismatch` when rule 1 overrides a manifest that verified: SHOULD NOT pay without confirmation, rollback `checked` or `not-checked-cold-floor`, `highest_seen` still updated. In v1.3.0 only `not-checked` took the #4524 result, so a web-server-only attacker serving `{` turned a #4524 `mismatch` into `malformed`.
- **C1, version before schema.** Step 2 checks size, strict JSON and an integer `v`; step 3 gives `not-checked` for any `v` ≠ 1 without reading anything else; only then the v1 schema applies.
- **C2.** No `witnessed` freshness. A witness checkpoint is one source of `pinned_floor`; an optional, informative `floor_source` never changes the result.
- **C4, selector grammar.** `[a-z0-9_-]{1,63}` after ASCII lowercasing, no trailing dot, whole-string match.
- **B4/B3.** Step 7 is ordered `alg-mismatch`, `key-hash-mismatch` (also an `h=` without `pub` or not `sha256:`), `bad-key` (new reason: a `k=` that doesn't decode as base64url to 32 bytes for Ed25519 or 1,952 for ML-DSA-65), `bad-signature`.
- **A1.** `issued_at` takes an optional fraction of 1 to 9 ASCII digits and must be a real calendar date. **A2.** Every number is an integer in 0..2^53−1, written without a sign. **A3.** At most 65,536 bytes; a larger body is `refused-malformed` with the new reason `too-large`, before parsing. **A6.** An ABNF for the key record: tag names case-insensitive, a repeated tag invalidates the record, `v=` anywhere, "exactly one" counts valid records only.
- Every pattern is a whole-string ASCII match. The reason codes of the refusals are now listed in the outcomes table.
- **New section "Client state".** `highest_seen` is persisted durably before the payment is signed, and shared by everything that signs for the same paying identity. A client that can't persist it is cold and MUST report `dns-only`. It is keyed by the origin of the fetched resource URL (never the body's `origin`), so `https://a.example.com` and `https://a.example.com:8443` have different floors and share the DNS record and `min`. It is per origin, not per network. Only steps 1 to 8 passing update it, and nothing lowers or clears it. Derived state, such as an exclusion set, MUST NOT be cached apart from its manifest. No earlier rule changes: step 6 and the update rule already gave these results.

### Fixed (verifiers)

- Python: every regex now uses `re.fullmatch` with `re.ASCII`. With `re.match` and `$`, v1.3.0 accepted a selector `s1\n`, an `issued_at` ending in a newline and a `network` ending in a newline.
- Node and Python: ASCII lowercasing of `kid` (v1.3.0 used Unicode lowercasing, which turns KELVIN SIGN into `k`); the underscore in selectors; the size limit; the record grammar (a repeated tag kept the last value); `min` limited to 2^53−1.
- Rust: negative numbers in unknown members; any fraction length and impossible dates in `issued_at`; selectors with control characters or over 63 characters; case-sensitive tag names and `v=` required first; `h=` checked at step 6 instead of step 7; `too-large` instead of `schema`.

### Added

- 38 vectors, cases 42 to 79: D1 (7), C1 (7), C4 (5), B4/B3 (5), A1 (3), A2 (1), A3 (2), A6 (5), `network-trailing-newline`, and the two "Client state" vectors. The ids are listed in `README.md`.
- Cases 78 `warm-not-checked-keeps-floor` and 79 `refused-fetch-keeps-floor`, two-step vectors from a warm client (`highest_seen` 7). Step 1 is v7 with the key record stripped (`not-checked` / `no-key-record`), or `{` at the manifest path (`refused-malformed` / `invalid-json`); `highest_seen` stays 7. Step 2 serves the restored v5 with DNS `min` 5: `refused-rollback` / `below-highest-seen`.
- Sabotage `manifest-overrides-4524` (the v1.3.0 combining rule) in all three verifiers. It fails the six D1 vectors that change under the new rule (all but `excluded-with-valid-4524-proof`) and `k-not-base64url-with-valid-4524-proof`, which relies on rule 4 too. Measured: it fails exactly seven cases, `malformed-with-4524-mismatch`, `bad-signature-with-4524-mismatch`, `origin-mismatch-with-4524-mismatch`, `not-listed-with-4524-mismatch`, `verified-with-4524-mismatch`, `bad-signature-with-valid-4524-proof` and `k-not-base64url-with-valid-4524-proof`.
- Sabotage `schema-before-version` (the v1.3.0 order): fails exactly `v2-renamed-fields`, `v2-renamed-fields-with-valid-4524-proof` and `v2-minimal`.
- Sabotage `not-checked-resets-floor` in all three verifiers: a fetch that ends without passing steps 1 to 8 clears `highest_seen`. It fails exactly three cases: the two new vectors and `rollback-cold-then-warm`, whose step 2 is a `refused-rollback`, which also doesn't pass step 8, so the floor is cleared there and step 3 comes back `not-checked-cold-floor` instead of `verified`.
- `verificador/correr.sh` now requires every sabotage to fail **exactly** its listed cases, not just at least those, and the same set in all three verifiers.

### Results

- 79 vectors; cases 1 to 41 byte-identical to v1.3.0 (no decision changes any of them), and cases 42 to 77 unchanged by the two "Client state" vectors.
- Node: 79/79. Python: 79/79. Rust: 79/79.
- Sabotage sets, identical in all three verifiers: `collapse-rollback` 4, `missing-key-as-min0` 7 and `unverified-record-accuses` 7 (each adds `record-duplicate-tag`, `record-two-valid` and `warm-not-checked-keeps-floor`, whose step 1 strips the key record), `unsupported-accuses` 3 (adds `v2-renamed-fields-with-valid-4524-proof`), `manifest-overrides-4524` 7, `schema-before-version` 3, `not-checked-resets-floor` 3.
- Before the fixes, the v1.3.0 verifiers reproduced 59/77 (Node), 56/77 (Python) and 56/77 (Rust).

## v1.3.0 (2026-12-04)

### Added

- A third verifier, in Rust (`verificador/rust`), written from the text of `PROPOSAL.md` and only then compared with the Node and Python verifiers. Its own strict JSON parser and JCS, `ed25519-dalek` 2.2.0 and `fips204` 0.4.6 (ML-DSA-65), all dependencies pinned in `Cargo.lock`. Sabotage modes via `--sabotage=<mode>` or `X402_SABOTAGE`.
- `verificador/rust/AMBIGUEDADES.md`: the places where the text leaves a choice open, what each verifier does, and a suggested resolution. None changes a result in the 39 vectors.
- `verificador/correr.sh` builds and runs the Rust verifier, runs its three sabotage modes, and now also requires the three verifiers to fail exactly the same set of cases under each mode.
- Case 40 `unknown-alg-with-valid-4524-proof` and case 41 `unknown-version-with-valid-4524-proof` (`AMBIGUEDADES.md` C3, committed in [x402-foundation/x402#4564](https://github.com/x402-foundation/x402/issues/4564); ids as named there). The inputs of `unknown-alg` and `unknown-version` plus a valid #4524 proof for the same `payTo` (`payout_proof_4524: verified`). Expected: `outcome: not-checked`, `reason` and `rollback_reason` `unsupported-alg` / `unsupported-version`, `rollback: not-checked`, `binding: verified`. Never refused. The `v: 2` body keeps the v1 schema; a v2 that drops v1 fields (C1) is out of scope. All three verifiers passed them without changes.
- Sabotage `unsupported-accuses` in all three verifiers: on an unsupported `v` or `alg`, when the client has a #4524 result, it overrides that result and refuses the `payTo`. Before cases 40 and 41 it passed 39/39. The runner requires it to fail exactly cases 40 and 41, and the same set in all three verifiers.

### Changed

- `PROPOSAL.md`, "Unverifiable key records": names the two new vectors next to `stripped-record-with-valid-4524-proof`, and the vector count is 41 (v1.3.0). No rule changed: the text already gave `not-checked` with `unsupported-alg` / `unsupported-version` and the #4524 hand-off for these paths.
- `AMBIGUEDADES.md`: C3 marked resolved.
- Vectors file `release` is `1.3.0`. Cases 1 to 39 are byte-identical to v1.2.0.

### Results

- 41 vectors; the first 39 unchanged.
- Node: 41/41. Python: 41/41. Rust: 41/41.
- The three earlier sabotages each fail the same 4 cases in all three verifiers; `unsupported-accuses` fails the same 2 (cases 40 and 41).

## v1.2.0 (2026-12-02)

Resolves open question 1 of the proposal, as ruled in [x402-foundation/x402#4564](https://github.com/x402-foundation/x402/issues/4564). Credit: zambodotdev and vina (via zambodotdev, Colony thread).

### Changed

- **Open question 1 resolved** in `PROPOSAL.md`, under the new section "Unverifiable key records". A `use=payto` key record the client could not verify MUST NOT count against the `payTo`. The result is `rollback: not-checked`, never `refused`, and `binding` is #4524's own result for the plain payout proof (`unchecked` without one). A record that verifies, whose manifest then refuses, stays a refusal.
- Vectors may carry `input.payout_proof_4524`, the #4524 outcome the client got for the plain proof. Both verifiers use it as the `binding` when the manifest outcome is `not-checked`. Vectors without it behave exactly as in v1.1.0.

### Added

- Case 39 `stripped-record-with-valid-4524-proof`: the key record is deleted and a valid #4524 proof lists the same `payTo`. Expected: `binding: verified`, `rollback: not-checked`, `rollback_reason: no-key-record`, never `refused`.
- Sabotage `X402_SABOTAGE=unverified-record-accuses`, which treats an unverifiable record as `refused`. The runner requires it to fail case 39.

### Results

- 39 vectors, regenerated byte for byte. Cases 1 to 38 are unchanged.
- Node: 39/39. Python: 39/39.
- Each sabotage fails 4 cases in both verifiers: `collapse-rollback`, `missing-key-as-min0` and `unverified-record-accuses`.

## v1.1.0 (2026-12-02)

Follows the discussion in [x402-foundation/x402#4564](https://github.com/x402-foundation/x402/issues/4564).

### Changed

- **Two fields per result** (`schema_version: 2`). Every expected result now asserts `binding` (the #4524 outcome for the `payTo` binding, in #4524 vocabulary: `verified` | `mismatch` | `malformed` | `absent` | `unchecked`) and `rollback` (`checked` | `not-checked-cold-floor` | `refused` | `not-checked`) with `rollback_reason`, so a consumer can't flatten a cold, DNS-only floor into plain "verified". The `outcome`, `reason` and `freshness` fields are kept unchanged for backward compatibility. Mapping suggested by @zambodotdev in #4320.
- **Step 6 clarified** in `PROPOSAL.md`: a missing or invalid key record is `not-checked` (reason `no-key-record`) and is not equivalent to `min=0`. `not-checked-cold-floor` is reachable only after the signature verified. With no key, the manifest's `sequence` is unauthenticated and isn't compared with `highest_seen` either.
- The outcome table in `PROPOSAL.md` lists `binding` and `rollback` for every outcome.

### Added

- Case 36 `rollback-v5-cold-no-floor`: cold client, listed restored v5 manifest, key record absent. Expected `not-checked` / `no-key-record`, `binding: unchecked`, `rollback: not-checked`. Credit: vina (via zambodotdev, Colony thread).
- Case 37 `rollback-v5-warm-no-floor`: the same strip against a client with `highest_seen = 7`. Also `not-checked` / `no-key-record`; the `payTo` is never reported as verified. Credit: vina (via zambodotdev, Colony thread).
- Case 38 `rollback-cold-then-warm`: the first multi-step vector. A cold fetch of v7 gives `not-checked-cold-floor` and records `highest_seen = 7`, a restored v5 is then `refused-rollback` (`below-highest-seen`), and v7 again is `verified [warm]`. The `steps` format is documented in `README.md`, and both verifiers support it.
- A negative self-test. Each verifier has two sabotage modes (`X402_SABOTAGE=collapse-rollback` and `X402_SABOTAGE=missing-key-as-min0`). The runner requires each sabotaged verifier to fail the cases that pin that shortcut.
- `verificador/resultados.txt` holds the full run output.

### Results

- 38 vectors, regenerated byte for byte.
- Node: 38/38. Python: 38/38.
- `collapse-rollback`: fails 4 cases in both verifiers. `missing-key-as-min0`: fails 3 cases in both verifiers.

## v1.0.0

- 35 deterministic vectors (Ed25519 and ML-DSA-65), with reference verifiers in Node and Python.
