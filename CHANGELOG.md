# Changelog

## v1.5.1 (2026-12-22)

Two corrections from reviewers. No rule in `PROPOSAL.md` changes, and cases 1 to 91 are byte-identical to v1.5.0.

### Added (vectors)

- Three vectors, cases 92 to 94, for the #4524 results that no vector used: `stripped-record-with-malformed-4524-proof`, `stripped-record-with-absent-4524-proof` and `stripped-record-with-unchecked-4524-proof`. Found by Ryan Gillespie, Optitransfer: `PROPOSAL.md` says `P` can also be `malformed`, `absent` or `unchecked` and rule 4 of "Combining with #4524" passes it through, but `payout_proof_4524` was only ever `verified` or `mismatch`, so a client that mishandled the other three still passed all 91. Each one follows his suggestion and puts the value next to a stripped key record: the inputs of `stripped-record-with-valid-4524-proof` (cold client, key record at `kid` deleted) with the other `payout_proof_4524`. Expected, from step 6, the `not-checked` row of the outcomes table, "Unverifiable key records" and rule 4: `outcome: not-checked`, `reason: no-key-record`, `binding` equal to the #4524 result (`malformed`, `absent`, `unchecked`), `rollback: not-checked` (`no-key-record`). The expected results were written down and hashed before any verifier ran on them. The v1.5.0 verifiers (Node, Python, Rust) passed all three without changes.

### Added (sabotage)

- `other-4524-accuses`: a #4524 result other than `verified` or `mismatch` counts as `mismatch`. Fails exactly the three new cases, in all three verifiers.
- `other-4524-dropped`: a #4524 result other than `verified` or `mismatch` is ignored, as if the client had none. Fails exactly two: `stripped-record-with-malformed-4524-proof` and `stripped-record-with-absent-4524-proof`. The `unchecked` case can't catch it, because on a stripped record no #4524 result already gives `binding: unchecked`; it is there for `other-4524-accuses`.
- The new cases join three existing sets: `missing-key-as-min0`, `unverified-record-accuses` and `floor-unverifiable-cold` also fail them (they are stripped records to a cold client, like `stripped-record-with-valid-4524-proof`).

### Fixed (CHANGELOG)

- The v1.5.0 entry said "Eight vectors for the unreadable floor, cases 84 to 91" and then listed six unreadable-floor cases and two cold guards. It now says eight vectors, six for the unreadable floor and two cold guards. Pointed out by Raymond Chang, Codebat Technologies Inc. The same wording in `PROPOSAL.md` ("Vectors") and `README.md` is corrected. Nothing else in the v1.5.0 entry changed.

### Results

- 94 vectors, `release` 1.5.1, `schema_version` still 2.
- Node: 94/94. Python: 94/94. Rust: 94/94.
- Sabotage sets, identical in all three verifiers: `collapse-rollback` 10, `missing-key-as-min0` 13, `unverified-record-accuses` 13, `unsupported-accuses` 3, `manifest-overrides-4524` 9, `schema-before-version` 3, `not-checked-resets-floor` 3, `floor-skipped` 20, `floor-unverifiable-accuses` 19, `floor-unverifiable-cold` 6, `floor-unverifiable-body-side` 7, `floor-unreadable-as-cold` 6, `other-4524-accuses` 3, `other-4524-dropped` 2.

## v1.5.0 (2026-12-18)

D2 from `AMBIGUEDADES.md`: a warm or pinned client's floor when the key record can't be checked. The framing is the (i)/(ii)/(iii) split of a sequence floor by Raymond Chang, Codebat Technologies Inc.: (i) a fresh, durable floor, (ii) a version bound to the signed object, (iii) every path consults the floor. D2 is the (iii) failure: up to v1.4.0 a client that already held a valid floor never got to enforce it when its fetch stopped at step 6 or 7. The relaxation-authority idea is not part of this release.

### Changed (rules in `PROPOSAL.md`)

- **D2, new section "Unverifiable floor".** A client with `highest_seen` or `pinned_floor` whose fetch stops at step 6 (no valid key record) or step 7 (`refused-signature`) reports `rollback: refused` with the new `rollback_reason` `floor-unverifiable`, and SHOULD NOT pay without confirmation (the client action proposed with D2 in `AMBIGUEDADES.md`, kept as is). `outcome`, `reason`, `freshness` and `binding` don't change, so `binding` still follows rule 4 of "Combining with #4524" and stripping the record can't make a valid `payTo` look wrong. A cold client is unchanged (it has no floor to protect; case 36 stays plain `not-checked` / `no-key-record`). Steps 3 and 5 (unsupported `v` or `alg`) are body-side and unchanged. `highest_seen` is not updated, as before.
- **Unreadable floor ("Client state"), found by the D2 red team.** A stored `highest_seen` or `pinned_floor` that is present but isn't an integer in 0..2^53−1 (corrupt, wrong type, text, negative, a fraction) is an unreadable floor, never "no floor": the client is not cold on its account. It reports `rollback: refused` with the new `rollback_reason` `floor-unreadable` on every path (a step-8 refusal against a readable floor keeps its own reason), SHOULD NOT pay without confirmation, and doesn't update `highest_seen`. `outcome`, `reason`, `freshness` and `binding` are what the readable floors give. `null` or absent is no floor. A separate reason rather than `floor-unverifiable` because it applies on every path, not only at steps 6 and 7, and the remedy is the client's own state, not the origin's record; when both apply, `floor-unreadable` wins. Before this, Rust read a text `highest_seen` as no floor (cold, fail-open) while Node and Python read it as a floor.
- **Security considerations, new subsection "Web server and DNS together".** An attacker holding both can stop the profile at step 1, 2 or 4 and publish their own #4524 record, so a warm client's floor isn't consulted. It is outside D2 (steps 6 and 7 only). What helps: an out-of-band floor or pin, and human confirmation before paying a new destination.
- Steps 6 and 7, the `rollback` field, the outcomes table (rows `refused-signature` and `not-checked`), "Combining with #4524" (the rules read the outcome, so `floor-unverifiable` adds no mismatch) and "Unverifiable key records" say so.

### Changed (vectors)

Cases 1 to 79 keep their inputs. 17 of them, every warm fetch that stops at step 6 or 7, change only `rollback` (`not-checked` → `refused`) and `rollback_reason` (`no-key-record` or `signature-not-verified` → `floor-unverifiable`). `outcome`, `reason`, `freshness` and `binding` are unchanged in all of them.

- Step 6 (`no-key-record`): 13 `no-key-record`, 37 `rollback-v5-warm-no-floor`, 74 `record-duplicate-tag`, 75 `record-two-valid`, and step 1 of 78 `warm-not-checked-keeps-floor` (its final result, step 2, is unchanged).
- Step 7 (`refused-signature`): 9 `tampered-entry`, 10 `wrong-key`, 14 `alg-mismatch`, 32 `mldsa65-key-hash-mismatch`, 33 `mldsa65-tampered`, 43 `bad-signature-with-4524-mismatch`, 47 `bad-signature-with-valid-4524-proof`, 61 `k-not-base64url`, 62 `k-wrong-length`, 63 `h-without-pub`, 64 `h-not-sha256`, 65 `k-not-base64url-with-valid-4524-proof`.
- The descriptions of 37, 47 and 78 now say so. Every other case in 1 to 79 is byte-identical to v1.4.0, including the cold 36 `rollback-v5-cold-no-floor` and 39 `stripped-record-with-valid-4524-proof`, and the warm step-3 and step-5 cases (34, 35, 40, 41, 49 to 51).
- Seven of the changed cases are in 1 to 41, not the five the D2 note in `AMBIGUEDADES.md` counted: applied by step, the rule also covers step-7 cases with a tampered body and `h-without-pub`. A verifier can't tell a tampered body from a swapped key (both are `bad-signature`), so the rule covers all of step 7.

### Added

- Eight vectors, cases 84 to 91: six for the unreadable floor, `floor-unreadable-highest-seen-string` (`"7"`), `floor-unreadable-highest-seen-negative` (`-1`, with the restored v5 and DNS `min` 5), `floor-unreadable-highest-seen-fraction` (`7.5`), `floor-unreadable-highest-seen-too-large` (2^53), `floor-unreadable-pinned-string` (readable `highest_seen` 7, `pinned_floor` `"7"`: `verified [warm]` with rollback `refused`), `floor-unreadable-step6-with-valid-4524-proof` (`floor-unreadable` over `floor-unverifiable`, `binding: verified`), and two cold guards, `floor-null-is-cold` and `floor-absent-is-cold`. (Wording corrected in v1.5.1.)
- Sabotage `floor-unreadable-as-cold` (an unreadable floor read as no floor) in all three verifiers: fails exactly the six `floor-unreadable-*` cases.
- Four vectors, cases 80 to 83: `floor-unverifiable-warm-with-valid-4524-proof` (warm, key record stripped, `payTo` valid under #4524: `binding: verified`, `rollback: refused` / `floor-unverifiable`), `floor-unverifiable-pinned-no-key-record` (pinned floor, step 6), `floor-unverifiable-pinned-bad-key-with-valid-4524-proof` (pinned floor, step 7, `binding: verified`) and the cold guard `cold-bad-key-with-valid-4524-proof` (cold, step 7: `rollback: not-checked`).
- Four sabotages in all three verifiers:
  - `floor-unverifiable-accuses` lets `floor-unverifiable` leak into a `binding` mismatch. It fails exactly 19 cases: the 20 below except `bad-signature-with-4524-mismatch`, whose `binding` is already #4524's `mismatch`. Its own case is `floor-unverifiable-warm-with-valid-4524-proof`.
  - `floor-skipped` is the v1.4.0 behaviour. It fails exactly 20 cases: the 17 changed ones and the three new warm or pinned ones.
  - `floor-unverifiable-cold` applies the rule to a cold client. It fails exactly 3: `rollback-v5-cold-no-floor` (case 36), `stripped-record-with-valid-4524-proof` and `cold-bad-key-with-valid-4524-proof`.
  - `floor-unverifiable-body-side` applies the rule at steps 3 and 5. It fails exactly 7: `unknown-alg`, `unknown-version`, `unknown-alg-with-valid-4524-proof`, `unknown-version-with-valid-4524-proof`, `v2-renamed-fields`, `v2-renamed-fields-with-valid-4524-proof`, `v2-minimal`.
- `collapse-rollback` also fails the four unreadable-`highest_seen` cases and the two null/absent guards (their only usable floor is DNS `min`): 10 cases. `missing-key-as-min0` and `unverified-record-accuses` also fail `floor-unreadable-step6-with-valid-4524-proof`: 10 each.
- The D2 vectors join three existing sabotage sets: `missing-key-as-min0` and `unverified-record-accuses` also fail `floor-unverifiable-warm-with-valid-4524-proof` and `floor-unverifiable-pinned-no-key-record` (then 9 each), and `manifest-overrides-4524` also fails `floor-unverifiable-pinned-bad-key-with-valid-4524-proof` and `cold-bad-key-with-valid-4524-proof` (9 cases).

### Results

- 91 vectors, `release` 1.5.0, `schema_version` still 2 (the shape is the same; two new `rollback_reason` values, as v1.4.0 added the `binding-mismatch` outcome without a bump).
- Node: 91/91. Python: 91/91. Rust: 91/91.
- Sabotage sets, identical in all three verifiers: `collapse-rollback` 10, `missing-key-as-min0` 10, `unverified-record-accuses` 10, `unsupported-accuses` 3, `manifest-overrides-4524` 9, `schema-before-version` 3, `not-checked-resets-floor` 3, `floor-skipped` 20, `floor-unverifiable-accuses` 19, `floor-unverifiable-cold` 3, `floor-unverifiable-body-side` 7, `floor-unreadable-as-cold` 6.
- The v1.4.0 verifiers reproduce 63 of cases 1 to 83 (Node, Python and Rust alike): they fail exactly the `floor-skipped` set. On all 91, v1.4.0 Node and Rust give 65/91, and v1.4.0 Python stops with a `TypeError` on the text `highest_seen` of case 84.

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
