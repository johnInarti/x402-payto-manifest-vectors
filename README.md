# x402 payout manifest: test vectors and reference verifiers

Deterministic test vectors and three independent verifiers (Node, Python, Rust) for a **signed payout manifest with a sequence floor**. It's an additive profile to the payout-address proofs discussed in [x402-foundation/x402#4320](https://github.com/x402-foundation/x402/issues/4320) and implemented as an extension in [#4524](https://github.com/x402-foundation/x402/pull/4524).

The proposal text is in [`PROPOSAL.md`](PROPOSAL.md).

## What the vectors cover

There are 94 cases (v1.5.1, `schema_version: 2`). Cases 1 to 79 keep their v1.4.0 inputs; 17 of them change only `rollback` and `rollback_reason` under D2 (see [the cases below](#cases)). Cases 80 to 91 are new in v1.5.0, and cases 92 to 94 in v1.5.1; cases 1 to 91 are byte-identical to v1.5.0. Each one gives the manifest body, the DNS records, the client state and the expected result.

### Two fields, not one

Every expected result asserts two fields that must not be flattened into one:

- **`binding`**: the [#4524](https://github.com/x402-foundation/x402/pull/4524) outcome for the `payTo` binding, in #4524's own vocabulary: `verified`, `mismatch`, `malformed`, `absent`, `unchecked`.
- **`rollback`**: this profile's rollback check, one of
  - `checked`: steps 1 to 8 passed against `highest_seen` or a pinned floor;
  - `not-checked-cold-floor`: the signature verified, but the only floor is the DNS `min` a TXT writer controls;
  - `refused`: step 8 refused, or (v1.5.0, D2) a warm or pinned client whose fetch stopped at step 6 or 7 and so can't check its floor (`floor-unverifiable`), or (v1.5.0) a stored floor the client can't read, on any path (`floor-unreadable`);
  - `not-checked`: the profile stopped before step 8, so nothing is known about the sequence.

  `rollback_reason` says why: `below-highest-seen`, `below-pinned-floor`, `below-dns-min`, `no-independent-floor`, `no-key-record`, `signature-not-verified`, `origin-not-verified`, `malformed`, `unsupported-alg`, `unsupported-version`, `no-manifest`, `floor-unverifiable`, `floor-unreadable`, or `null` when `checked`.

So a cold client that accepts a listed manifest reports `binding: verified, rollback: not-checked-cold-floor`. A downstream implementation that maps that to plain "verified" fails the vectors. The fields from schema version 1, `outcome`, `reason` and `freshness`, are still there and unchanged. The full table is in [`PROPOSAL.md`](PROPOSAL.md#outcomes).

Note on spelling: `binding` uses #4524's word for the not-checked state, `unchecked`. `rollback` uses this profile's `not-checked`. A stripped key record therefore reads `binding: unchecked, rollback: not-checked`.

### The #4524 result as an input (`payout_proof_4524`)

A vector may carry `input.payout_proof_4524`: the #4524 outcome the client got for the plain payout proof. These verifiers don't check #4524 records themselves; the #4524 record is in `dns` for context only. Since v1.4.0 the two results combine by four rules ([PROPOSAL.md, "Combining with #4524"](PROPOSAL.md#combining-with-4524), D1 in [#4564](https://github.com/x402-foundation/x402/issues/4564#issuecomment-7405148434)):

1. a #4524 `mismatch` is never lifted;
2. only `refused-rollback` and `excluded` add a mismatch;
3. `verified` and `not-checked-cold-floor` give `verified`;
4. every other outcome passes the #4524 result through, or keeps the table's `binding` when the field is absent.

When rule 1 overrides a manifest that verified, the outcome is `binding-mismatch` (rollback `checked` or `not-checked-cold-floor`, and `highest_seen` is still updated). An unverifiable key record (`not-checked`) is never `refused-rollback` and never turns `binding` into `mismatch`: it doesn't count against the `payTo`. That was open question 1 in #4564, with credit to zambodotdev and vina. Since v1.5.0 a warm or pinned client stopped there reports `rollback: refused` (`floor-unverifiable`), a statement about its own floor that leaves `binding` alone (D2).

### Multi-step vectors (`steps`)

Most vectors are single-shot: `input` has `request`, `manifest_text`, `dns` and `client`. A vector whose `input` has a `steps` array instead runs a sequence of fetches against one client:

```json
"input":    { "client": { "highest_seen": null, "pinned_floor": null },
              "steps": [ { "request": {...}, "manifest_text": "...", "dns": {...} }, ... ] },
"expected": { "...last step's fields...": "...",
              "steps": [ { "outcome": "...", "binding": "...", "rollback": "...", "client_after": { "highest_seen": 7, "pinned_floor": null } }, ... ] }
```

Start from `input.client` and run each step in order. After a step whose `rollback` is `checked` or `not-checked-cold-floor` (that is, steps 1 to 8 passed), set `highest_seen = max(highest_seen, sequence)`. Otherwise leave the state alone. Each step must match `expected.steps[i]`, including `client_after`. The top-level expected fields repeat the last step.

### Cases

- **The rollback pair.** This is the case @zambodotdev raised in #4320:
  - `rollback-v5-warm`: a restored v5 manifest reaches a client that has already seen v7, with the DNS `min` lowered to 5. Expected: `refused-rollback`.
  - `rollback-v5-cold-min-lowered`: the same v5 reaches a cold client, and the floor exists only in DNS the attacker controls. Expected: `not-checked-cold-floor`, not `verified`.
  - `rollback-v5-cold-pinned`: a cold client with an independent pinned floor of 7. Expected: `refused-rollback`.
- **The stripped key record.** Proposed by vina (via zambodotdev, Colony thread), ruled in [#4564](https://github.com/x402-foundation/x402/issues/4564):
  - `rollback-v5-cold-no-floor`: a cold client gets the listed, restored v5 manifest, and the key record at `kid` is gone. Expected: `not-checked` / `no-key-record` on both fields. A missing record is not `min=0`, and `not-checked-cold-floor` is only reachable after the signature verified.
  - `rollback-v5-warm-no-floor`: the same strip against a client that has seen v7. The outcome is also `not-checked` / `no-key-record`: the unauthenticated `sequence` isn't used to refuse it, and the `payTo` is never reported as verified. Since v1.5.0 its `rollback` is `refused` (`floor-unverifiable`): the client holds a floor it can't check (D2).
- **A stripped record next to a valid #4524 proof** (`stripped-record-with-valid-4524-proof`): the key record is deleted, and a valid #4524 proof lists the same `payTo`. Expected: `binding: verified` (from #4524), `rollback: not-checked` (`no-key-record`), never refused.
- **A stripped record next to the other #4524 results** (v1.5.1, cases 92 to 94; suggested by Ryan Gillespie, Optitransfer): `stripped-record-with-malformed-4524-proof`, `stripped-record-with-absent-4524-proof`, `stripped-record-with-unchecked-4524-proof`. The inputs of `stripped-record-with-valid-4524-proof` (cold client, key record deleted) with `payout_proof_4524` `malformed`, `absent` or `unchecked`. Expected: `not-checked` / `no-key-record`, `binding` equal to the #4524 result (rule 4 passes it through), `rollback: not-checked` (`no-key-record`). Until v1.5.0 the field was only ever `verified` or `mismatch`, so a client that mishandled the other three still passed every vector.
- **An unsupported `alg` or `v` next to a valid #4524 proof** (`unknown-alg-with-valid-4524-proof`, `unknown-version-with-valid-4524-proof`): the inputs of `unknown-alg` and `unknown-version`, plus a valid #4524 proof for the same `payTo`. Expected: `binding: verified` (from #4524), `rollback: not-checked` (`unsupported-alg` or `unsupported-version`), never refused. These close [`AMBIGUEDADES.md`](verificador/rust/AMBIGUEDADES.md) C3: before them, a verifier that accused on these paths whenever it had a #4524 result still passed every vector.
- **The cold-to-warm transition** (`rollback-cold-then-warm`, three steps): a cold client accepts v7 as `not-checked-cold-floor` and records `highest_seen = 7`. A restored v5, with the DNS `min` lowered to 5, is then `refused-rollback` (`below-highest-seen`). Fetching v7 again gives `verified [warm]`.
- **The floor survives a failed fetch** ([PROPOSAL.md, "Client state"](PROPOSAL.md#client-state); two steps each, from `highest_seen = 7`): `warm-not-checked-keeps-floor` strips the key record (`not-checked` / `no-key-record`, rollback `refused` / `floor-unverifiable` since v1.5.0) and `refused-fetch-keeps-floor` serves `{` (`refused-malformed`). `highest_seen` stays 7 in both, and the restored v5 with DNS `min` 5 is then `refused-rollback` (`below-highest-seen`).
- **Signature, origin and key binding**, for both Ed25519 and ML-DSA-65 (deterministic mode).
- **`complete=true` exclusion** versus `complete=false` not-listed.
- **Parsing traps:**
  - duplicate JSON keys and non-canonical encodings;
  - `7.0` and `7e0` as a sequence, and a sequence above 2^53;
  - a lone UTF-16 surrogate and a zero-width character;
  - an HTML 404 served as the manifest.
- **A 3+3 look-alike payout address.**
- **v1.4.0, the decisions in [#4564](https://github.com/x402-foundation/x402/issues/4564#issuecomment-7405148434)** (cases 42 to 77):
  - D1, combining with #4524: `malformed-with-4524-mismatch`, `bad-signature-with-4524-mismatch`, `origin-mismatch-with-4524-mismatch`, `not-listed-with-4524-mismatch`, `verified-with-4524-mismatch` (`binding-mismatch`), `bad-signature-with-valid-4524-proof`, `excluded-with-valid-4524-proof`;
  - C1, version before schema: `v2-renamed-fields`, `v2-renamed-fields-with-valid-4524-proof`, `v2-minimal` (`not-checked`), `v-missing`, `v-string`, `v-fraction`, `v1-missing-entries` (`refused-malformed`);
  - C4, selector `[a-z0-9_-]{1,63}` after ASCII lowercasing: `selector-underscore` (`verified`), `selector-control-char`, `selector-non-ascii`, `selector-64-chars`, `kid-trailing-dot` (`refused-origin`);
  - B4/B3, undecodable keys at step 7: `k-not-base64url`, `k-wrong-length` (`bad-key`), `h-without-pub`, `h-not-sha256` (`key-hash-mismatch`), `k-not-base64url-with-valid-4524-proof`;
  - A1 `issued-at-fraction`, `issued-at-trailing-newline`, `issued-at-invalid-date`; A2 `unknown-member-negative`; A3 `body-65536-bytes`, `body-65537-bytes` (`too-large`); A6 `record-tag-uppercase`, `record-v-not-first`, `record-duplicate-tag`, `record-two-valid`, `record-valid-plus-broken`; and `network-trailing-newline`.
- **v1.5.0, D2: a floor the client can't check** ([PROPOSAL.md, "Unverifiable floor"](PROPOSAL.md#unverifiable-floor); the (i)/(ii)/(iii) split is Raymond Chang's, Codebat Technologies Inc.). A warm or pinned client whose fetch stops at step 6 (no valid key record) or step 7 (`refused-signature`) reports `rollback: refused` (`floor-unverifiable`). `outcome`, `reason` and `binding` stay as they were: `binding` still follows rule 4, so stripping the record can't make a valid `payTo` look wrong. Cold clients and steps 3 and 5 are unchanged.
  - Changed, `rollback` and `rollback_reason` only: `tampered-entry`, `wrong-key`, `no-key-record`, `alg-mismatch`, `mldsa65-key-hash-mismatch`, `mldsa65-tampered`, `rollback-v5-warm-no-floor`, `bad-signature-with-4524-mismatch`, `bad-signature-with-valid-4524-proof`, `k-not-base64url`, `k-wrong-length`, `h-without-pub`, `h-not-sha256`, `k-not-base64url-with-valid-4524-proof`, `record-duplicate-tag`, `record-two-valid`, and step 1 of `warm-not-checked-keeps-floor`;
  - new (cases 80 to 83): `floor-unverifiable-warm-with-valid-4524-proof` (stripped record, valid `payTo`: `binding: verified`, `rollback: refused`), `floor-unverifiable-pinned-no-key-record`, `floor-unverifiable-pinned-bad-key-with-valid-4524-proof`, and the cold guard `cold-bad-key-with-valid-4524-proof`;
  - unreadable floor (cases 84 to 91, [PROPOSAL.md, "Client state"](PROPOSAL.md#client-state)): a stored `highest_seen` or `pinned_floor` that isn't an integer in 0..2^53−1 is never "no floor": `rollback: refused` (`floor-unreadable`) on every path, `highest_seen` not updated, `outcome` and `binding` from the readable floors. `floor-unreadable-highest-seen-string` (`"7"`), `-negative` (`-1`), `-fraction` (`7.5`), `-too-large` (2^53), `floor-unreadable-pinned-string`, `floor-unreadable-step6-with-valid-4524-proof` (six cases), and two cold guards, `floor-null-is-cold` and `floor-absent-is-cold` (null or absent is no floor);
  - unchanged on purpose: `rollback-v5-cold-no-floor` (case 36) and `stripped-record-with-valid-4524-proof` (cold), and the warm `unknown-*`, `v2-*` cases (steps 3 and 5).

## Run

```sh
npm ci                                   # @noble/post-quantum 0.6.1, @noble/curves 2.2.0
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
PYTHON=.venv/bin/python bash verificador/correr.sh   # also builds the Rust verifier (needs cargo)
```

Expected output (full run in [`verificador/resultados.txt`](verificador/resultados.txt)):

```
deterministic: identical
node: 94/94 vectors reproduce the expected outcome
python: 94/94 vectors reproduce the expected outcome (Ed25519: cryptography, ML-DSA-65: dilithium-py)
rust: 94/94 vectors reproduce the expected outcome (Ed25519: ed25519-dalek 2.2.0, ML-DSA-65: fips204 0.4.6)
...
sabotage collapse-rollback caught by the vectors (node fails exactly 10 cases: ...)
sabotage missing-key-as-min0 caught by the vectors (node fails exactly 13 cases: ...)
sabotage unverified-record-accuses caught by the vectors (node fails exactly 13 cases: ...)
sabotage unsupported-accuses caught by the vectors (node fails exactly 3 cases: ...)
sabotage manifest-overrides-4524 caught by the vectors (node fails exactly 9 cases: ...)
sabotage schema-before-version caught by the vectors (node fails exactly 3 cases: ...)
sabotage not-checked-resets-floor caught by the vectors (node fails exactly 3 cases: ...)
sabotage floor-skipped caught by the vectors (node fails exactly 20 cases: ...)
sabotage floor-unverifiable-accuses caught by the vectors (node fails exactly 19 cases: ...)
sabotage floor-unverifiable-cold caught by the vectors (node fails exactly 6 cases: ...)
sabotage floor-unverifiable-body-side caught by the vectors (node fails exactly 7 cases: ...)
sabotage floor-unreadable-as-cold caught by the vectors (node fails exactly 6 cases: ...)
sabotage other-4524-accuses caught by the vectors (node fails exactly 3 cases: ...)
sabotage other-4524-dropped caught by the vectors (node fails exactly 2 cases: ...)
(same fourteen lines for python and rust)
collapse-rollback: identical (...)
...
all checks passed: all three verifiers reproduce every vector, and all fourteen sabotages fail exactly their cases
```

### Negative self-test

The runner also proves the vectors catch fourteen shortcuts. Each verifier has a sabotage mode, set with `X402_SABOTAGE` and never meant for real use:

| Mode | The shortcut | Cases it must fail (exactly) |
|---|---|---|
| `collapse-rollback` | Flattens `rollback` into `binding`: a cold, DNS-only floor is reported as `verified` with rollback `checked` | `valid-v7-cold-dns-floor`, `rollback-v5-cold-min-lowered`, `complete-absent-excluded-cold`, `rollback-cold-then-warm` (step 1), and since v1.5.0 the four `floor-unreadable-highest-seen-*` cases and the guards `floor-null-is-cold`, `floor-absent-is-cold` (their only usable floor is DNS `min`) |
| `missing-key-as-min0` | Treats a missing key record as `min=0` and keeps going to step 10 | `rollback-v5-cold-no-floor` (gives `not-checked-cold-floor`), `rollback-v5-warm-no-floor` (gives `refused-rollback`), `no-key-record` (gives `verified`), `stripped-record-with-valid-4524-proof`, `record-duplicate-tag`, `record-two-valid`, `warm-not-checked-keeps-floor` (step 1 gives `verified`), since v1.5.0 `floor-unverifiable-warm-with-valid-4524-proof`, `floor-unverifiable-pinned-no-key-record` and `floor-unreadable-step6-with-valid-4524-proof`, and since v1.5.1 the three `stripped-record-with-{malformed,absent,unchecked}-4524-proof` cases |
| `unverified-record-accuses` | Counts a key record it couldn't verify against the `payTo` (`refused`) | the same 13 cases |
| `unsupported-accuses` | On an unsupported `v` or `alg`, overrides the client's #4524 result and counts the manifest against the `payTo` (`refused`). Without a #4524 result it behaves normally | `unknown-alg-with-valid-4524-proof`, `unknown-version-with-valid-4524-proof`, `v2-renamed-fields-with-valid-4524-proof` |
| `manifest-overrides-4524` | Combines with #4524 the v1.3.0 way: only `not-checked` takes the #4524 result, so a refused manifest lifts a #4524 `mismatch` (D1) | the six D1 cases other than `excluded-with-valid-4524-proof`, plus `k-not-base64url-with-valid-4524-proof`, `floor-unverifiable-pinned-bad-key-with-valid-4524-proof` and `cold-bad-key-with-valid-4524-proof` (rule 4 as well) |
| `schema-before-version` | Applies the v1 schema before looking at `v`, the v1.3.0 order (C1) | `v2-renamed-fields`, `v2-renamed-fields-with-valid-4524-proof`, `v2-minimal` |
| `not-checked-resets-floor` | Clears `highest_seen` after a fetch that ends without passing steps 1 to 8 | `warm-not-checked-keeps-floor`, `refused-fetch-keeps-floor`, `rollback-cold-then-warm` (its step 2 is `refused-rollback`, so the floor is cleared and step 3 comes back cold) |
| `floor-skipped` | The v1.4.0 behaviour: a warm or pinned client stopped at step 6 or 7 keeps `rollback: not-checked` (D2) | the 17 changed cases of 1 to 79 and the three new warm or pinned cases, 20 in all |
| `floor-unverifiable-accuses` | Lets `floor-unverifiable` leak into `binding`: reports `mismatch` for it (D2) | the same 20 except `bad-signature-with-4524-mismatch`, whose `binding` is already #4524's `mismatch`: 19, including `floor-unverifiable-warm-with-valid-4524-proof` |
| `floor-unverifiable-cold` | Applies `floor-unverifiable` to a cold client, which has no floor (D2) | `rollback-v5-cold-no-floor` (case 36), `stripped-record-with-valid-4524-proof`, `cold-bad-key-with-valid-4524-proof`, and since v1.5.1 the three `stripped-record-with-{malformed,absent,unchecked}-4524-proof` cases (cold too) |
| `floor-unverifiable-body-side` | Applies `floor-unverifiable` at steps 3 and 5 too (D2) | `unknown-alg`, `unknown-version`, `unknown-alg-with-valid-4524-proof`, `unknown-version-with-valid-4524-proof`, `v2-renamed-fields`, `v2-renamed-fields-with-valid-4524-proof`, `v2-minimal` |
| `floor-unreadable-as-cold` | Reads a stored floor that isn't an integer in 0..2^53−1 as no floor, a cold client | the six `floor-unreadable-*` cases |
| `other-4524-accuses` | Counts a #4524 result other than `verified` or `mismatch` (`malformed`, `absent`, `unchecked`) as `mismatch` (v1.5.1) | the three `stripped-record-with-{malformed,absent,unchecked}-4524-proof` cases |
| `other-4524-dropped` | Ignores a #4524 result other than `verified` or `mismatch`, as if the client had none (v1.5.1) | `stripped-record-with-malformed-4524-proof`, `stripped-record-with-absent-4524-proof`. Not the `unchecked` one: on a stripped record, no #4524 result already gives `binding: unchecked`, so that case can't tell the two apart |

The runner fails if a sabotaged verifier passes, if it fails any case other than the listed ones or misses one, or if the three verifiers don't fail exactly the same set of cases under a mode.

### The Rust verifier: is the text enough?

[`verificador/rust`](verificador/rust) is a third verifier, written from the text of [`PROPOSAL.md`](PROPOSAL.md) before reading the other two. It has its own strict JSON parser and JCS, uses `ed25519-dalek` 2.2.0 (`verify_strict`) and `fips204` 0.4.6 for ML-DSA-65, and pins every dependency in `Cargo.lock`. It reproduces 94/94, and under each sabotage (`--sabotage=<mode>` or `X402_SABOTAGE`) it fails exactly the same cases as Node and Python.

Writing it surfaced the choices the text left open, listed in [`verificador/rust/AMBIGUEDADES.md`](verificador/rust/AMBIGUEDADES.md). v1.4.0 decides most of them (fractional seconds in `issued_at`, the number range, the size limit, the key record grammar, undecodable keys, version before schema, the selector grammar) and D1, each with vectors. Still open: how `asset` is compared, Ed25519 edge cases, IDN hosts, reason precedence, `pub` next to `k=`, and address length.

```sh
cargo build --release --locked --manifest-path verificador/rust/Cargo.toml
verificador/rust/target/release/verificar vectors/manifest-vectors.json
```

`vectors/generar.mjs` regenerates `vectors/manifest-vectors.json` byte for byte. When a Python library is missing, the verifier reports SKIP, never PASS.

**All keys are test keys.** They're derived from public labels (`seed = SHA-256(label)`), and none is used in production.

## License

Changes are listed in [`CHANGELOG.md`](CHANGELOG.md).

Apache-2.0. Maintained by FractalAI (Colombia). Corrections and additional cases are welcome as issues or PRs.
