# Ambiguities found while writing the Rust verifier from PROPOSAL.md

The Rust verifier was written from the text of [`PROPOSAL.md`](../../PROPOSAL.md) first. The Node and Python
verifiers were read only afterwards, to resolve questions the text left open. The test was whether the text
is enough to get 39/39. It is: the first build passed all 39 vectors (v1.2.0) and failed exactly the same 4 cases as the
reference verifiers under each sabotage mode.

The v1.3.0 text left the choices below open. None of them changed a result in the 41 vectors of v1.3.0, but each
one could make two conforming verifiers disagree on some other input. For each one: what the text said, what the
three verifiers did, and a suggested resolution.

**v1.4.0.** A1, A2, A3, A6, B3, B4, C1, C2 and C4 are decided in
[x402-foundation/x402#4564 (comment 7405148434)](https://github.com/x402-foundation/x402/issues/4564#issuecomment-7405148434),
together with a new item, D1, found while measuring them. Each is marked **Resolved (v1.4.0)** below, with the
vectors that pin it. `PROPOSAL.md` carries the rules; the three verifiers implement them and reproduce 77/77.
Still open: A4, A5, A7, B1 (partly: the reasons are now listed in the outcomes table), B2, B5, C5.

**v1.5.0.** D2 is resolved: new section "Unverifiable floor" in `PROPOSAL.md`, 17 changed cases, 4 new vectors and four
sabotages. D3 (an unreadable stored floor), found by the D2 red team, is resolved too: 8 vectors (six unreadable-floor
cases and two cold guards) and one sabotage. All three verifiers reproduce 91/91 (see D2 and D3 below).

**v1.5.1.** No open item changes. Three vectors for a #4524 result of `malformed`, `absent` or `unchecked` next to a
stripped key record (rule 4 of "Combining with #4524", already in the text) and two sabotages. All three verifiers
reproduce 94/94; the v1.5.0 verifiers passed the three new cases without changes.

"Refs" means the Node and Python verifiers, which follow the same choices unless noted.

## A. Choices that change the outcome, not only the reason

### A1. `issued_at` with fractional seconds — resolved in v1.4.0

- Text: "RFC 3339 UTC". RFC 3339 allows fractional seconds (`2026-11-17T00:00:00.5Z`).
- Refs: accept only `YYYY-MM-DDTHH:MM:SSZ`. A fraction is `refused-malformed (schema)`.
- Rust: accepts an optional fraction, as RFC 3339 does. A signed manifest with a fraction is `verified` in
  Rust and `refused-malformed` in the refs.
- Suggestion: say "RFC 3339, UTC (`Z`), no fractional seconds" if that's the intent, and add a vector.
- **Resolved (v1.4.0).** A fraction of 1 to 9 ASCII digits is accepted (`Date.toISOString()` emits `.000Z`),
  the date must be a real calendar date, and the whole string must match. Vectors: `issued-at-fraction`
  (`verified`), `issued-at-trailing-newline` and `issued-at-invalid-date` (`refused-malformed`). The refs
  accepted no fraction; Rust accepted any length of fraction and `2026-02-30`; Python accepted a trailing
  newline (`re.match` with `$`). All three now follow the text.

### A2. Numbers outside `sequence` (unknown members, `v`) — resolved in v1.4.0

- Text: "Every number in the document must be an integer token: no fraction, no exponent." It gives the
  0 to 2^53−1 range only for `sequence`.
- Refs: every number anywhere must be in 0..2^53−1, so `"x":-1` in an unknown member is
  `refused-malformed (schema)`.
- Rust: every number must be an integer in the I-JSON safe range −(2^53−1)..2^53−1. `sequence` must be
  non-negative. A signed manifest with `"x":-1` is accepted.
- Suggestion: state the range for every number, for example "every number is an integer in 0..2^53−1".
- **Resolved (v1.4.0).** Every number, unknown members included, is an integer in 0..2^53−1 written without a
  sign (so `-0` is refused too). Vector: `unknown-member-negative` (`refused-malformed`). Rust now refuses it.

### A3. The 64 KB limit — resolved in v1.4.0

- Text: "at most 64 KB". It doesn't say which outcome an oversized body gets, or whether KB is 1000 or 1024.
- Refs: don't enforce the limit.
- Rust: a body over 65,536 bytes is `refused-malformed (schema)`.
- Suggestion: name the outcome (`refused-malformed` seems right, or `absent` if the client stops reading)
  and the unit. Add a vector.
- **Resolved (v1.4.0).** At most 65,536 bytes of body; a larger body is `refused-malformed`, reason `too-large`,
  decided before parsing. Vectors: `body-65536-bytes` (`verified`), `body-65537-bytes` (`refused-malformed`,
  `too-large`). The refs now enforce it; Rust now reports `too-large` instead of `schema`.

### A4. Comparing `asset`

- Text: "If the entry has `asset`, it must equal the 402's asset." CAIP-19 asset IDs for EVM tokens carry a
  hex address that may be checksummed (mixed case) on one side and lowercase on the other.
- Refs: compare case-insensitively.
- Rust: compares exact bytes, because the text says "equal" and gives the case-insensitive rule only for
  the `eip155` address.
- Suggestion: say how `asset` is compared. Case-insensitive for the `erc20:` reference of an `eip155`
  asset, exact bytes otherwise, would match the address rule.

### A5. Ed25519 verification rules

- Text: names Ed25519 but not which verification equation or which encodings are accepted.
- Node uses @noble/curves, Python uses `cryptography` (OpenSSL), Rust uses `ed25519-dalek`
  `verify_strict` (rejects small-order keys and non-canonical encodings). These libraries are known to
  disagree on edge cases (ZIP-215 versus RFC 8032 strict, small-order points, non-canonical `R` or `A`).
- Suggestion: pick one, for example "RFC 8032 verification with canonical encodings, small-order keys
  rejected", and add a vector with a small-order key or a non-canonical `S`.

### A6. Which key records are "valid" — resolved in v1.4.0

- Text: "If there isn't exactly one valid `x402key1` record". It doesn't define "valid", and the record
  grammar is given only by example (with a pointer to wg-identity#16).
- Rust and refs agree that `v`, `alg` and exactly one of `k=` or `h=` are required, that `use` (if present)
  must contain `payto`, and that `min` must be a decimal integer. They disagree on:
  - Tag names: refs fold case (`ALG=` works), Rust is case-sensitive.
  - A repeated tag: refs keep the last value, Rust treats the record as invalid.
  - Position of `v=x402key1`: Rust requires it first (as DKIM does), refs accept it anywhere.
  - `min` range: refs accept up to 16 digits, Rust requires 0..2^53−1.
  - List syntax of `use`: both split on commas, but the text never says so.
- The phrase "exactly one valid record" is itself ambiguous. All three verifiers count only the records
  that parse, so one valid record next to one broken `x402key1` record proceeds. A reader could also take
  it as "exactly one `x402key1` record, and it is valid", which would give `not-checked` there.
- Suggestion: give an ABNF for the record (or point to the exact section of wg-identity#16) and say which
  reading of "exactly one" applies. Add a vector with two records at `kid`.
- **Resolved (v1.4.0).** `PROPOSAL.md` gives an ABNF (the DKIM tag list restricted to printable ASCII). Tag names
  are case-insensitive, as in #4524; a repeated tag invalidates the record; `v=` may appear anywhere; `min` is
  0..2^53−1; `use` is a comma list; `k`/`h` values are decoded at step 7; "exactly one" counts valid records
  only. Vectors: `record-tag-uppercase` and `record-v-not-first` (`verified`, Rust used to say `not-checked`),
  `record-duplicate-tag` (`not-checked`, the refs used to keep the last value and verify), `record-two-valid`
  (`not-checked`), `record-valid-plus-broken` (`verified`).

### A7. Host normalization and IDN

- Text: `origin` is "scheme, host and port of the resource, lowercase, default port omitted".
- Node uses the WHATWG URL parser (converts IDN to punycode, normalizes IPv4 forms), Python uses
  `urllib.parse.urlsplit` (no IDN conversion), Rust uses a small parser (lowercase ASCII, default port
  removed, no IDN conversion). For an internationalized host the three can compute different origins and
  different `kid` suffixes.
- Suggestion: say that the host is in its A-label (punycode) form, and that `origin` and `kid` are compared
  as ASCII.

## B. Choices that change only the `reason` code

### B1. The reason vocabulary for refusals is not in the text

- The text lists `rollback_reason` values but not the `reason` values for `refused-malformed`
  (`invalid-json`, `duplicate-key`, `schema`), `refused-signature` (`bad-signature`, `key-hash-mismatch`,
  `alg-mismatch`) and `refused-origin` (`origin-mismatch`, `kid-outside-origin`). They appear only in the
  vectors and in the reference code. The Rust verifier had to take them from the vectors.
- Suggestion: list them in the outcomes table, or say that `reason` is informative and not compared.

### B2. Precedence between reasons inside one step

- Step 2: a document with a duplicate key **and** a later syntax error. Node reports `duplicate-key` (it
  stops at the first duplicate), Python and Rust report `invalid-json`. Node and Python already disagree
  here. Rust reports `duplicate-key` only for a document that is otherwise valid JSON.
- Step 7: the text lists three failures (`alg` mismatch, `h=` mismatch, bad signature) without an order.
  All three verifiers check them in the order listed, but a manifest can fail more than one.
- Suggestion: state the order, for example "syntax, then duplicates, then schema" and "alg, then key hash,
  then signature".

### B3. `h=` record without `pub` — resolved in v1.4.0

- Text: `pub` is "required when the key record carries `h=`", but it doesn't say what happens when it is
  missing. That can't be a schema error at step 2, because the record is only read at step 6.
- All three verifiers return `refused-signature (key-hash-mismatch)`.
- Suggestion: say so in step 7.
- **Resolved (v1.4.0).** Step 7 says so: `refused-signature (key-hash-mismatch)`, also for an `h=` that isn't
  `sha256:`. Vectors: `h-without-pub`, `h-not-sha256` (Rust used to treat the latter as an invalid record,
  `not-checked`).

### B4. A `k=` that does not decode, or has the wrong length — resolved in v1.4.0

- Text: silent. Is a record whose `k=` isn't valid base64url, or isn't 32 bytes for Ed25519, an invalid
  record (step 6, `not-checked`) or a failed signature (step 7, `refused-signature`)?
- All three verifiers give `refused-signature (bad-signature)`. The choice matters, because step 6 never
  counts against the `payTo` and step 7 does.
- Suggestion: decide, and add a vector.
- **Resolved (v1.4.0).** Step 7, `refused-signature` with reason `bad-key`, for a `k=` outside base64url or of
  the wrong length (32 bytes for Ed25519, 1,952 for ML-DSA-65). Step 7 rather than step 6, so the record is
  still positive evidence, and with D1 rule 4 the `binding` is #4524's result either way. Vectors:
  `k-not-base64url`, `k-wrong-length`, `k-not-base64url-with-valid-4524-proof` (`binding: verified`).

### B5. `pub` present while the record carries `k=`

- Text: silent. All three verifiers ignore `pub` and use `k=`. A rule such as "if both are present they must
  be equal" would be stricter.

## C. Parts of the text with no counterpart in the steps or vectors

### C1. Schema check before the version check — resolved in v1.4.0

- Step 2 applies the v1 schema before step 3 looks at `v`. A future `v: 2` document that drops or renames a
  v1 field gets `refused-malformed` (which "decides as if absent") instead of `not-checked`. All three
  verifiers follow the text literally. If `v` is meant to allow forward compatibility, step 2 should only
  check that `v` is an integer before step 3.
- **Resolved (v1.4.0).** Step 2 checks only size, strict JSON and an integer `v`; step 3 gives `not-checked` for
  any `v` ≠ 1 without reading anything else; only then the v1 schema applies. Vectors: `v2-renamed-fields`,
  `v2-renamed-fields-with-valid-4524-proof`, `v2-minimal` (`not-checked`), and `v-missing`, `v-string`,
  `v-fraction`, `v1-missing-entries` (`refused-malformed`). New sabotage `schema-before-version` (the v1.3.0
  order) fails exactly the first three in all three verifiers.

### C2. `witnessed` freshness — resolved in v1.4.0

- "Getting a cold client an independent floor" says a client using a witness log reports "`pinned` (or
  `witnessed`) freshness". Step 9 defines only `warm`, `pinned` and `dns-only`, and no vector uses
  `witnessed`. None of the verifiers can produce it.
- **Resolved (v1.4.0), text only.** There is no `witnessed` freshness. A witness checkpoint is one source of
  `pinned_floor`; an optional, informative `floor_source` never changes the result. Defining `witnessed`
  without specifying how checkpoints are verified would let a cold client report `verified`.

### C3. Unsupported `v` or `alg` next to a valid #4524 proof — resolved in v1.3.0

- "Unverifiable key records" groups a missing record, an invalid record and an unsupported `v` or `alg`
  together: none of them may count against the `payTo`. The vectors pin the #4524 hand-off only for the
  missing record (`stripped-record-with-valid-4524-proof`). No vector pairs `unknown-alg` or
  `unknown-version` with `payout_proof_4524`, so the sabotage `unverified-record-accuses` is caught only on
  the missing-record path. A verifier that accuses on an unsupported `alg` would still pass 39/39.
- Suggestion: add `unknown-alg-with-valid-4524-proof` and `unknown-version-with-valid-4524-proof`.
- **Resolved (v1.3.0).** The text already fixed the result (step 3 and step 5 give `not-checked` with
  `unsupported-version` / `unsupported-alg`, and "Unverifiable key records" hands `binding` to #4524), so no
  rule changed; `PROPOSAL.md` now names the two vectors. Both were added with those ids (as named in
  x402-foundation/x402#4564): the inputs of `unknown-alg` and `unknown-version` plus
  `payout_proof_4524: verified`, expected `binding: verified`, `rollback: not-checked`, never refused. The
  `v: 2` body keeps the v1 schema, so C1 stays open. Node, Python and Rust passed both without changes. The
  new sabotage `unsupported-accuses` (with a #4524 result in hand, refuse on an unsupported `v` or `alg`)
  passed 39/39 before and now fails exactly these two cases in all three verifiers.

### C4. Selector syntax in `kid` — resolved in v1.4.0

- Text: `<selector>._x402key.<host>`, with no grammar for `<selector>`.
- Refs: one DNS label of `[a-z0-9-]{1,63}` after lowercasing. Rust: any non-empty string with no dot. The
  outcome differs for a selector such as `s_1` (Rust looks it up, refs refuse it as `kid-outside-origin`).
  Open question 2 (parent domains) touches the same rule.
- **Resolved (v1.4.0).** One label of `[a-z0-9_-]{1,63}` after ASCII lowercasing, no trailing dot, whole-string
  match. Vectors: `selector-underscore` (`verified`, proposed by @zambodotdev; the refs used to refuse it),
  `selector-control-char` (Rust and Python used to accept `s1\n`), `selector-non-ascii` (KELVIN SIGN, which
  Unicode lowercasing turns into `k`; Node and Python used to verify it), `selector-64-chars` (Rust used to
  accept it), `kid-trailing-dot`, all `refused-origin`. The same whole-string rule caught a Python bug in the
  CAIP-2 check: `network-trailing-newline` (`refused-malformed`); Python now uses `re.fullmatch` with
  `re.ASCII` everywhere.

### C5. Address length

- Text: no limit on `address`. Refs refuse an address longer than 128 characters as `schema`; Rust has no
  limit.

## D. Found while measuring the decisions (v1.4.0)

### D1. A refused manifest overrode #4524 — resolved in v1.4.0

- v1.3.0 text: only `not-checked` took the #4524 result. Every other outcome replaced it with the `binding` of
  the outcomes table.
- So a web-server-only attacker, the case #4524 exists for, could serve `{` at the manifest path and turn a
  #4524 `mismatch` into `binding: malformed` ("decide as if absent"). A bad signature, a foreign `origin`,
  `not-listed` and the v1.3.0 C1 path did the same. In the other direction a manifest that verified reported
  `binding: verified` over a #4524 `mismatch`. Node, Python and Rust at 9928606, Go #4575 at 3b2e209 and the
  x402-trust-guard `manifest.js` at b315e147 all did this.
- **Resolved (v1.4.0)**, new section "Combining with #4524" in `PROPOSAL.md`: (1) a #4524 `mismatch` is never
  lifted; (2) only `refused-rollback` and `excluded` add a mismatch; (3) `verified` and `not-checked-cold-floor`
  give `verified`; (4) everything else passes the #4524 result through. Rule 1 over a verified manifest gives
  the new outcome `binding-mismatch` (rollback `checked` or `not-checked-cold-floor`, `highest_seen` updated).
- Vectors: `malformed-with-4524-mismatch`, `bad-signature-with-4524-mismatch`,
  `origin-mismatch-with-4524-mismatch`, `not-listed-with-4524-mismatch`, `verified-with-4524-mismatch`,
  `bad-signature-with-valid-4524-proof`, `excluded-with-valid-4524-proof`. The sabotage
  `manifest-overrides-4524` (the v1.3.0 rule) fails the first six of them, plus
  `k-not-base64url-with-valid-4524-proof`, which also relies on rule 4: seven cases, the same in all three
  verifiers. Cases 1 to 41 don't change, because the three that carry a #4524 result are all `not-checked`.

### D2. A warm client's floor is bypassed when the key record can't be checked — resolved in v1.5.0

- Text (v1.4.0): a warm or pinned client whose fetch stops at step 6 or 7 (no key record, two records, a
  duplicate tag, a swapped key, `alg-mismatch`, a bad `k=`, a wrong `h=`) gets `not-checked`, keeps
  `highest_seen`, and `binding` passes the #4524 result through. A TXT writer controls all of these, so the
  floor is skipped rather than reset. In cases 1 to 77, 70 are warm and 11 of those reach
  `rollback: not-checked` this way, five of them in cases 1 to 41.
- Proposed in [x402-foundation/x402#4564](https://github.com/x402-foundation/x402/issues/4564): keep the
  outcome and `binding` exactly as today and set `rollback: refused` with reason `floor-unverifiable`
  ("SHOULD NOT pay without confirmation"). It is a statement about the client's state, not about the
  manifest or the `payTo`.
- Conditions (zambodotdev, #4564):
  - warm or pinned clients only; a cold client has no floor, so case 36 stays plain `not-checked`
    (`no-key-record`);
  - steps 6 and 7 only; steps 3 and 5 are body-side, a different attacker, and refusing there breaks
    upgrades for no floor gain;
  - the five changed vectors in cases 1 to 41 keep asserting `binding` separately, unchanged from today, and a
    new sabotage that lets `floor-unverifiable` leak into a binding mismatch must fail by case id, with the
    same discipline as `unverified-record-accuses`.
- Not in v1.4.0: it changes agreed expectations in cases 1 to 41, so it lands as its own decided item.
- **Resolved (v1.5.0)**, new section "Unverifiable floor" in `PROPOSAL.md`. The framing is Raymond Chang's
  (Codebat Technologies Inc.) split of a sequence floor into (i) a fresh, durable floor, (ii) a version bound to the
  signed object and (iii) every path consulting the floor; D2 is the (iii) failure. A client with `highest_seen` or
  `pinned_floor` whose fetch stops at step 6 or step 7 reports `rollback: refused` (`floor-unverifiable`), SHOULD NOT
  pay without confirmation; `outcome`, `reason`, `freshness` and `binding` are unchanged. Cold clients and steps 3
  and 5 are unchanged. The relaxation-authority idea is not part of v1.5.0.
- **Count corrected.** The note above counted 11 changed cases in 1 to 77, five of them in 1 to 41. Applied by step,
  the rule changes 16 single-shot cases in 1 to 77, seven of them in 1 to 41 (`tampered-entry`, `wrong-key`,
  `no-key-record`, `alg-mismatch`, `mldsa65-key-hash-mismatch`, `mldsa65-tampered`, `rollback-v5-warm-no-floor`),
  plus step 1 of case 78: 17 in all. The note had left out the step-7 cases whose body was tampered
  (`tampered-entry`, `mldsa65-tampered`, `bad-signature-with-4524-mismatch`, `bad-signature-with-valid-4524-proof`)
  and `h-without-pub`. A verifier can't tell a tampered body from a swapped key: both are `bad-signature` at step 7,
  so the rule has to cover all of step 7, or a TXT writer who swaps `k=` still skips the floor.
- Vectors: the 17 changed cases (only `rollback` and `rollback_reason`; three descriptions updated), plus
  `floor-unverifiable-warm-with-valid-4524-proof`, `floor-unverifiable-pinned-no-key-record`,
  `floor-unverifiable-pinned-bad-key-with-valid-4524-proof` and the cold guard `cold-bad-key-with-valid-4524-proof`.
  Sabotages, the same sets in all three verifiers: `floor-unverifiable-accuses` (the leak into a binding mismatch, 19
  cases), `floor-skipped` (the v1.4.0 behaviour, 20), `floor-unverifiable-cold` (3, including case 36) and
  `floor-unverifiable-body-side` (7).

### D3. A stored floor the client can't read — found and resolved in v1.5.0

- Found by the D2 red team: with `highest_seen` given as the text `"7"`, Node and Python read a floor and Rust read no
  floor (a cold client, fail-open). The v1.4.0 Python verifier stopped with a `TypeError`. The text only said that a
  client that can't *persist* `highest_seen` is cold.
- **Resolved (v1.5.0)**, "Client state" in `PROPOSAL.md`: a `highest_seen` or `pinned_floor` that is present but isn't an
  integer in 0..2^53−1 is an unreadable floor, never "no floor". `rollback: refused`, `rollback_reason: floor-unreadable`
  on every path (a step-8 refusal against a readable floor keeps its own reason; `floor-unreadable` wins over
  `floor-unverifiable`), SHOULD NOT pay without confirmation, `highest_seen` not updated; `outcome`, `reason`,
  `freshness` and `binding` from the readable floors. `null` or absent is no floor. A separate reason because it
  applies on every path and its remedy is the client's own state.
- Vectors 84 to 91 (`floor-unreadable-*`, `floor-null-is-cold`, `floor-absent-is-cold`). Sabotage
  `floor-unreadable-as-cold` fails exactly the six `floor-unreadable-*` cases in all three verifiers.
