# Ambiguities found while writing the Rust verifier from PROPOSAL.md

The Rust verifier was written from the text of [`PROPOSAL.md`](../../PROPOSAL.md) first. The Node and Python
verifiers were read only afterwards, to resolve questions the text left open. The test was whether the text
is enough to get 39/39. It is: the first build passed all 39 vectors (v1.2.0) and failed exactly the same 4 cases as the
reference verifiers under each sabotage mode.

The text still leaves the choices below open. None of them changes a result in the 41 vectors, but each one
can make two conforming verifiers disagree on some other input. For each one: what the text says, what the
three verifiers do, and a suggested resolution.

"Refs" means the Node and Python verifiers, which follow the same choices unless noted.

## A. Choices that change the outcome, not only the reason

### A1. `issued_at` with fractional seconds

- Text: "RFC 3339 UTC". RFC 3339 allows fractional seconds (`2026-11-17T00:00:00.5Z`).
- Refs: accept only `YYYY-MM-DDTHH:MM:SSZ`. A fraction is `refused-malformed (schema)`.
- Rust: accepts an optional fraction, as RFC 3339 does. A signed manifest with a fraction is `verified` in
  Rust and `refused-malformed` in the refs.
- Suggestion: say "RFC 3339, UTC (`Z`), no fractional seconds" if that's the intent, and add a vector.

### A2. Numbers outside `sequence` (unknown members, `v`)

- Text: "Every number in the document must be an integer token: no fraction, no exponent." It gives the
  0 to 2^53−1 range only for `sequence`.
- Refs: every number anywhere must be in 0..2^53−1, so `"x":-1` in an unknown member is
  `refused-malformed (schema)`.
- Rust: every number must be an integer in the I-JSON safe range −(2^53−1)..2^53−1. `sequence` must be
  non-negative. A signed manifest with `"x":-1` is accepted.
- Suggestion: state the range for every number, for example "every number is an integer in 0..2^53−1".

### A3. The 64 KB limit

- Text: "at most 64 KB". It doesn't say which outcome an oversized body gets, or whether KB is 1000 or 1024.
- Refs: don't enforce the limit.
- Rust: a body over 65,536 bytes is `refused-malformed (schema)`.
- Suggestion: name the outcome (`refused-malformed` seems right, or `absent` if the client stops reading)
  and the unit. Add a vector.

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

### A6. Which key records are "valid"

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

### B3. `h=` record without `pub`

- Text: `pub` is "required when the key record carries `h=`", but it doesn't say what happens when it is
  missing. That can't be a schema error at step 2, because the record is only read at step 6.
- All three verifiers return `refused-signature (key-hash-mismatch)`.
- Suggestion: say so in step 7.

### B4. A `k=` that does not decode, or has the wrong length

- Text: silent. Is a record whose `k=` isn't valid base64url, or isn't 32 bytes for Ed25519, an invalid
  record (step 6, `not-checked`) or a failed signature (step 7, `refused-signature`)?
- All three verifiers give `refused-signature (bad-signature)`. The choice matters, because step 6 never
  counts against the `payTo` and step 7 does.
- Suggestion: decide, and add a vector.

### B5. `pub` present while the record carries `k=`

- Text: silent. All three verifiers ignore `pub` and use `k=`. A rule such as "if both are present they must
  be equal" would be stricter.

## C. Parts of the text with no counterpart in the steps or vectors

### C1. Schema check before the version check

- Step 2 applies the v1 schema before step 3 looks at `v`. A future `v: 2` document that drops or renames a
  v1 field gets `refused-malformed` (which "decides as if absent") instead of `not-checked`. All three
  verifiers follow the text literally. If `v` is meant to allow forward compatibility, step 2 should only
  check that `v` is an integer before step 3.

### C2. `witnessed` freshness

- "Getting a cold client an independent floor" says a client using a witness log reports "`pinned` (or
  `witnessed`) freshness". Step 9 defines only `warm`, `pinned` and `dns-only`, and no vector uses
  `witnessed`. None of the verifiers can produce it.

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

### C4. Selector syntax in `kid`

- Text: `<selector>._x402key.<host>`, with no grammar for `<selector>`.
- Refs: one DNS label of `[a-z0-9-]{1,63}` after lowercasing. Rust: any non-empty string with no dot. The
  outcome differs for a selector such as `s_1` (Rust looks it up, refs refuse it as `kid-outside-origin`).
  Open question 2 (parent domains) touches the same rule.

### C5. Address length

- Text: no limit on `address`. Refs refuse an address longer than 128 characters as `schema`; Rust has no
  limit.
