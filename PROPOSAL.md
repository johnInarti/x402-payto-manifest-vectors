# [Feature]: Signed payout manifest with sequence floor (additive to #4320 / #4524)

## Problem

The `payout-proof` extension (#4524) binds a `payTo` to a domain with a DNS record or a well-known file, optionally signed by the payout wallet. Its security section names the gap this proposal covers: **rollback**. A wallet signature stays valid after the seller retires the address. Anyone who can write the record or the file can restore an old, honestly signed entry, and the entry most worth restoring is one retired because its key leaked.

This profile adds a signed manifest with a monotonic `sequence`. It is opt-in, changes nothing in #4524, and adds no fields to `PaymentRequired`, `PaymentPayload` or `SettlementResponse`.

It does not close the gap for every client, and the outcomes below say so. @zambodotdev pointed out in #4320 that an attacker who can write the TXT record can also lower a floor published there. Only a client with a floor from somewhere else can refuse a rollback. A first-time ("cold") client whose only floor is in attacker-writable DNS gets "not checked", not "refused". That split is his, and the vectors test it.

## Wire format

Served at `https://<host>/.well-known/x402-payto-manifest.json` (next to #4524's `x402-payto.json`), from the exact host of the paid resource, no redirects, at most 65,536 bytes.

```json
{
  "v": 1,
  "origin": "https://api.example.com",
  "sequence": 7,
  "issued_at": "2026-11-17T00:00:00Z",
  "complete": true,
  "entries": [
    { "network": "eip155:8453", "address": "0x…", "asset": "eip155:8453/erc20:0x8335…2913", "wallet_sig": "0x…" },
    { "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "address": "…" }
  ],
  "alg": "Ed25519",
  "kid": "s1._x402key.api.example.com",
  "sig": "<base64url>"
}
```

| Field | Meaning |
|---|---|
| `v` | Integer. `1` for this format. Any other integer: `not-checked`, decided before the rest of the schema is read (step 3). |
| `origin` | Scheme, host and port of the resource, lowercase, default port omitted. |
| `sequence` | Integer, 0 to 2^53−1. Strictly increases with every re-signing; it carries across key rotations. |
| `issued_at` | RFC 3339 `date-time` in UTC: `YYYY-MM-DDTHH:MM:SS[.F]Z`, where `F` is 1 to 9 digits, every digit ASCII `0`–`9`, the date is a real calendar date, the time is 00–23, 00–59, 00–60, and `T` and `Z` are uppercase. The whole string must match (no trailing newline). Reported, never used for freshness (same rule as #4524 on age). |
| `complete` | `true` means: these are all payout addresses for this origin on the networks listed. Only `true` can produce `excluded`. |
| `entries` | 1 to 256. `network` is CAIP-2; `address` is compared in full; optional `asset` is CAIP-19; optional `wallet_sig` is the #4524 signed message, reported as #4524's signature status, never deciding the outcome. |
| `alg` | `Ed25519` or `ML-DSA-65`. |
| `kid` | `<selector>._x402key.<host>`, where `<host>` is the resource host. After ASCII lowercasing (only `A`–`Z` change; never Unicode case folding), `<selector>` must match `[a-z0-9_-]{1,63}` as a whole string. No trailing dot. |
| `pub` | Optional; required when the key record carries `h=` instead of `k=`. |
| `sig` | Signature over `UTF-8("x402-payto-manifest:v1\n") ‖ JCS(manifest without "sig")`. JCS is RFC 8785. ML-DSA-65 uses an empty context. |

Every number in the document, unknown members included, must be an integer in 0 to 2^53−1, written without a sign, a fraction or an exponent (so `-1`, `-0`, `7.0` and `7e0` are all refused). `7.0` is the integer 7 to a JavaScript parser and a float to Python's parser, so the format refuses it. Duplicate member names and lone surrogates are refused. Unknown members are ignored but still covered by the signature. The signature is over the JCS form, not over the served bytes, so a CDN that re-serializes the file doesn't break it.

## Key discovery

The key record follows the shape in wg-identity#16:

```
s1._x402key.api.example.com. TXT "v=x402key1; alg=Ed25519; k=<base64url key>; use=payto; min=7"
pq1._x402key.api.example.com. TXT "v=x402key1; alg=ML-DSA-65; h=sha256:<hex>; use=payto; min=7"
```

The record grammar is the DKIM tag list (RFC 6376 §3.2), restricted to printable ASCII:

```abnf
key-record = tag-spec *( ";" tag-spec ) [ ";" *WSP ]
tag-spec   = *WSP tag-name *WSP "=" *WSP tag-value *WSP
tag-name   = ALPHA *( ALPHA / DIGIT / "_" )
tag-value  = [ tval *( 1*WSP tval ) ]
tval       = 1*( %x21-3A / %x3C-7E )        ; printable ASCII except ";"
```

- Tag names are case-insensitive (`ALG=` is `alg=`), as in #4524. Values are case-sensitive.
- A tag that appears twice, in any case, makes the record invalid.
- `v=x402key1` is required and may appear anywhere in the list. `alg` is required and non-empty. Exactly one of `k` and `h` is required. Unknown tags are ignored.
- `use`, if present, is a comma-separated list (each item trimmed of WSP) that must include `payto`.
- `min`, if present, is a decimal integer in 0 to 2^53−1 without leading zeros.
- The `k` and `h` values are not decoded here. A value that doesn't decode is a step 7 failure, not an invalid record.
- "Exactly one valid record" counts the TXT strings at `kid` that are valid records under these rules. Strings that aren't valid records are ignored, so one valid record next to a broken one is used. Two valid records give `no-key-record`.

`k=` carries the key itself, in base64url without padding. An Ed25519 key is 43 characters. An ML-DSA-65 key is 1,952 bytes, so it uses `h=`: the SHA-256 of the key goes in DNS and the key goes in `pub`. If `use` is present, it must include `payto`. `min` is optional. Rotating an address means re-signing with a higher `sequence`, and the DNS record doesn't change. A retired address needs no deny-list, because every manifest that lists it has a lower sequence.

## Client verification

Inputs: the 402's `payTo`, `network` and `asset`; the resource URL; the manifest body; DNS; and the client's state, which is `highest_seen` (the highest sequence this client has verified for the origin) and an optional `pinned_floor` that comes from somewhere other than the origin.

1. No manifest: `absent`.
2. A body over 65,536 bytes is `refused-malformed` (reason `too-large`), decided before parsing. Then a strict parse (RFC 8259 + I-JSON, duplicates refused), and the body must be an object whose `v` is an integer: otherwise `refused-malformed`.
3. If `v` ≠ 1: `not-checked`, without reading anything else. Only now does the v1 schema above apply: otherwise `refused-malformed` (reason `schema`). A `{"v":2}` body gets the same result as a 404 under [Unverifiable key records](#unverifiable-key-records), so a future version can change any other member.
4. If `origin` ≠ the resource origin, or `kid` is not `<selector>._x402key.<resource host>` with a selector in the grammar above: `refused-origin`.
5. If `alg` is unsupported: `not-checked`.
6. Resolve TXT at `kid`. If there isn't exactly one valid `x402key1` record: `not-checked` (reason `no-key-record`). Stop here. A missing or invalid record is **not** a record with `min=0`: with no key, no signature has been verified, so the verifier MUST NOT continue to steps 8 to 10 and MUST NOT report `not-checked-cold-floor`. The manifest's own `sequence` is unauthenticated at this point, so it is not compared with `highest_seen` either: a warm client also gets `not-checked`, not `refused-rollback`, and the `payTo` is never reported as verified. A warm or pinned client reports `rollback: refused` with `rollback_reason: floor-unverifiable` (see [Unverifiable floor](#unverifiable-floor)).
7. `refused-signature`, checked in this order: record `alg` ≠ manifest `alg` (reason `alg-mismatch`); with `h=`, a value that isn't `sha256:` followed by the hex SHA-256 of the decoded `pub`, including a missing or undecodable `pub` (`key-hash-mismatch`); a key that doesn't decode as base64url to the key length of `alg`, 32 bytes for Ed25519 and 1,952 for ML-DSA-65 (`bad-key`); the signature fails (`bad-signature`). No verifier reports a bad signature it never checked. As at step 6, a warm or pinned client reports `rollback: refused` (`floor-unverifiable`).
8. If `sequence` < `highest_seen`, or < `pinned_floor`, or < DNS `min`: `refused-rollback`, checked in that order.
9. Freshness: `warm` if the client has a `highest_seen`, `pinned` if it has an independent floor, otherwise `dns-only`.
10. Look for `payTo` among the entries for `network`. For `eip155`, compare all 40 hex digits, case-insensitively. Other namespaces compare exact bytes. If the entry has `asset`, it must equal the 402's asset.
    - Listed with `warm` or `pinned` freshness: `verified`. Listed with `dns-only`: `not-checked-cold-floor`. This is the only way to reach `not-checked-cold-floor`, so it always means the signature verified and only the floor is missing.
    - Not listed and `complete`: `excluded`. Not listed otherwise: `not-listed`.

The client updates `highest_seen` only after steps 1 to 8 pass. That includes `not-checked-cold-floor`, so a cold client becomes warm on first use, and it includes `binding-mismatch` (see [Combining with #4524](#combining-with-4524)).

Every pattern in this profile (CAIP-2 `network`, `issued_at`, the selector, base64url, the record grammar) is matched against the whole string, in ASCII. A regex engine whose `$` also matches before a final newline, or whose `\d` matches non-ASCII digits, must not be used as written.

## Client state

A warm client refuses a rollback only because it remembers `highest_seen`. Where it keeps that value decides what this profile protects.

- The client persists `highest_seen` durably before it signs the payment. A floor held only in memory is gone after a restart.
- `highest_seen` is scoped to the paying identity. Every process, replica or container that signs for the same account shares it. A replica with its own copy is a cold client to whoever reaches it first.
- A client that can't persist `highest_seen` is a cold client. It MUST report `dns-only` freshness, not `warm`.
- A stored floor the client can't read is not "no floor". A `highest_seen` or `pinned_floor` that is present but isn't an integer in 0 to 2^53−1 (corrupt, of the wrong type, text, negative, a fraction) is an **unreadable floor**. The client MUST NOT use its value and MUST NOT treat itself as cold on its account. On every path it reports `rollback: refused` with `rollback_reason: floor-unreadable` and SHOULD NOT pay without confirmation. The one exception is a step 8 refusal against a floor it can read, which keeps its own reason. `outcome`, `reason`, `freshness` and `binding` are what the readable floors give, so with no other floor a signed, listed manifest is `not-checked-cold-floor` (`dns-only`, the only floor actually checked), and `binding` follows [Combining with #4524](#combining-with-4524) unchanged. The fetch doesn't update `highest_seen`: an attacker's manifest must not overwrite the floor the client lost, and repairing it is out of band. A `null` or absent value is no floor. `floor-unreadable` takes precedence over `floor-unverifiable`.
- `highest_seen` is keyed by the origin computed from the fetched resource URL, under the `origin` rule above: scheme, host and port, lowercase, default port omitted. It is never keyed by the body's `origin` member. Step 4 already refuses a body whose `origin` differs.
- `https://a.example.com` and `https://a.example.com:8443` are different origins with different floors. Both share the DNS key record at the host, and its `min`.
- The sequence is per origin, not per network. One manifest covers every network it lists, and one `highest_seen` covers that manifest.
- Only a fetch that passes steps 1 to 8 against readable floors updates `highest_seen`, to the higher of the two values. Nothing lowers or clears it: not `not-checked`, not a refusal, not `absent`. Otherwise an attacker strips the key record or serves `{` once, and then restores v5 to a client that has forgotten v7. The vectors `warm-not-checked-keeps-floor` and `refused-fetch-keeps-floor` pin this.
- State derived from a manifest, such as the set of addresses a `complete: true` manifest excludes, MUST NOT be cached apart from the manifest it came from. It is valid only for that manifest's `sequence`. A re-signed manifest with a higher `sequence` replaces it as a whole, including one with `complete: false` that excludes nothing. A higher `sequence` needs the signing key.

## Combining with #4524

A client usually has a #4524 result for the plain payout proof as well (`P`). The manifest result `M` is combined with it as follows:

1. A #4524 `mismatch` is never lifted.
2. Only `refused-rollback` and `excluded` add a mismatch.
3. `verified` and `not-checked-cold-floor` give `verified`.
4. Every other outcome (`refused-malformed`, `refused-origin`, `refused-signature`, `not-checked`, `not-listed`, `absent`) passes `P` through, or keeps the `binding` of the outcomes table when the client has no #4524 result.

When rule 1 overrides a manifest that verified (`verified` or `not-checked-cold-floor`), the outcome is `binding-mismatch`. In every other case the outcome stays `M` and only `binding` changes. The reason for rule 1: a web-server-only attacker, the case #4524 exists for, can serve `{` at the manifest path. Without rule 1 that `refused-malformed` ("decide as if absent") would replace a #4524 `mismatch` with `malformed`. Rule 4 is the same hand-off as [Unverifiable key records](#unverifiable-key-records), now for every manifest that adds nothing. The rules read the outcome `M`, not `rollback`: a `rollback: refused` with `floor-unverifiable` ([Unverifiable floor](#unverifiable-floor)) leaves `M` at `not-checked` or `refused-signature`, so rule 2 adds no mismatch for it, and the same holds for `floor-unreadable` ([Client state](#client-state)).

| `M` | `P` = `verified` | `P` = `mismatch` | no `P` |
|---|---|---|---|
| `verified`, `not-checked-cold-floor` | `verified` | `mismatch` (outcome `binding-mismatch`) | `verified` |
| `refused-rollback`, `excluded` | `mismatch` | `mismatch` | `mismatch` |
| `refused-malformed`, `refused-origin`, `refused-signature` | `verified` | `mismatch` | `malformed` |
| `not-checked` | `verified` | `mismatch` | `unchecked` |
| `not-listed`, `absent` | `verified` | `mismatch` | `absent` |

`P` can also be `malformed`, `absent` or `unchecked`; rule 4 passes it through the same way (vectors `stripped-record-with-malformed-4524-proof`, `stripped-record-with-absent-4524-proof` and `stripped-record-with-unchecked-4524-proof`, v1.5.1).

## Outcomes

A verifier reports two fields, never one, so nothing downstream can flatten them (@zambodotdev's point on the #4524 mapping):

- **`binding`**: the #4524 outcome for the `payTo` binding, in #4524's own vocabulary (`verified`, `mismatch`, `malformed`, `absent`, `unchecked`).
- **`rollback`**: whether this profile checked the sequence floor. `checked` (steps 1 to 8 passed against `highest_seen` or a pinned floor), `not-checked-cold-floor` (the signature verified, but the only floor is DNS `min`), `refused` (step 8 refused; a warm or pinned client stopped at step 6 or 7: `floor-unverifiable`; or a stored floor the client can't read, on any path: `floor-unreadable`), or `not-checked` (the profile stopped before step 8). It comes with a `rollback_reason`.

The `binding` column below is the value without a #4524 result; [Combining with #4524](#combining-with-4524) gives it with one. The single `outcome` below is kept as a summary. A consumer that needs one bit reads both fields: `binding: verified` with `rollback: not-checked-cold-floor` is not the same result as `binding: verified` with `rollback: checked`.

| Outcome | Meaning | Client action | `binding` (#4524) | `rollback` (`rollback_reason`) |
|---|---|---|---|---|
| `verified` | Signed, current against a floor independent of DNS, `payTo` listed | Pay | `verified` | `checked` |
| `not-checked-cold-floor` | Signed and listed, but the only floor is DNS `min`, which a TXT writer controls | Normal policy. Never report as `verified`. Record the sequence. | `verified` (no weaker than #4524 today) | `not-checked-cold-floor` (`no-independent-floor`) |
| `binding-mismatch` | Signed and listed, but #4524 reports `mismatch` for the `payTo` (rule 1 of [Combining with #4524](#combining-with-4524)) | SHOULD NOT pay without confirmation. Record the sequence. | `mismatch` (only reachable with a #4524 result) | `checked`, or `not-checked-cold-floor` for a cold client |
| `refused-rollback` | Below `highest_seen`, below a pinned floor, or below DNS `min` | SHOULD NOT pay without confirmation | `mismatch` | `refused` (`below-highest-seen`, `below-pinned-floor` or `below-dns-min`) |
| `excluded` | Valid manifest with `complete: true` that doesn't list `payTo` on this network | SHOULD NOT pay without confirmation | `mismatch` | `checked`, or `not-checked-cold-floor` for a cold client |
| `not-listed` | Valid manifest with `complete: false` that doesn't list `payTo` | Fall back to the #4524 record | `absent` | `checked`, or `not-checked-cold-floor` for a cold client |
| `refused-signature` | Algorithm mismatch, key hash mismatch, undecodable key, or bad signature (reason `alg-mismatch`, `key-hash-mismatch`, `bad-key`, `bad-signature`) | Decide as if absent; MAY report to the seller. With `rollback: refused` (`floor-unverifiable`): SHOULD NOT pay without confirmation | `malformed` (signature status `invalid`) | `not-checked` (`signature-not-verified`); `refused` (`floor-unverifiable`) for a warm or pinned client |
| `refused-origin` | Manifest for another origin, or key outside it (reason `origin-mismatch`, `kid-outside-origin`) | Decide as if absent | `malformed` | `not-checked` (`origin-not-verified`) |
| `refused-malformed` | Over 65,536 bytes, not strict JSON, duplicate keys, or schema violation (reason `too-large`, `invalid-json`, `duplicate-key`, `schema`) | Decide as if absent | `malformed` | `not-checked` (`malformed`) |
| `not-checked` | Unsupported `v` or `alg`, or no valid key record (step 6) | Normal policy; follow #4524. With `rollback: refused` (`floor-unverifiable`): SHOULD NOT pay without confirmation | #4524's own result for the plain proof, `unchecked` if none; never counts against the `payTo` | `not-checked` (`unsupported-version`, `unsupported-alg` or `no-key-record`); `refused` (`floor-unverifiable`) for a warm or pinned client at step 6 |
| `absent` | No manifest | Fall back to #4524 | `absent` | `not-checked` (`no-manifest`) |

`not-checked-cold-floor` is reachable only after the signature verified. A stripped key record gives the outcome `not-checked` (`no-key-record`) for a cold client and for a warm one (vectors `rollback-v5-cold-no-floor` and `rollback-v5-warm-no-floor`, proposed by vina via @zambodotdev). The cold client's `rollback` is `not-checked` too; the warm client's is `refused` (`floor-unverifiable`), because it holds a floor it can't check ([Unverifiable floor](#unverifiable-floor)). An attacker who deletes the record never gets a quieter "checked but cold" result.

`excluded` is allowed for a cold client. A rolled-back manifest can stop a payment, but it can't send one somewhere else.

Below DNS `min` is still refused. That refusal only stops an attacker who controls the web server and not DNS. It is the narrower of the two refusals, and the `rollback-v5-cold-web-only` vector keeps it separate.

## Unverifiable key records

A `use=payto` key record that the client could not verify MUST NOT count against the `payTo`. This covers a record that is missing, a record that isn't a single valid `x402key1` record, and a manifest whose `v` or `alg` the client doesn't support. An attacker who strips the record can't both hide the evidence and accuse with it.

In those cases the outcome is `not-checked`, never `refused-rollback`, and the manifest adds nothing to `binding` either way. `rollback` is `not-checked`, except that a warm or pinned client whose fetch stopped at step 6 reports `refused` (`floor-unverifiable`) under [Unverifiable floor](#unverifiable-floor); that is about the client's floor and still doesn't count against the `payTo`. `binding` is whatever #4524 says for the plain payout proof (`verified`, `mismatch`, `malformed`, `absent` or `unchecked`), and `unchecked` when the client has no #4524 result. The vector `stripped-record-with-valid-4524-proof` pins this: the key record is deleted, a valid #4524 proof lists the same `payTo`, and the expected result for a cold client is `binding: verified, rollback: not-checked (no-key-record)`. Its warm twin `floor-unverifiable-warm-with-valid-4524-proof` keeps `binding: verified` with `rollback: refused (floor-unverifiable)`. The vectors `unknown-alg-with-valid-4524-proof` and `unknown-version-with-valid-4524-proof` pin the same hand-off for an unsupported `alg` (step 5) and `v` (step 3): `binding: verified`, `rollback: not-checked` (`unsupported-alg` or `unsupported-version`).

A record that does verify, whose manifest then refuses (`refused-rollback` or `excluded`), is positive evidence and stays a refusal. Publishing a key still gives the seller that.

## Unverifiable floor

New in v1.5.0 (D2 in `verificador/rust/AMBIGUEDADES.md`). A sequence floor needs three things: (i) a fresh, durable floor, (ii) a version bound to the signed object, and (iii) every path consults the floor. [Client state](#client-state) is about (i) and the signed `sequence` about (ii). Up to v1.4.0 a warm client whose fetch stopped at step 6 or 7 never reached step 8: it held a valid floor and never got to enforce it, which is the (iii) failure. A TXT writer can cause any of those stops (delete the record, publish a second one, repeat a tag, change `alg`, swap the key, break `k=` or `h=`).

- A client with a `highest_seen` or a `pinned_floor` whose fetch stops at step 6 or step 7 reports `rollback: refused` with `rollback_reason: floor-unverifiable`. It SHOULD NOT pay without confirmation.
- `outcome`, `reason`, `freshness` and `binding` don't change: the outcome is still `not-checked` (`no-key-record`) or `refused-signature`, and `binding` still follows rule 4 of [Combining with #4524](#combining-with-4524). `floor-unverifiable` is a statement about the client's state, not about the manifest or the `payTo`, and it never turns `binding` into `mismatch`. Stripping the record still can't make a valid `payTo` look wrong.
- A cold client (`dns-only`) has no floor to protect and keeps `rollback: not-checked` (vectors `rollback-v5-cold-no-floor`, `stripped-record-with-valid-4524-proof` and `cold-bad-key-with-valid-4524-proof`).
- Steps 3 and 5 (unsupported `v` or `alg`) keep `rollback: not-checked`. They are body-side, a different attacker, and refusing there would break upgrades for no gain to the floor. A fetch that stops at any step other than 6 or 7 keeps `rollback: not-checked` as well.
- `highest_seen` is not updated, because steps 1 to 8 did not pass ([Client state](#client-state)).
- A floor the client can't read is a different case with its own reason, `floor-unreadable` ([Client state](#client-state)). It applies on every path, not only at steps 6 and 7, and its remedy is on the client side: repair the stored state. `floor-unverifiable` says the origin's key record couldn't be checked. When both apply, the client reports `floor-unreadable`.

The vectors that pin it: every warm case that stops at step 6 or 7 (17 of cases 1 to 79, listed in `CHANGELOG.md`), plus `floor-unverifiable-warm-with-valid-4524-proof`, `floor-unverifiable-pinned-no-key-record` and `floor-unverifiable-pinned-bad-key-with-valid-4524-proof`.

## Getting a cold client an independent floor

This profile doesn't mandate any of these:

- **Pinned floor in client config.** Ship `(origin, min sequence)` with the client or its allowlist, the way our build pins a key fingerprint and a minimum version.
- **Transparency log with witnesses.** The seller appends `SHA-256(JCS(manifest))` to an append-only log. A cosigned checkpoint from witnesses the client trusts (C2SP `tlog-witness`) shows the latest sequence. This is the "temporally immutable authorization evidence" that Signed Offers & Receipts §4.5.1 recommends, and the format #4457 proposes for receipts.
- **Out-of-band trust on first use.** The client learns the current sequence once through another channel, such as an operator, a registry, or an earlier session.

A client that uses any of these reports `pinned` freshness. A witness checkpoint is one source of `pinned_floor`, not a freshness of its own: this profile doesn't define `witnessed`, because a client that reported it without verifying checkpoints, which this profile doesn't specify, would turn a cold result into `verified`. A verifier MAY report an informative `floor_source` (for example `config`, `witness` or `out-of-band`) next to `pinned`; it never changes the result.

## Security considerations

- **TXT writer (registrar or DNS compromise):** caught only by `highest_seen` or an independent floor. #4524's hold on new addresses still applies to `entries`, because a manifest with a higher sequence that adds an address is a new address.
- **Web-server-only attacker:** caught by DNS `min`, and by DNS precedence in #4524.
- **Signing-key compromise:** the attacker can mint a higher sequence. Rotate the key under a new selector and keep sequences increasing. A witness log makes the forgery visible.
- **Look-alike addresses:** always compare the full address. The vectors include a 3+3 look-alike and a zero-width character.
- **Unreadable client state:** a corrupt or mistyped stored floor gives `floor-unreadable`, never a cold client, so damaging the client's store doesn't buy a rollback ([Client state](#client-state)).
- **Parser differentials:** duplicate keys, signed, fraction or exponent numbers, lone surrogates and bodies over 65,536 bytes are refused, every pattern is a whole-string ASCII match, and the key record has a grammar, so two conforming verifiers can't disagree.

### Web server and DNS together

An attacker who controls the seller's web server and its DNS at the same time can serve a broken answer that stops this profile at step 1 (no manifest), step 2 (`{`) or step 4 (a foreign `origin` or `kid`), and publish their own #4524 record for an address they control. Those outcomes keep `rollback: not-checked`, and rule 4 of [Combining with #4524](#combining-with-4524) passes the attacker's #4524 `verified` through, so a warm client's floor is never consulted. [Unverifiable floor](#unverifiable-floor) does not change this: it covers only steps 6 and 7, by design, and this residual is outside it. Neither the floor nor #4524's DNS precedence stops an attacker who holds both, because each one assumes the other channel is honest. What helps:

- an independent floor or a pinned key or address list obtained out of band ([Getting a cold client an independent floor](#getting-a-cold-client-an-independent-floor)), so that the client doesn't rely on the origin alone;
- human confirmation before paying a destination this client hasn't paid before, as #4524's hold on new addresses already recommends;
- a client MAY treat a warm origin that suddenly serves no manifest, an unparsable one or one for another origin as a reason to ask for confirmation. This profile does not require it.

## Post-quantum note

The algorithm is a field, not an assumption. Ed25519 is fine for short-lived keys. ML-DSA-65 (FIPS 204) suits long-lived anchors, where a forgery after a future break would rewrite history. As in #4457, a verifier reports the algorithm of every signature it checked (manifest, witness cosignatures, `wallet_sig`) instead of one "valid" bit. An unknown algorithm gives `not-checked`, never `verified` and never refused.

## Test vectors and verifiers

There are 94 deterministic vectors (v1.5.1). Cases 1 to 79 keep their v1.4.0 inputs; 17 of them, the warm or pinned fetches that stop at step 6 or 7, change only `rollback` and `rollback_reason` under [Unverifiable floor](#unverifiable-floor). Cases 80 to 91 came with v1.5.0: four for [Unverifiable floor](#unverifiable-floor), six for the unreadable floor in [Client state](#client-state) (`floor-unreadable-*`) and two cold guards (`floor-null-is-cold` and `floor-absent-is-cold`). Cases 92 to 94 (v1.5.1) are a stripped key record next to a #4524 result of `malformed`, `absent` or `unchecked` ([Combining with #4524](#combining-with-4524), rule 4). Keys come from fixed seeds, and ML-DSA-65 signs in its deterministic mode. Each vector gives the manifest body, the DNS records, the client state and the expected `{outcome, reason, freshness}` plus the two fields `binding` and `rollback` (with `rollback_reason`). The warm and cold rollback pair is `rollback-v5-warm` and `rollback-v5-cold-min-lowered`; the stripped key record is `rollback-v5-cold-no-floor` and `rollback-v5-warm-no-floor`, and next to a valid #4524 proof `stripped-record-with-valid-4524-proof` (with `unknown-alg-with-valid-4524-proof` and `unknown-version-with-valid-4524-proof` for an unsupported `alg` or `v`); `rollback-cold-then-warm` is a multi-step vector that carries client state from a cold `not-checked-cold-floor` fetch of v7 to a `refused-rollback` of the restored v5, and `warm-not-checked-keeps-floor` and `refused-fetch-keeps-floor` carry a warm client through a `not-checked` or `refused-malformed` fetch that leaves `highest_seen` at 7, to a `refused-rollback` of v5 (see [Client state](#client-state)). Combining with #4524 is pinned by `malformed-with-4524-mismatch`, `bad-signature-with-4524-mismatch`, `origin-mismatch-with-4524-mismatch`, `not-listed-with-4524-mismatch`, `verified-with-4524-mismatch` (`binding-mismatch`), `bad-signature-with-valid-4524-proof` and `excluded-with-valid-4524-proof`. Version before schema, the selector grammar, undecodable keys, `issued_at`, the number range, the size limit and the record grammar each have their own vectors (`v2-*`, `v-*`, `selector-*`, `kid-trailing-dot`, `k-*`, `h-*`, `issued-at-*`, `unknown-member-negative`, `body-*`, `record-*`, `network-trailing-newline`).

Three independent verifiers reproduce all 94: one in Node on @noble, one in Python on `cryptography` and pure-Python FIPS 204, and one in Rust on `ed25519-dalek` and `fips204`. Each verifier also has fourteen sabotage modes: one flattens `rollback` into `binding`, one treats a missing key record as `min=0`, one lets an unverifiable record count against the `payTo`, one lets an unsupported `alg` or `v` override a #4524 result, one combines with #4524 the v1.3.0 way (only `not-checked` takes the #4524 result), one applies the v1 schema before the version, one clears `highest_seen` after a fetch that did not pass steps 1 to 8, and four pin [Unverifiable floor](#unverifiable-floor): one skips it (the v1.4.0 behaviour), one lets `floor-unverifiable` leak into a `binding` mismatch, one applies it to a cold client, and one applies it at steps 3 and 5; the twelfth treats an unreadable stored floor as no floor; and two read a #4524 result other than `verified` or `mismatch` wrongly, one as `mismatch` and one as no result. The runner requires each mode to fail exactly its listed cases, and the same cases in all three verifiers. https://github.com/johnInarti/x402-payto-manifest-vectors

## Open questions

1. ~~Should a `use=payto` key record work like #4524's DNS precedence, so that once it is published, a missing or refused manifest counts against the `payTo` instead of falling back?~~ **Resolved** (see [Unverifiable key records](#unverifiable-key-records)): a record the client could not verify does not count against the `payTo`. Credit to @zambodotdev and vina (via @zambodotdev, Colony thread); @benmcalillycreative agreed from the #4524 side.
2. Should `kid` be allowed under a parent domain, up to the registrable domain, or stay limited to the exact host?
3. Should `min` stay in the key record, or is a witness log the only floor worth specifying?

Thanks to @zambodotdev for the cold/warm split and the two-field mapping, to vina (via @zambodotdev, Colony thread) for the stripped key record case, to @benmcalillycreative for keeping this separate from #4524 and offering to reuse the rollback cases in the guard tests, and to Raymond Chang, Codebat Technologies Inc., for the (i)/(ii)/(iii) split behind [Unverifiable floor](#unverifiable-floor).
