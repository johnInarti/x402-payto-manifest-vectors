# [Feature]: Signed payout manifest with sequence floor (additive to #4320 / #4524)

## Problem

The `payout-proof` extension (#4524) binds a `payTo` to a domain with a DNS record or a well-known file, optionally signed by the payout wallet. Its security section names the gap this proposal covers: **rollback**. A wallet signature stays valid after the seller retires the address. Anyone who can write the record or the file can restore an old, honestly signed entry, and the entry most worth restoring is one retired because its key leaked.

This profile adds a signed manifest with a monotonic `sequence`. It is opt-in, changes nothing in #4524, and adds no fields to `PaymentRequired`, `PaymentPayload` or `SettlementResponse`.

It does not close the gap for every client, and the outcomes below say so. @zambodotdev pointed out in #4320 that an attacker who can write the TXT record can also lower a floor published there. Only a client with a floor from somewhere else can refuse a rollback. A first-time ("cold") client whose only floor is in attacker-writable DNS gets "not checked", not "refused". That split is his, and the vectors test it.

## Wire format

Served at `https://<host>/.well-known/x402-payto-manifest.json` (next to #4524's `x402-payto.json`), from the exact host of the paid resource, no redirects, at most 64 KB.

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
| `v` | `1`. Any other value: `not-checked`. |
| `origin` | Scheme, host and port of the resource, lowercase, default port omitted. |
| `sequence` | Integer, 0 to 2^53−1. Strictly increases with every re-signing; it carries across key rotations. |
| `issued_at` | RFC 3339 UTC. Reported, never used for freshness (same rule as #4524 on age). |
| `complete` | `true` means: these are all payout addresses for this origin on the networks listed. Only `true` can produce `excluded`. |
| `entries` | 1 to 256. `network` is CAIP-2; `address` is compared in full; optional `asset` is CAIP-19; optional `wallet_sig` is the #4524 signed message, reported as #4524's signature status, never deciding the outcome. |
| `alg` | `Ed25519` or `ML-DSA-65`. |
| `kid` | `<selector>._x402key.<host>`, where `<host>` is the resource host. |
| `pub` | Optional; required when the key record carries `h=` instead of `k=`. |
| `sig` | Signature over `UTF-8("x402-payto-manifest:v1\n") ‖ JCS(manifest without "sig")`. JCS is RFC 8785. ML-DSA-65 uses an empty context. |

Every number in the document must be an integer token: no fraction, no exponent. `7.0` is the integer 7 to a JavaScript parser and a float to Python's parser, so the format refuses it. Duplicate member names and lone surrogates are refused. Unknown members are ignored but still covered by the signature. The signature is over the JCS form, not over the served bytes, so a CDN that re-serializes the file doesn't break it.

## Key discovery

The key record follows the shape in wg-identity#16:

```
s1._x402key.api.example.com. TXT "v=x402key1; alg=Ed25519; k=<base64url key>; use=payto; min=7"
pq1._x402key.api.example.com. TXT "v=x402key1; alg=ML-DSA-65; h=sha256:<hex>; use=payto; min=7"
```

`k=` carries the key itself. An Ed25519 key is 43 characters. An ML-DSA-65 key is 1,952 bytes, so it uses `h=`: the SHA-256 of the key goes in DNS and the key goes in `pub`. If `use` is present, it must include `payto`. `min` is optional. Rotating an address means re-signing with a higher `sequence`, and the DNS record doesn't change. A retired address needs no deny-list, because every manifest that lists it has a lower sequence.

## Client verification

Inputs: the 402's `payTo`, `network` and `asset`; the resource URL; the manifest body; DNS; and the client's state, which is `highest_seen` (the highest sequence this client has verified for the origin) and an optional `pinned_floor` that comes from somewhere other than the origin.

1. No manifest: `absent`.
2. Strict parse (RFC 8259 + I-JSON, duplicates refused) and the schema above: otherwise `refused-malformed`.
3. If `v` ≠ 1: `not-checked`.
4. If `origin` ≠ the resource origin, or `kid` is not under `_x402key.<resource host>`: `refused-origin`.
5. If `alg` is unsupported: `not-checked`.
6. Resolve TXT at `kid`. If there isn't exactly one valid `x402key1` record: `not-checked`.
7. Record `alg` ≠ manifest `alg`, `h=` ≠ SHA-256(`pub`), or the signature fails: `refused-signature`.
8. If `sequence` < `highest_seen`, or < `pinned_floor`, or < DNS `min`: `refused-rollback`, checked in that order.
9. Freshness: `warm` if the client has a `highest_seen`, `pinned` if it has an independent floor, otherwise `dns-only`.
10. Look for `payTo` among the entries for `network`. For `eip155`, compare all 40 hex digits, case-insensitively. Other namespaces compare exact bytes. If the entry has `asset`, it must equal the 402's asset.
    - Listed with `warm` or `pinned` freshness: `verified`. Listed with `dns-only`: `not-checked-cold-floor`.
    - Not listed and `complete`: `excluded`. Not listed otherwise: `not-listed`.

The client updates `highest_seen` only after steps 1 to 8 pass. That includes `not-checked-cold-floor`, so a cold client becomes warm on first use.

## Outcomes

| Outcome | Meaning | Client action | #4524 outcome |
|---|---|---|---|
| `verified` | Signed, current against a floor independent of DNS, `payTo` listed | Pay | `verified` |
| `not-checked-cold-floor` | Signed and listed, but the only floor is DNS `min`, which a TXT writer controls | Normal policy. Never report as `verified`. Record the sequence. | `verified` for the binding; rollback unchecked. That is no weaker than #4524 today. |
| `refused-rollback` | Below `highest_seen`, below a pinned floor, or below DNS `min` | SHOULD NOT pay without confirmation | `mismatch` |
| `excluded` | Valid manifest with `complete: true` that doesn't list `payTo` on this network | SHOULD NOT pay without confirmation | `mismatch` |
| `not-listed` | Valid manifest with `complete: false` that doesn't list `payTo` | Fall back to the #4524 record | `absent` |
| `refused-signature` | Bad signature, key hash mismatch, or algorithm mismatch | Decide as if absent; MAY report to the seller | `malformed` (signature status `invalid`) |
| `refused-origin` | Manifest for another origin, or key outside it | Decide as if absent | `malformed` |
| `refused-malformed` | Not strict JSON, duplicate keys, or schema violation | Decide as if absent | `malformed` |
| `not-checked` | Unsupported `v` or `alg`, or no key record | Normal policy | `unchecked` |
| `absent` | No manifest | Fall back to #4524 | `absent` |

`excluded` is allowed for a cold client. A rolled-back manifest can stop a payment, but it can't send one somewhere else.

Below DNS `min` is still refused. That refusal only stops an attacker who controls the web server and not DNS. It is the narrower of the two refusals, and the `rollback-v5-cold-web-only` vector keeps it separate.

## Getting a cold client an independent floor

This profile doesn't mandate any of these:

- **Pinned floor in client config.** Ship `(origin, min sequence)` with the client or its allowlist, the way our build pins a key fingerprint and a minimum version.
- **Transparency log with witnesses.** The seller appends `SHA-256(JCS(manifest))` to an append-only log. A cosigned checkpoint from witnesses the client trusts (C2SP `tlog-witness`) shows the latest sequence. This is the "temporally immutable authorization evidence" that Signed Offers & Receipts §4.5.1 recommends, and the format #4457 proposes for receipts.
- **Out-of-band trust on first use.** The client learns the current sequence once through another channel, such as an operator, a registry, or an earlier session.

A client that uses any of these reports `pinned` (or `witnessed`) freshness.

## Security considerations

- **TXT writer (registrar or DNS compromise):** caught only by `highest_seen` or an independent floor. #4524's hold on new addresses still applies to `entries`, because a manifest with a higher sequence that adds an address is a new address.
- **Web-server-only attacker:** caught by DNS `min`, and by DNS precedence in #4524.
- **Signing-key compromise:** the attacker can mint a higher sequence. Rotate the key under a new selector and keep sequences increasing. A witness log makes the forgery visible.
- **Look-alike addresses:** always compare the full address. The vectors include a 3+3 look-alike and a zero-width character.
- **Parser differentials:** duplicate keys, fraction or exponent numbers, and lone surrogates are refused, so two conforming verifiers can't disagree.

## Post-quantum note

The algorithm is a field, not an assumption. Ed25519 is fine for short-lived keys. ML-DSA-65 (FIPS 204) suits long-lived anchors, where a forgery after a future break would rewrite history. As in #4457, a verifier reports the algorithm of every signature it checked (manifest, witness cosignatures, `wallet_sig`) instead of one "valid" bit. An unknown algorithm gives `not-checked`, never `verified` and never refused.

## Test vectors and verifiers

There are 35 deterministic vectors. Keys come from fixed seeds, and ML-DSA-65 signs in its deterministic mode. Each vector gives the manifest body, the DNS records, the client state and the expected `{outcome, reason, freshness}`. The warm and cold rollback pair is `rollback-v5-warm` and `rollback-v5-cold-min-lowered`. Two independent verifiers reproduce all 35: one in Node on @noble, one in Python on `cryptography` and pure-Python FIPS 204. [link to vectors]

## Open questions

1. Should a `use=payto` key record work like #4524's DNS precedence, so that once it is published, a missing or refused manifest counts against the `payTo` instead of falling back?
2. Should `kid` be allowed under a parent domain, up to the registrable domain, or stay limited to the exact host?
3. Should `min` stay in the key record, or is a witness log the only floor worth specifying?

Thanks to @zambodotdev for the cold/warm split and to @benmcalillycreative for keeping this separate from #4524 and offering to reuse the rollback cases in the guard tests.
