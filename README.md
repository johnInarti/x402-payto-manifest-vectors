# x402 payout manifest: test vectors and reference verifiers

Deterministic test vectors and two independent reference verifiers for a **signed payout manifest with a sequence floor**. It's an additive profile to the payout-address proofs discussed in [x402-foundation/x402#4320](https://github.com/x402-foundation/x402/issues/4320) and implemented as an extension in [#4524](https://github.com/x402-foundation/x402/pull/4524).

The proposal text is in [`PROPOSAL.md`](PROPOSAL.md).

## What the vectors cover

There are 35 cases. Each one gives the manifest body, the DNS records, the client state and the expected `{outcome, reason, freshness}`.

- **The rollback pair.** This is the case @zambodotdev raised in #4320:
  - `rollback-v5-warm`: a restored v5 manifest reaches a client that has already seen v7, with the DNS `min` lowered to 5. Expected: `refused-rollback`.
  - `rollback-v5-cold-min-lowered`: the same v5 reaches a cold client, and the floor exists only in DNS the attacker controls. Expected: `not-checked-cold-floor`, not `verified`.
  - `rollback-v5-cold-pinned`: a cold client with an independent pinned floor of 7. Expected: `refused-rollback`.
- **Signature, origin and key binding**, for both Ed25519 and ML-DSA-65 (deterministic mode).
- **`complete=true` exclusion** versus `complete=false` not-listed.
- **Parsing traps:**
  - duplicate JSON keys and non-canonical encodings;
  - `7.0` and `7e0` as a sequence, and a sequence above 2^53;
  - a lone UTF-16 surrogate and a zero-width character;
  - an HTML 404 served as the manifest.
- **A 3+3 look-alike payout address.**

## Run

```sh
npm ci                                   # @noble/post-quantum 0.6.1, @noble/curves 2.2.0
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
PYTHON=.venv/bin/python bash verificador/correr.sh
```

Expected output:

```
deterministic: identical
node: 35/35 vectors reproduce the expected outcome
python: 35/35 vectors reproduce the expected outcome (Ed25519: cryptography, ML-DSA-65: dilithium-py)
```

`vectors/generar.mjs` regenerates `vectors/manifest-vectors.json` byte for byte. When a Python library is missing, the verifier reports SKIP, never PASS.

**All keys are test keys.** They're derived from public labels (`seed = SHA-256(label)`), and none is used in production.

## License

Apache-2.0. Maintained by FractalAI (Colombia). Corrections and additional cases are welcome as issues or PRs.
