// Generates manifest-vectors.json: deterministic test vectors for the signed payout manifest profile.
// Every key comes from a fixed seed (SHA-256 of a label); Ed25519 is deterministic by construction and
// ML-DSA-65 is signed in its deterministic variant (FIPS 204, rnd = 0^32). Running this twice must give
// byte-identical output:  node generar.mjs > /tmp/a.json && cmp /tmp/a.json manifest-vectors.json
//
// TEST KEYS ONLY. The seeds are public on purpose; nothing here is a production key.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519, ml_dsa65 } from '../noble.mjs';

const DOMAIN_SEP = 'x402-payto-manifest:v1\n';
const sha = (s) => createHash('sha256').update(s).digest();
const hex = (b) => Buffer.from(b).toString('hex');
const b64u = (b) => Buffer.from(b).toString('base64url');

// JCS (RFC 8785) for the value space this profile allows: objects, arrays, strings, booleans, integers.
function jcs(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  if (typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`;
  if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new Error('only safe integers');
  return JSON.stringify(v);
}

// ---- test keys --------------------------------------------------------------------------------
const label = (n) => `x402-payto-manifest/test-vectors/v1/${n}`;
function edKey(name) {
  const seed = sha(label(name));
  return { name, alg: 'Ed25519', seed_hex: hex(seed), secret: seed, pub: ed25519.getPublicKey(seed) };
}
function mldsaKey(name) {
  const seed = sha(label(name));
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { name, alg: 'ML-DSA-65', seed_hex: hex(seed), secret: secretKey, pub: publicKey };
}
const A = edKey('ed25519/A');      // the seller's real key, published in DNS
const B = edKey('ed25519/B');      // an attacker's key
const C = mldsaKey('ml-dsa-65/C'); // the seller's ML-DSA-65 key (DNS carries its SHA-256)
const D = mldsaKey('ml-dsa-65/D'); // an attacker's ML-DSA-65 key

function sign(key, bytes) {
  return key.alg === 'Ed25519' ? ed25519.sign(bytes, key.secret) : ml_dsa65.sign(bytes, key.secret, { extraEntropy: false });
}

// ---- synthetic addresses (not real wallets) ---------------------------------------------------
const evm = (n) => '0x' + hex(sha(label('addr/' + n))).slice(0, 40);
const ADDR_CURRENT = evm('current');            // listed in v7
const ADDR_RETIRED = evm('retired-leaked-key'); // listed in v5, retired because its key leaked
const REAL = '0x9dd' + hex(sha(label('addr/real-mid'))).slice(0, 32) + '49b06';
const LOOKALIKE = '0x9dd' + hex(sha(label('addr/fake-mid'))).slice(0, 32) + '49b06'; // same first 3 + last 5
const SOL = 'Fq8Xr4d9mVb2LkTzWcN7pQh3sYeJ6uRaG5oKiB1nDxEt'; // synthetic base58-looking string
const BASE = 'eip155:8453';
const USDC_BASE = 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const SOLANA = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';

const HOST = 'api.example.com';
const ORIGIN = `https://${HOST}`;
const KID_A = `s1._x402key.${HOST}`;
const KID_C = `pq1._x402key.${HOST}`;
const RESOURCE = `${ORIGIN}/v1/forecast`;

const recA = (min) => `v=x402key1; alg=Ed25519; k=${b64u(A.pub)}; use=payto${min == null ? '' : `; min=${min}`}`;
const recC = (min) => `v=x402key1; alg=ML-DSA-65; h=sha256:${hex(sha(C.pub))}; use=payto${min == null ? '' : `; min=${min}`}`;

function manifest({ sequence, entries, complete = true, key = A, kid = KID_A, alg, origin = ORIGIN, pub, issued_at, extra = {} }) {
  const body = {
    v: 1, origin, sequence,
    issued_at: issued_at ?? `2026-11-${10 + sequence}T00:00:00Z`,
    complete, entries, alg: alg ?? key.alg, kid, ...extra,
  };
  if (pub) body.pub = b64u(pub);
  const sig = sign(key, Buffer.from(DOMAIN_SEP + jcs(body), 'utf8'));
  return { ...body, sig: b64u(sig) };
}
const text = (m) => jcs(m); // canonical serving

const v7Entries = [
  { network: BASE, address: ADDR_CURRENT, asset: USDC_BASE },
  { network: SOLANA, address: SOL },
];
const v5Entries = [
  { network: BASE, address: ADDR_RETIRED, asset: USDC_BASE },
  { network: SOLANA, address: SOL },
];
const m7 = manifest({ sequence: 7, entries: v7Entries });
const m5 = manifest({ sequence: 5, entries: v5Entries });

const req = (payTo, network = BASE, asset = USDC_BASE) => ({ resource: RESOURCE, network, payTo, asset });
const dnsA = (min) => ({ [KID_A]: [recA(min)] });
const warm = (n) => ({ highest_seen: n, pinned_floor: null });
const pinned = (n) => ({ highest_seen: null, pinned_floor: n });
const cold = { highest_seen: null, pinned_floor: null };

// Two-field assertion (schema_version 2). `binding` is the #4524 outcome for the payTo binding, in #4524's own
// vocabulary (verified | mismatch | malformed | absent | unchecked). `rollback` is this profile's rollback check:
//   checked                 steps 1-8 passed against highest_seen or a pinned floor
//   not-checked-cold-floor  the signature verified, but the only floor is the DNS min a TXT writer controls
//   refused                 step 8 refused (rollback_reason says which floor)
//   not-checked             the profile stopped before step 8, so nothing about the sequence is known
// This table is the generator's statement of the expected values; each verifier computes them on its own.
const BINDING = {
  'verified': 'verified', 'not-checked-cold-floor': 'verified', 'refused-rollback': 'mismatch', 'excluded': 'mismatch',
  'not-listed': 'absent', 'refused-signature': 'malformed', 'refused-origin': 'malformed', 'refused-malformed': 'malformed',
  'not-checked': 'unchecked', 'absent': 'absent',
};
const STOPPED_BEFORE_FLOOR = {
  'absent': 'no-manifest', 'refused-malformed': 'malformed', 'refused-origin': 'origin-not-verified',
  'refused-signature': 'signature-not-verified',
};
function twoFields(outcome, reason, freshness) {
  let rollback, rollback_reason;
  if (outcome === 'refused-rollback') { rollback = 'refused'; rollback_reason = reason; }
  else if (outcome === 'not-checked') { rollback = 'not-checked'; rollback_reason = reason; }
  else if (outcome in STOPPED_BEFORE_FLOOR) { rollback = 'not-checked'; rollback_reason = STOPPED_BEFORE_FLOOR[outcome]; }
  else if (freshness === 'dns-only') { rollback = 'not-checked-cold-floor'; rollback_reason = 'no-independent-floor'; }
  else { rollback = 'checked'; rollback_reason = null; }
  return { outcome, reason, freshness, binding: BINDING[outcome], rollback, rollback_reason };
}
const exp = (e) => twoFields(e[0], e[1] ?? null, e[2] ?? null);

const vectors = [];
const add = (id, description, input, expected, extra = {}) => vectors.push({ id, description, ...extra, input, expected: exp(expected) });

// --- valid manifests
add('valid-v7-warm', 'Valid v7, payTo listed, client has already seen v7.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(7), client: warm(7) }, ['verified', null, 'warm']);
add('valid-v7-warm-advance', 'Valid v7 to a client that had seen v6: sequence moved forward.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(6), client: warm(6) }, ['verified', null, 'warm']);
add('valid-v7-pinned', 'Valid v7 to a cold client with an independent pinned floor of 7.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(7), client: pinned(7) }, ['verified', null, 'pinned']);
add('valid-v7-cold-dns-floor', 'Valid v7 to a cold client whose only floor is the DNS min. Binding verified, rollback not checked.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(7), client: cold }, ['not-checked-cold-floor', null, 'dns-only']);

// --- the rollback pair (zambodotdev's split) and its neighbours
add('rollback-v5-warm', 'Restored v5 (lists the retired address) to a WARM client that has seen v7. The attacker also lowered DNS min to 5; highest-seen still refuses.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(5), client: warm(7) }, ['refused-rollback', 'below-highest-seen']);
add('rollback-v5-cold-min-lowered', 'Same restored v5 to a COLD client, DNS min lowered to 5 by an attacker who can write the TXT. Nothing independent says v7 exists: not checked, not refused.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(5), client: cold }, ['not-checked-cold-floor', null, 'dns-only']);
add('rollback-v5-cold-pinned', 'Restored v5 to a cold client with an independent pinned floor of 7 (DNS min lowered to 5): refused.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(5), client: pinned(7) }, ['refused-rollback', 'below-pinned-floor']);
add('rollback-v5-cold-web-only', 'Restored v5 served from .well-known by an attacker who controls only the web server; DNS min is still 7: refused.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(7), client: cold }, ['refused-rollback', 'below-dns-min']);

// --- signature / key
add('tampered-entry', 'One hex character of the listed address changed after signing.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7).replace(ADDR_CURRENT, ADDR_CURRENT.slice(0, -1) + (ADDR_CURRENT.endsWith('0') ? '1' : '0')), dns: dnsA(7), client: warm(7) }, ['refused-signature', 'bad-signature']);
add('wrong-key', 'Manifest re-signed with another Ed25519 key; DNS publishes the seller key.',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 8, entries: v7Entries, key: B })), dns: dnsA(7), client: warm(7) }, ['refused-signature', 'bad-signature']);
add('origin-mismatch', 'Validly signed manifest for another origin served on this host.',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, origin: 'https://pay.example.net' })), dns: dnsA(7), client: warm(7) }, ['refused-origin', 'origin-mismatch']);
add('kid-outside-origin', 'kid points to a key record under a domain the attacker controls.',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 9, entries: v7Entries, key: B, kid: 's1._x402key.example.net' })), dns: { ...dnsA(7), 's1._x402key.example.net': [`v=x402key1; alg=Ed25519; k=${b64u(B.pub)}; use=payto`] }, client: warm(7) }, ['refused-origin', 'kid-outside-origin']);
add('no-key-record', 'kid names a selector with no TXT record.',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, kid: `s2._x402key.${HOST}` })), dns: dnsA(7), client: warm(7) }, ['not-checked', 'no-key-record']);
add('alg-mismatch', 'Manifest says Ed25519 but the key record at kid declares ML-DSA-65.',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, kid: KID_C })), dns: { [KID_C]: [recC(7)] }, client: warm(7) }, ['refused-signature', 'alg-mismatch']);

// --- membership
add('complete-absent-excluded', 'complete=true and payTo is not listed for the network.',
  { request: req(LOOKALIKE.replace('9dd', '123')), manifest_text: text(m7), dns: dnsA(7), client: warm(7) }, ['excluded', null, 'warm']);
add('complete-absent-excluded-cold', 'complete=true, payTo not listed, cold client: excluded is safe without an independent floor (a rollback can deny, not redirect).',
  { request: req(LOOKALIKE.replace('9dd', '123')), manifest_text: text(m7), dns: dnsA(7), client: cold }, ['excluded', null, 'dns-only']);
add('incomplete-absent-not-listed', 'complete=false and payTo is not listed: no conclusion from the manifest.',
  { request: req(LOOKALIKE.replace('9dd', '123')), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, complete: false })), dns: dnsA(7), client: warm(7) }, ['not-listed', null, 'warm']);
add('network-mismatch', 'payTo is listed for Base but the 402 quotes it on Ethereum mainnet; matching is per network.',
  { request: req(ADDR_CURRENT, 'eip155:1', 'eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48'), manifest_text: text(m7), dns: dnsA(7), client: warm(7) }, ['excluded', null, 'warm']);
const mReal = manifest({ sequence: 7, entries: [{ network: BASE, address: REAL, asset: USDC_BASE }] });
add('lookalike-3-3', `Manifest lists ${REAL}; the 402 quotes ${LOOKALIKE} (same first 3 and last 5 hex). Full-length comparison: not matched.`,
  { request: req(LOOKALIKE), manifest_text: text(mReal), dns: dnsA(7), client: warm(7) }, ['excluded', null, 'warm']);
add('lookalike-present-real', 'Control for the look-alike case: the real address matches (case-insensitive hex).',
  { request: req(REAL.toUpperCase().replace('0X', '0x')), manifest_text: text(mReal), dns: dnsA(7), client: warm(7) }, ['verified', null, 'warm']);
add('zero-width-payto', 'payTo with a zero-width space inside: never matches a listed address.',
  { request: req(ADDR_CURRENT.slice(0, 20) + '​' + ADDR_CURRENT.slice(20)), manifest_text: text(m7), dns: dnsA(7), client: warm(7) }, ['excluded', null, 'warm']);

// --- encoding
const dupText = text(m7).replace('"sequence":7', '"sequence":7,"sequence":5');
add('duplicate-key', 'Duplicate "sequence" member. Parsers that keep the first or the last would disagree.',
  { request: req(ADDR_CURRENT), manifest_text: dupText, dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'duplicate-key']);
const dupEntry = text(m7).replace(`"address":"${ADDR_CURRENT}"`, `"address":"${ADDR_RETIRED}","address":"${ADDR_CURRENT}"`);
add('duplicate-key-in-entry', 'Duplicate "address" inside an entry.',
  { request: req(ADDR_CURRENT), manifest_text: dupEntry, dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'duplicate-key']);
// Non-canonical serving: pretty-printed, keys in reverse order, escaped characters. Signature is over JCS, so it verifies.
function noncanonical(m) {
  const rev = (v) => Array.isArray(v) ? v.map(rev) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().reverse().map((k) => [k, rev(v[k])])) : v;
  return JSON.stringify(rev(m), null, 2).replace('"https://', '"\\u0068ttps:\\/\\/').replace('"Ed25519"', '"Ed\\u00325519"') + '\n';
}
add('non-canonical-encoding', 'Served pretty-printed, keys reversed, with \\u and \\/ escapes. The signature covers the JCS form, so a verifier that canonicalizes accepts it.',
  { request: req(ADDR_CURRENT), manifest_text: noncanonical(m7), dns: dnsA(7), client: warm(7) }, ['verified', null, 'warm']);
add('number-with-fraction', '"sequence":7.0. Same value in JavaScript, a float in Python: numbers with a fraction or exponent are refused.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7).replace('"sequence":7', '"sequence":7.0'), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema']);
add('number-with-exponent', '"sequence":7e0 is refused for the same reason.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7).replace('"sequence":7', '"sequence":7e0'), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema']);
add('sequence-too-large', 'sequence above 2^53-1 cannot round-trip through every JSON parser.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7).replace('"sequence":7', '"sequence":9007199254740993'), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema']);
add('lone-surrogate', 'A lone UTF-16 surrogate escape in a string: not I-JSON, cannot be canonicalized.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7).replace('"complete":true', '"complete":true,"note":"\\ud800"'), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'invalid-json']);
add('not-json', 'Served body is not JSON (a soft-404 HTML page).',
  { request: req(ADDR_CURRENT), manifest_text: '<!doctype html><title>Not found</title>', dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'invalid-json']);
add('absent', 'No manifest served: fall back to the #4524 record.',
  { request: req(ADDR_CURRENT), manifest_text: null, dns: dnsA(7), client: warm(7) }, ['absent']);

// --- algorithm agility
const m7pq = manifest({ sequence: 7, entries: v7Entries, key: C, kid: KID_C, pub: C.pub });
add('mldsa65-valid', 'ML-DSA-65 manifest; DNS carries h=sha256 of the key, the key rides in "pub".',
  { request: req(ADDR_CURRENT), manifest_text: text(m7pq), dns: { [KID_C]: [recC(7)] }, client: warm(7) }, ['verified', null, 'warm']);
add('mldsa65-key-hash-mismatch', 'Attacker swaps "pub" for its own ML-DSA-65 key and re-signs; the DNS hash does not match.',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 8, entries: v7Entries, key: D, kid: KID_C, pub: D.pub })), dns: { [KID_C]: [recC(7)] }, client: warm(7) }, ['refused-signature', 'key-hash-mismatch']);
add('mldsa65-tampered', 'ML-DSA-65 manifest with the complete flag flipped after signing.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7pq).replace('"complete":true', '"complete":false'), dns: { [KID_C]: [recC(7)] }, client: warm(7) }, ['refused-signature', 'bad-signature']);
add('unknown-alg', 'alg the client does not implement: not checked (never refused, never verified).',
  { request: req(ADDR_CURRENT), manifest_text: text({ ...m7, alg: 'Falcon-512' }), dns: { [KID_A]: ['v=x402key1; alg=Falcon-512; h=sha256:' + '00'.repeat(32) + '; use=payto; min=7'] }, client: warm(7) }, ['not-checked', 'unsupported-alg']);
add('unknown-version', 'v=2: a format this client does not know.',
  { request: req(ADDR_CURRENT), manifest_text: text({ ...m7, v: 2 }), dns: dnsA(7), client: warm(7) }, ['not-checked', 'unsupported-version']);

// --- the stripped key record (vina, via zambodotdev, Colony thread; ruled in x402-foundation/x402#4564)
const VINA = 'vina (via zambodotdev, Colony thread)';
add('rollback-v5-cold-no-floor', 'Restored v5 (lists the retired address) to a COLD client, and the key record at kid has been deleted. Step 6 stops: no key, so no signature was verified and no floor exists. A missing record is not min=0; reporting not-checked-cold-floor here would claim a verified signature that never happened.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: {}, client: cold }, ['not-checked', 'no-key-record'], { credit: VINA });
add('rollback-v5-warm-no-floor', 'The same strip against a WARM client that has seen v7. Still not-checked / no-key-record: the signature cannot be checked, so the manifest\'s own sequence cannot be trusted to refuse it either, and the payTo is never reported as verified.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: {}, client: warm(7) }, ['not-checked', 'no-key-record'], { credit: VINA });

// --- multi-step: the cold -> warm transition (client state carried between fetches)
// A `steps` vector starts from input.client and runs each step in order. After each step the client sets
// highest_seen = max(highest_seen, sequence) if and only if steps 1-8 passed (rollback is `checked` or
// `not-checked-cold-floor`). Each step's expected result carries `client_after`, the state after that step.
function addSteps(id, description, client, steps, extra = {}) {
  let state = { ...client };
  const expSteps = steps.map((st) => {
    const e = exp(st.expected);
    if (e.rollback === 'checked' || e.rollback === 'not-checked-cold-floor') {
      state = { ...state, highest_seen: state.highest_seen == null ? st.sequence : Math.max(state.highest_seen, st.sequence) };
    }
    return { ...e, client_after: { ...state } };
  });
  const inputSteps = steps.map(({ request, manifest_text, dns }) => ({ request, manifest_text, dns }));
  const last = expSteps[expSteps.length - 1];
  const { client_after, ...final } = last;
  vectors.push({ id, description, ...extra, input: { client, steps: inputSteps }, expected: { ...final, steps: expSteps } });
}
addSteps('rollback-cold-then-warm', 'Cold client fetches v7 (DNS min 7): not-checked-cold-floor, and it records highest_seen=7. The attacker then restores v5 and lowers DNS min to 5: refused-rollback below-highest-seen. A third fetch of v7 is verified [warm]. Cold is a one-time state, and the refusal comes from the state the first, unverified-floor fetch left behind.',
  cold, [
    { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(7), sequence: 7, expected: ['not-checked-cold-floor', null, 'dns-only'] },
    { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(5), sequence: 5, expected: ['refused-rollback', 'below-highest-seen'] },
    { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(7), sequence: 7, expected: ['verified', null, 'warm'] },
  ]);

// --- open question 1, resolved in x402-foundation/x402#4564 (zambodotdev and vina): a use=payto key record the client
// could not verify does not count against the payTo. The manifest adds nothing either way, rollback stays not-checked,
// and binding is whatever #4524 says for the plain payout proof. input.payout_proof_4524 is that #4524 outcome, which
// the client computed separately (these verifiers do not check #4524 records); the record itself is in dns for context.
const proof4524 = (addr) => `v=x402payto1; a=${addr}; d=2026-11-17`;
vectors.push({
  id: 'stripped-record-with-valid-4524-proof',
  description: 'The manifest key record at kid has been deleted, and a valid #4524 DNS proof lists the same payTo. An unverifiable key record does not count against the payTo: rollback not-checked (no-key-record), never refused, and binding follows #4524 (verified). A record that verifies and whose manifest refuses would still be a refusal.',
  credit: 'zambodotdev and vina (via zambodotdev, Colony thread); ruled in x402-foundation/x402#4564',
  input: { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: { [`_x402-payto.${HOST}`]: [proof4524(ADDR_CURRENT)] }, client: cold, payout_proof_4524: 'verified' },
  expected: { ...exp(['not-checked', 'no-key-record']), binding: 'verified' },
});

// --- AMBIGUEDADES.md C3: the same hand-off on the other two unverifiable paths. An unsupported alg (step 5) or v
// (step 3) is not-checked like a missing record, so it never counts against the payTo and binding is #4524's result.
// The inputs are those of unknown-alg and unknown-version plus a valid #4524 proof for the same payTo. The v=2 body
// keeps the v1 schema (C1, a v2 that drops v1 fields, is a separate question).
const C3 = 'AMBIGUEDADES.md C3; ids from x402-foundation/x402#4564';
vectors.push({
  id: 'unknown-alg-with-valid-4524-proof',
  description: 'alg the client does not implement (step 5), and a valid #4524 DNS proof lists the same payTo. An unsupported alg is an unverifiable key record: rollback not-checked (unsupported-alg), never refused, and binding follows #4524 (verified).',
  credit: C3,
  input: { request: req(ADDR_CURRENT), manifest_text: text({ ...m7, alg: 'Falcon-512' }), dns: { [KID_A]: ['v=x402key1; alg=Falcon-512; h=sha256:' + '00'.repeat(32) + '; use=payto; min=7'], [`_x402-payto.${HOST}`]: [proof4524(ADDR_CURRENT)] }, client: warm(7), payout_proof_4524: 'verified' },
  expected: { ...exp(['not-checked', 'unsupported-alg']), binding: 'verified' },
});
vectors.push({
  id: 'unknown-version-with-valid-4524-proof',
  description: 'v=2, a format this client does not know (step 3), and a valid #4524 DNS proof lists the same payTo. An unsupported version is an unverifiable key record: rollback not-checked (unsupported-version), never refused, and binding follows #4524 (verified).',
  credit: C3,
  input: { request: req(ADDR_CURRENT), manifest_text: text({ ...m7, v: 2 }), dns: { ...dnsA(7), [`_x402-payto.${HOST}`]: [proof4524(ADDR_CURRENT)] }, client: warm(7), payout_proof_4524: 'verified' },
  expected: { ...exp(['not-checked', 'unsupported-version']), binding: 'verified' },
});

const out = {
  name: 'x402 signed payout manifest: test vectors',
  version: 1,
  schema_version: 2,
  release: '1.3.0',
  generated_by: 'research/x402-manifiesto-payto/vectors/generar.mjs (deterministic; regenerate and cmp)',
  signing_input: 'UTF-8("x402-payto-manifest:v1\\n") || JCS(manifest without "sig")',
  notes: [
    'TEST KEYS ONLY. Seeds are SHA-256 of the labels below and are public on purpose.',
    'ML-DSA-65 signatures use the deterministic variant (FIPS 204 hedged=false, empty context).',
    'manifest_text is the exact body served at /.well-known/x402-payto-manifest.json (null = 404).',
    'dns maps a TXT owner name to its records, each already joined from its character strings. A name not in the map has no TXT records.',
    'client.highest_seen is the highest sequence this client has verified for the origin; client.pinned_floor is a floor obtained independently of the origin (config, witness, out of band).',
    'schema_version 2: every expected result asserts two fields that must not be flattened. binding = the #4524 outcome for the payTo binding, in #4524 vocabulary (verified | mismatch | malformed | absent | unchecked). rollback = checked | not-checked-cold-floor | refused | not-checked, with rollback_reason. outcome, reason and freshness are kept from schema_version 1.',
    'not-checked-cold-floor is reachable only after the signature verified. A missing or invalid key record is rollback not-checked (no-key-record), never min=0.',
    'A vector whose input has `steps` runs each step in order from input.client, carrying client state: highest_seen = max(highest_seen, sequence) after a step whose rollback is checked or not-checked-cold-floor. expected.steps[i] holds each step result plus client_after; the top-level expected fields repeat the last step.',
    'input.payout_proof_4524 (optional) is the #4524 outcome the client obtained for the plain payout proof. When the manifest outcome is not-checked (no valid key record, unsupported alg or version), the manifest adds nothing and binding is that #4524 outcome; without the field it is unchecked. Never refused: an unverifiable record does not count against the payTo (open question 1, resolved in x402-foundation/x402#4564).',
    'rollback-v5-cold-no-floor and rollback-v5-warm-no-floor: case proposed by vina (via zambodotdev, Colony thread), ruled in x402-foundation/x402#4564.',
  ],
  keys: [A, B, C, D].map((k) => ({ name: k.name, alg: k.alg, seed_label: label(k.name), seed_hex: k.seed_hex, public_key_b64url: b64u(k.pub), public_key_sha256: hex(sha(k.pub)) })),
  vectors,
};
const dest = process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), 'manifest-vectors.json');
writeFileSync(dest, JSON.stringify(out, null, 2) + '\n');
console.error(`wrote ${vectors.length} vectors to ${dest}`);
