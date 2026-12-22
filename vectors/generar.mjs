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

// v1.5.0, D2 ("Unverifiable floor" in PROPOSAL.md). A warm or pinned client (highest_seen or pinned_floor set) whose
// fetch stops at step 6 (no valid key record) or step 7 (refused-signature) reports rollback refused with
// rollback_reason floor-unverifiable. outcome, reason, freshness and binding are unchanged, so binding is still
// combined with #4524 by rule 4 and never becomes a mismatch on this account. A cold client is unchanged (it has no
// floor to protect), and steps 3 and 5 (unsupported v or alg) are unchanged. This is the generator's statement of
// the rule; each verifier computes it on its own.
function hasFloor(client) { return client.highest_seen != null || client.pinned_floor != null; }
function stopsAtStep6or7(e) { return e.outcome === 'refused-signature' || (e.outcome === 'not-checked' && e.reason === 'no-key-record'); }
function floorUnverifiable(e, client) {
  return hasFloor(client) && stopsAtStep6or7(e) ? { ...e, rollback: 'refused', rollback_reason: 'floor-unverifiable' } : e;
}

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
add('rollback-v5-warm-no-floor', 'The same strip against a WARM client that has seen v7. Still not-checked / no-key-record: the signature cannot be checked, so the manifest\'s own sequence cannot be trusted to refuse it either, and the payTo is never reported as verified. Since v1.5.0 (D2) the client\'s floor is what cannot be checked: rollback refused (floor-unverifiable), outcome and binding unchanged.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: {}, client: warm(7) }, ['not-checked', 'no-key-record'], { credit: VINA });

// --- multi-step: the cold -> warm transition (client state carried between fetches)
// A `steps` vector starts from input.client and runs each step in order. After each step the client sets
// highest_seen = max(highest_seen, sequence) if and only if steps 1-8 passed (rollback is `checked` or
// `not-checked-cold-floor`). Each step's expected result carries `client_after`, the state after that step.
function addSteps(id, description, client, steps, extra = {}) {
  let state = { ...client };
  const expSteps = steps.map((st) => {
    const e = floorUnverifiable(exp(st.expected), state);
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

// ================================================================================================
// v1.4.0: decisions on AMBIGUEDADES.md and the new D1, published in x402-foundation/x402#4564
// (comment 7405148434). Cases 1 to 41 above are unchanged; everything below is appended.
// ================================================================================================
const DECIDED = (item) => `AMBIGUEDADES.md ${item}; decided in x402-foundation/x402#4564`;
const sha512 = (b) => createHash('sha512').update(b).digest();
// Sign an arbitrary body (for documents manifest() can't build: v2 shapes, missing members).
const signBody = (key, body) => ({ ...body, sig: b64u(sign(key, Buffer.from(DOMAIN_SEP + jcs(body), 'utf8'))) });
const bodyOf = (m) => { const { sig, ...b } = m; return b; };

// --- D1, "Combining with #4524". The manifest result M is combined with the client's #4524 result P:
//   1. a #4524 mismatch is never lifted;
//   2. only refused-rollback and excluded add a mismatch;
//   3. verified and not-checked-cold-floor give verified;
//   4. everything else passes P through (the binding column of the table when there is no P).
// When rule 1 overrides a manifest that verified, the outcome is binding-mismatch: rollback stays checked or
// not-checked-cold-floor, and highest_seen is still updated. This is the generator's statement of the rule.
function combine4524(e, p) {
  if (p === 'mismatch') {
    return (e.outcome === 'verified' || e.outcome === 'not-checked-cold-floor')
      ? { ...e, outcome: 'binding-mismatch', binding: 'mismatch' } : { ...e, binding: 'mismatch' };
  }
  if (['refused-rollback', 'excluded', 'verified', 'not-checked-cold-floor'].includes(e.outcome)) return e;
  return p == null ? e : { ...e, binding: p };
}
// The #4524 record is in dns for context only: for `verified` it lists the payTo, for `mismatch` another address.
function with4524(input, p) {
  const listed = p === 'verified' ? input.request.payTo : (input.request.payTo === ADDR_CURRENT ? ADDR_RETIRED : ADDR_CURRENT);
  return { ...input, dns: { ...input.dns, [`_x402-payto.${HOST}`]: [proof4524(listed)] }, payout_proof_4524: p };
}
const byId = Object.fromEntries(vectors.map((v) => [v.id, v]));
const D1 = 'D1, found and decided in x402-foundation/x402#4564';
function addD1(id, description, from, p) {
  const src = byId[from];
  vectors.push({ id, description, credit: D1, input: with4524(src.input, p), expected: combine4524(src.expected, p) });
}
addD1('malformed-with-4524-mismatch', 'A web-server-only attacker serves "{" at the manifest path while #4524 reports mismatch. refused-malformed decides as if absent, so the #4524 mismatch stands: binding mismatch, never malformed (rule 1).',
  'not-json', 'mismatch');
vectors[vectors.length - 1].input.manifest_text = '{';
addD1('bad-signature-with-4524-mismatch', 'Tampered manifest (bad signature) while #4524 reports mismatch. The refused manifest does not lift the #4524 mismatch: binding mismatch (rule 1).',
  'tampered-entry', 'mismatch');
addD1('origin-mismatch-with-4524-mismatch', 'Manifest for another origin while #4524 reports mismatch: binding mismatch (rule 1).',
  'origin-mismatch', 'mismatch');
addD1('not-listed-with-4524-mismatch', 'Valid complete=false manifest that does not list the payTo, while #4524 reports mismatch: not-listed adds nothing, binding mismatch (rule 1).',
  'incomplete-absent-not-listed', 'mismatch');
addD1('verified-with-4524-mismatch', 'Valid v7 that lists the payTo to a warm client, while #4524 reports mismatch (for example an address #4524 still holds). Rule 1 overrides the verified manifest: outcome binding-mismatch, binding mismatch, rollback checked, and highest_seen is updated.',
  'valid-v7-warm', 'mismatch');
addD1('bad-signature-with-valid-4524-proof', 'Tampered manifest (bad signature) next to a valid #4524 proof for the same payTo. refused-signature decides as if absent: binding passes #4524 through (verified, rule 4). The client is warm, so since v1.5.0 (D2) rollback is refused (floor-unverifiable).',
  'tampered-entry', 'verified');
addD1('excluded-with-valid-4524-proof', 'Valid complete=true manifest that does not list the payTo, next to a #4524 proof that verifies it. A verified record that excludes is positive evidence: binding mismatch (rule 2).',
  'complete-absent-excluded', 'verified');

// --- C1: version before schema. Step 2 checks strict JSON and an integer v; step 3 gives not-checked for any v other
// than 1 without reading anything else; only then the v1 schema applies.
const C1 = DECIDED('C1');
const m7body = bodyOf(m7);
const v2renamed = (() => { const { entries, ...b } = m7body; return signBody(A, { ...b, v: 2, payees: entries }); })();
add('v2-renamed-fields', 'v=2 document that renames "entries" to "payees" (a future format). Version is checked before the v1 schema: not-checked (unsupported-version), never refused-malformed.',
  { request: req(ADDR_CURRENT), manifest_text: text(v2renamed), dns: dnsA(7), client: warm(7) }, ['not-checked', 'unsupported-version'], { credit: C1 });
{
  const input = with4524({ request: req(ADDR_CURRENT), manifest_text: text(v2renamed), dns: dnsA(7), client: warm(7) }, 'verified');
  vectors.push({ id: 'v2-renamed-fields-with-valid-4524-proof', description: 'The same v=2 document next to a valid #4524 proof for the payTo: not-checked, so binding is the #4524 result (verified).',
    credit: C1, input, expected: combine4524(exp(['not-checked', 'unsupported-version']), 'verified') });
}
add('v2-minimal', 'The body is {"v":2} and nothing else: same result as a 404 under question 1, not-checked (unsupported-version).',
  { request: req(ADDR_CURRENT), manifest_text: '{"v":2}', dns: dnsA(7), client: warm(7) }, ['not-checked', 'unsupported-version'], { credit: C1 });
add('v-missing', 'Signed v7 without a "v" member: step 2 needs an integer v, refused-malformed (schema).',
  { request: req(ADDR_CURRENT), manifest_text: text(signBody(A, (({ v, ...b }) => b)(m7body))), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema'], { credit: C1 });
add('v-string', 'Signed v7 with "v":"1" (a string): refused-malformed (schema), not not-checked.',
  { request: req(ADDR_CURRENT), manifest_text: text(signBody(A, { ...m7body, v: '1' })), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema'], { credit: C1 });
add('v-fraction', 'v7 served with "v":1.0: not an integer token, refused-malformed (schema).',
  { request: req(ADDR_CURRENT), manifest_text: text(m7).replace('"v":1}', '"v":1.0}'), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema'], { credit: C1 });
add('v1-missing-entries', 'Signed v=1 document without "entries": the v1 schema applies after the version check, refused-malformed (schema).',
  { request: req(ADDR_CURRENT), manifest_text: text(signBody(A, (({ entries, ...b }) => b)(m7body))), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema'], { credit: C1 });

// --- C4: the selector is one label of [a-z0-9_-]{1,63} after ASCII lowercasing, no trailing dot, whole-string match.
const C4 = DECIDED('C4');
const withKid = (kid, dnsNames, extra = {}) => ({
  request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, kid })),
  dns: Object.fromEntries(dnsNames.map((n) => [n, [recA(7)]])), client: warm(7), ...extra,
});
add('selector-underscore', 'Selector "s_1" (underscore). The grammar is [a-z0-9_-]{1,63}: verified.',
  withKid(`s_1._x402key.${HOST}`, [`s_1._x402key.${HOST}`]), ['verified', null, 'warm'], { credit: `${C4}; vector proposed by @zambodotdev` });
add('selector-control-char', 'Selector "s1\\n" (trailing newline). Whole-string match: a regex whose $ matches before a final newline accepts it. refused-origin.',
  withKid(`s1\n._x402key.${HOST}`, [`s1\n._x402key.${HOST}`]), ['refused-origin', 'kid-outside-origin'], { credit: C4 });
add('selector-non-ascii', 'Selector "\\u212a1": KELVIN SIGN, which Unicode lowercasing turns into ASCII "k". Lowercasing is ASCII only, so the selector is not in the grammar: refused-origin. The record at "k1" exists, so a Unicode-lowercasing verifier would report verified.',
  withKid(`K1._x402key.${HOST}`, [`k1._x402key.${HOST}`]), ['refused-origin', 'kid-outside-origin'], { credit: C4 });
add('selector-64-chars', 'Selector of 64 characters: one DNS label is at most 63. refused-origin.',
  withKid(`${'a'.repeat(64)}._x402key.${HOST}`, [`${'a'.repeat(64)}._x402key.${HOST}`]), ['refused-origin', 'kid-outside-origin'], { credit: C4 });
add('kid-trailing-dot', 'kid with a trailing dot (absolute DNS name). Not allowed: refused-origin, even though both names have a record.',
  withKid(`s1._x402key.${HOST}.`, [`s1._x402key.${HOST}.`, KID_A]), ['refused-origin', 'kid-outside-origin'], { credit: C4 });

// --- B4/B3: undecodable keys are step 7, refused-signature. `bad-key` for a k= that does not decode to the right
// length (Ed25519 32 bytes, ML-DSA-65 1952); `key-hash-mismatch` for an h= without pub or not sha256.
const B4 = DECIDED('B4/B3');
const recAk = (k) => `v=x402key1; alg=Ed25519; k=${k}; use=payto; min=7`;
const kStd = Buffer.from(A.pub).toString('base64'); // standard base64, padded: not base64url
add('k-not-base64url', 'k= in standard base64 with "=" padding, outside the base64url alphabet. The record is valid at step 6; the key does not decode at step 7: refused-signature (bad-key).',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: { [KID_A]: [recAk(kStd)] }, client: warm(7) }, ['refused-signature', 'bad-key'], { credit: B4 });
add('k-wrong-length', 'k= decodes to 31 bytes; an Ed25519 key is 32: refused-signature (bad-key).',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: { [KID_A]: [recAk(b64u(A.pub.slice(0, 31)))] }, client: warm(7) }, ['refused-signature', 'bad-key'], { credit: B4 });
add('h-without-pub', 'ML-DSA-65 key record with h=, manifest signed by that key but without "pub": refused-signature (key-hash-mismatch).',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, key: C, kid: KID_C })), dns: { [KID_C]: [recC(7)] }, client: warm(7) }, ['refused-signature', 'key-hash-mismatch'], { credit: B4 });
add('h-not-sha256', 'Key record with h=sha512:<the SHA-512 of the right key>. Only sha256 is defined: refused-signature (key-hash-mismatch), not an invalid record.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7pq), dns: { [KID_C]: [`v=x402key1; alg=ML-DSA-65; h=sha512:${hex(sha512(C.pub))}; use=payto; min=7`] }, client: warm(7) }, ['refused-signature', 'key-hash-mismatch'], { credit: B4 });
{
  const input = with4524({ request: req(ADDR_CURRENT), manifest_text: text(m7), dns: { [KID_A]: [recAk(kStd)] }, client: warm(7) }, 'verified');
  vectors.push({ id: 'k-not-base64url-with-valid-4524-proof', description: 'k-not-base64url next to a valid #4524 proof for the payTo. refused-signature decides as if absent: binding passes #4524 through (verified).',
    credit: `${B4}; D1 rule 4`, input, expected: combine4524(exp(['refused-signature', 'bad-key']), 'verified') });
}

// --- A1: issued_at is RFC 3339 UTC with an optional fraction of 1 to 9 ASCII digits.
const A1 = DECIDED('A1');
add('issued-at-fraction', 'Signed v7 with issued_at "2026-11-17T00:00:00.5Z" (a fraction, as Date.toISOString() emits): verified.',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, issued_at: '2026-11-17T00:00:00.5Z' })), dns: dnsA(7), client: warm(7) }, ['verified', null, 'warm'], { credit: A1 });
add('issued-at-trailing-newline', 'Signed v7 with issued_at "2026-11-17T00:00:00Z\\n". Whole-string match: refused-malformed (schema).',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, issued_at: '2026-11-17T00:00:00Z\n' })), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema'], { credit: A1 });
add('issued-at-invalid-date', 'Signed v7 with issued_at "2026-02-30T00:00:00Z": not a date. refused-malformed (schema).',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, issued_at: '2026-02-30T00:00:00Z' })), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema'], { credit: A1 });

// --- A2: every number in the document is an integer in 0..2^53-1, unknown members included.
add('unknown-member-negative', 'Signed v7 with an unknown member "x":-1. Every number is an integer in 0..2^53-1: refused-malformed (schema).',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries, extra: { x: -1 } })), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema'], { credit: DECIDED('A2') });

// --- A3: at most 65,536 bytes; a larger body is refused-malformed (too-large) before parsing.
const A3 = DECIDED('A3');
const padTo = (s, n) => s + ' '.repeat(n - Buffer.byteLength(s, 'utf8'));
add('body-65536-bytes', 'Valid v7 padded with trailing whitespace to exactly 65,536 bytes: at the limit, verified.',
  { request: req(ADDR_CURRENT), manifest_text: padTo(text(m7), 65536), dns: dnsA(7), client: warm(7) }, ['verified', null, 'warm'], { credit: A3 });
add('body-65537-bytes', 'The same body with one more space, 65,537 bytes: refused-malformed (too-large), before parsing.',
  { request: req(ADDR_CURRENT), manifest_text: padTo(text(m7), 65537), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'too-large'], { credit: A3 });

// --- A6: the key record grammar. Tag names are case-insensitive, a repeated tag invalidates the record, v= may be
// anywhere, and "exactly one" counts valid records only.
const A6 = DECIDED('A6');
const rec7 = recA(7);
const withRecs = (recs) => ({ request: req(ADDR_CURRENT), manifest_text: text(m7), dns: { [KID_A]: recs }, client: warm(7) });
add('record-tag-uppercase', 'Key record with "ALG=" instead of "alg=". Tag names are case-insensitive: verified.',
  withRecs([rec7.replace('alg=', 'ALG=')]), ['verified', null, 'warm'], { credit: A6 });
add('record-v-not-first', 'Key record with v=x402key1 as the last tag. v= may appear anywhere: verified.',
  withRecs([rec7.replace('v=x402key1; ', '') + '; v=x402key1']), ['verified', null, 'warm'], { credit: A6 });
add('record-duplicate-tag', 'Key record with "min" twice (min=7 and min=1). A repeated tag invalidates the record, so there is no valid record: not-checked (no-key-record).',
  withRecs([rec7 + '; min=1']), ['not-checked', 'no-key-record'], { credit: A6 });
add('record-two-valid', 'Two valid x402key1 records at kid (min=7 and min=6): not exactly one, not-checked (no-key-record).',
  withRecs([rec7, recA(6)]), ['not-checked', 'no-key-record'], { credit: A6 });
add('record-valid-plus-broken', 'One valid record and one x402key1 record with neither k= nor h=. "Exactly one" counts valid records: verified.',
  withRecs([rec7, 'v=x402key1; alg=Ed25519']), ['verified', null, 'warm'], { credit: A6 });

// --- found while measuring C4: the same whole-string rule for every pattern in the schema.
add('network-trailing-newline', 'Signed v7 whose entries carry network "eip155:8453\\n". CAIP-2 is a whole-string match: refused-malformed (schema).',
  { request: req(ADDR_CURRENT), manifest_text: text(manifest({ sequence: 7, entries: v7Entries.map((e) => ({ ...e, network: e.network + '\n' })) })), dns: dnsA(7), client: warm(7) }, ['refused-malformed', 'schema'], { credit: 'found while measuring C4 for x402-foundation/x402#4564 (Python reference verifier bug)' });

// --- "Client state": only steps 1-8 passing update highest_seen, and nothing lowers or clears it. A fetch that stops
// earlier leaves the floor where it was, so the attacker can't first erase it and then restore v5.
const STATE = 'PROPOSAL.md "Client state"';
addSteps('warm-not-checked-keeps-floor', 'Warm client (highest_seen=7). The attacker strips the key record: v7 is not-checked (no-key-record), rollback refused (floor-unverifiable) since v1.5.0 (D2), and highest_seen stays 7, neither updated nor reset. The attacker then restores the record with min=5 and serves v5: refused-rollback below-highest-seen.',
  warm(7), [
    { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: {}, expected: ['not-checked', 'no-key-record'] },
    { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(5), sequence: 5, expected: ['refused-rollback', 'below-highest-seen'] },
  ], { credit: STATE });
addSteps('refused-fetch-keeps-floor', 'Warm client (highest_seen=7). The attacker serves "{" at the manifest path: refused-malformed, and highest_seen stays 7. The attacker then serves v5 with DNS min lowered to 5: refused-rollback below-highest-seen.',
  warm(7), [
    { request: req(ADDR_CURRENT), manifest_text: '{', dns: dnsA(7), expected: ['refused-malformed', 'invalid-json'] },
    { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(5), sequence: 5, expected: ['refused-rollback', 'below-highest-seen'] },
  ], { credit: STATE });

// ================================================================================================
// v1.5.0: D2, a warm or pinned client's floor when the key record can't be checked (AMBIGUEDADES.md D2).
// Cases 1 to 79 keep their inputs; the cases the rule changes (warm or pinned, stopped at step 6 or 7) change only
// rollback and rollback_reason, in the pass below. Everything after this point is appended.
// ================================================================================================
const D2 = 'AMBIGUEDADES.md D2 (v1.5.0), conditions by zambodotdev in x402-foundation/x402#4564; the (i)/(ii)/(iii) split by Raymond Chang, Codebat Technologies Inc.';
add('floor-unverifiable-warm-with-valid-4524-proof', 'Warm client (highest_seen=7). The key record at kid is deleted and v7 lists the payTo, which a valid #4524 proof also lists. Step 6 stops: outcome not-checked (no-key-record) and binding verified from #4524, unchanged (rule 4). The client has a floor it cannot check: rollback refused (floor-unverifiable). Stripping the record never makes a valid payTo look wrong.',
  with4524({ request: req(ADDR_CURRENT), manifest_text: text(m7), dns: {}, client: warm(7) }, 'verified'), ['not-checked', 'no-key-record'], { credit: D2 });
add('floor-unverifiable-pinned-no-key-record', 'Cold client with an independent pinned floor of 7 (no highest_seen). The restored v5 is served and the key record is deleted. Step 6 stops: not-checked (no-key-record), binding unchecked; a pinned floor is a floor, so rollback refused (floor-unverifiable).',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: {}, client: pinned(7) }, ['not-checked', 'no-key-record'], { credit: D2 });
add('floor-unverifiable-pinned-bad-key-with-valid-4524-proof', 'Pinned client (pinned_floor=7). The key record carries a k= in standard base64 (step 7, bad-key), and a valid #4524 proof lists the payTo. refused-signature (bad-key), binding verified from #4524 (rule 4), rollback refused (floor-unverifiable).',
  with4524({ request: req(ADDR_CURRENT), manifest_text: text(m7), dns: { [KID_A]: [recAk(kStd)] }, client: pinned(7) }, 'verified'), ['refused-signature', 'bad-key'], { credit: D2 });
add('cold-bad-key-with-valid-4524-proof', 'Guard: the same bad k= and valid #4524 proof to a COLD client. A cold client has no floor to protect, so step 7 stays rollback not-checked (signature-not-verified), binding verified (rule 4).',
  with4524({ request: req(ADDR_CURRENT), manifest_text: text(m7), dns: { [KID_A]: [recAk(kStd)] }, client: cold }, 'verified'), ['refused-signature', 'bad-key'], { credit: D2 });
// The add() calls above still need rule 4 for binding (add() does not combine with #4524).
for (const v of vectors.slice(-4)) v.expected = combine4524(v.expected, v.input.payout_proof_4524);

// D2 over every single-shot vector (steps vectors apply it per step in addSteps).
for (const v of vectors) if (!v.input.steps) v.expected = floorUnverifiable(v.expected, v.input.client);

// --- v1.5.0, "Unreadable floor" (found by the D2 red team). A stored highest_seen or pinned_floor that is present but
// isn't an integer in 0..2^53-1 (text, negative, a fraction, 2^53) is unreadable. Its value is never used, and it
// never makes the client cold: rollback is refused (floor-unreadable) on every path except a step-8 refusal, and
// highest_seen is not updated. outcome, reason, freshness and binding are what the floors the client can read give.
// These cases come after the D2 pass on purpose: floor-unreadable takes precedence over floor-unverifiable.
const UNREADABLE = 'PROPOSAL.md "Client state", unreadable floor (v1.5.0, found by the D2 red team)';
const unreadable = (e) => ({ ...e, rollback: 'refused', rollback_reason: 'floor-unreadable' });
const pushU = (id, description, input, expected) => vectors.push({ id, description, credit: UNREADABLE, input, expected });
const coldListed = exp(['not-checked-cold-floor', null, 'dns-only']);
pushU('floor-unreadable-highest-seen-string', 'Stored highest_seen is the text "7", not an integer: an unreadable floor, not a cold client. v7 is signed and listed and DNS min is the only floor the client can use, so outcome not-checked-cold-floor and binding verified, but rollback refused (floor-unreadable) and highest_seen is not updated.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(7), client: { highest_seen: '7', pinned_floor: null } }, unreadable(coldListed));
pushU('floor-unreadable-highest-seen-negative', 'Stored highest_seen is -1, outside 0..2^53-1. The attacker serves the restored v5 with DNS min lowered to 5: a cold client would report not-checked-cold-floor; this one has a floor it cannot read, so rollback refused (floor-unreadable). binding unchanged.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(5), client: { highest_seen: -1, pinned_floor: null } }, unreadable(coldListed));
pushU('floor-unreadable-highest-seen-fraction', 'Stored highest_seen is 7.5, not an integer: rollback refused (floor-unreadable).',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(7), client: { highest_seen: 7.5, pinned_floor: null } }, unreadable(coldListed));
pushU('floor-unreadable-highest-seen-too-large', 'Stored highest_seen is 2^53, above 2^53-1: rollback refused (floor-unreadable).',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(7), client: { highest_seen: 2 ** 53, pinned_floor: null } }, unreadable(coldListed));
pushU('floor-unreadable-pinned-string', 'highest_seen 7 is readable, pinned_floor is the text "7". v7 verifies against highest_seen (verified [warm]), but one stored floor is unreadable: rollback refused (floor-unreadable), binding verified.',
  { request: req(ADDR_CURRENT), manifest_text: text(m7), dns: dnsA(7), client: { highest_seen: 7, pinned_floor: '7' } }, unreadable(exp(['verified', null, 'warm'])));
pushU('floor-unreadable-step6-with-valid-4524-proof', 'Stored highest_seen is the text "7" and the key record is deleted, next to a valid #4524 proof. Step 6: not-checked (no-key-record), binding verified (rule 4). floor-unreadable takes precedence over floor-unverifiable.',
  with4524({ request: req(ADDR_CURRENT), manifest_text: text(m7), dns: {}, client: { highest_seen: '7', pinned_floor: null } }, 'verified'),
  unreadable({ ...exp(['not-checked', 'no-key-record']), binding: 'verified' }));
pushU('floor-null-is-cold', 'Guard: highest_seen and pinned_floor are null, which is no floor, not an unreadable one. The restored v5 with DNS min 5 is not-checked-cold-floor, exactly as rollback-v5-cold-min-lowered.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(5), client: { highest_seen: null, pinned_floor: null } }, coldListed);
pushU('floor-absent-is-cold', 'Guard: the client object has neither member. Absent is no floor, like null: not-checked-cold-floor.',
  { request: req(ADDR_RETIRED), manifest_text: text(m5), dns: dnsA(5), client: {} }, coldListed);

// --- v1.5.1: the three other #4524 results (Ryan Gillespie, Optitransfer). PROPOSAL.md says P can also be malformed,
// absent or unchecked and rule 4 passes it through; until v1.5.0 payout_proof_4524 was only verified or mismatch, so
// a client that mishandled the other three still passed every vector. Each sits next to a stripped key record, as
// case 39 does for verified: a cold client, step 6 stops (not-checked / no-key-record), binding is P. The #4524
// record in dns is context only: a broken one for malformed, none for absent, the plain proof for unchecked (the
// client did not check it).
const RYAN = 'Ryan Gillespie (Optitransfer), v1.5.1: PROPOSAL.md "Combining with #4524", P can also be malformed, absent or unchecked';
const strippedWith = (p, dns, description) => vectors.push({
  id: `stripped-record-with-${p}-4524-proof`, description, credit: RYAN,
  input: { request: req(ADDR_CURRENT), manifest_text: text(m7), dns, client: cold, payout_proof_4524: p },
  expected: combine4524(exp(['not-checked', 'no-key-record']), p),
});
strippedWith('malformed', { [`_x402-payto.${HOST}`]: ['v=x402payto1; a=; d=2026-11-17'] },
  'Cold client. The manifest key record at kid is deleted, and #4524 reports malformed for the plain payout proof. Step 6 stops: not-checked (no-key-record). Rule 4 passes P through: binding malformed, never mismatch, never unchecked. rollback not-checked (no-key-record).');
strippedWith('absent', {},
  'Cold client. The manifest key record at kid is deleted, and #4524 reports absent (no payout proof published). Step 6 stops: not-checked (no-key-record). Rule 4 passes P through: binding absent, never mismatch, never unchecked. rollback not-checked (no-key-record).');
strippedWith('unchecked', { [`_x402-payto.${HOST}`]: [proof4524(ADDR_CURRENT)] },
  'Cold client. The manifest key record at kid is deleted, and #4524 reports unchecked (the client did not check the plain payout proof). Step 6 stops: not-checked (no-key-record). Rule 4 passes P through: binding unchecked, never mismatch. rollback not-checked (no-key-record).');

const out = {
  name: 'x402 signed payout manifest: test vectors',
  version: 1,
  schema_version: 2,
  release: '1.5.1',
  generated_by: 'research/x402-manifiesto-payto/vectors/generar.mjs (deterministic; regenerate and cmp)',
  signing_input: 'UTF-8("x402-payto-manifest:v1\\n") || JCS(manifest without "sig")',
  notes: [
    'TEST KEYS ONLY. Seeds are SHA-256 of the labels below and are public on purpose.',
    'ML-DSA-65 signatures use the deterministic variant (FIPS 204 hedged=false, empty context).',
    'manifest_text is the exact body served at /.well-known/x402-payto-manifest.json (null = 404).',
    'dns maps a TXT owner name to its records, each already joined from its character strings. A name not in the map has no TXT records.',
    'client.highest_seen is the highest sequence this client has verified for the origin; client.pinned_floor is a floor obtained independently of the origin (config, witness, out of band).',
    'schema_version 2: every expected result asserts two fields that must not be flattened. binding = the #4524 outcome for the payTo binding, in #4524 vocabulary (verified | mismatch | malformed | absent | unchecked). rollback = checked | not-checked-cold-floor | refused | not-checked, with rollback_reason. outcome, reason and freshness are kept from schema_version 1.',
    'not-checked-cold-floor is reachable only after the signature verified. A missing or invalid key record is never min=0: rollback not-checked (no-key-record) for a cold client, refused (floor-unverifiable) for a warm or pinned one (v1.5.0, D2).',
    'A vector whose input has `steps` runs each step in order from input.client, carrying client state: highest_seen = max(highest_seen, sequence) after a step whose rollback is checked or not-checked-cold-floor. expected.steps[i] holds each step result plus client_after; the top-level expected fields repeat the last step.',
    'input.payout_proof_4524 (optional) is the #4524 outcome the client obtained for the plain payout proof. When the manifest outcome is not-checked (no valid key record, unsupported alg or version), the manifest adds nothing and binding is that #4524 outcome; without the field it is unchecked. Never a mismatch: an unverifiable record does not count against the payTo (open question 1, resolved in x402-foundation/x402#4564). Since v1.5.0 a warm or pinned client stopped at step 6 or 7 reports rollback refused (floor-unverifiable), with binding unchanged (D2).',
    'rollback-v5-cold-no-floor and rollback-v5-warm-no-floor: case proposed by vina (via zambodotdev, Colony thread), ruled in x402-foundation/x402#4564.',
    'v1.4.0, combining with #4524 (D1): (1) a #4524 mismatch is never lifted; (2) only refused-rollback and excluded add a mismatch; (3) verified and not-checked-cold-floor give verified; (4) every other outcome passes input.payout_proof_4524 through, or the binding of the outcomes table when there is none. When rule 1 overrides a manifest that verified, the outcome is binding-mismatch (rollback checked or not-checked-cold-floor; highest_seen is still updated).',
    'v1.4.0: step 2 is strict JSON, at most 65,536 bytes (larger is refused-malformed, reason too-large, before parsing) and an integer v; step 3 (v other than 1: not-checked) runs before the v1 schema. Key records follow the ABNF in PROPOSAL.md. A k= that does not decode to the key length is refused-signature (bad-key). Cases 1 to 41 are byte-identical to v1.3.0.',
    'v1.5.0, unreadable floor: client.highest_seen or client.pinned_floor that is present but is not an integer in 0..2^53-1 (text, negative, fraction, 2^53) is an unreadable floor, never no floor. rollback is refused with rollback_reason floor-unreadable on every path except a step-8 refusal (which keeps its own reason), it takes precedence over floor-unverifiable, and highest_seen is not updated. outcome, reason, freshness and binding are those the readable floors give. null or absent is no floor. Cases 84 to 91.',
'v1.5.0, D2: a client with a floor (highest_seen or pinned_floor) whose fetch stops at step 6 (no valid key record) or step 7 (refused-signature) reports rollback refused, rollback_reason floor-unverifiable. outcome, reason, freshness and binding are unchanged (binding still follows rule 4, never a mismatch on this account). A cold client and steps 3 and 5 are unchanged. Only rollback and rollback_reason change in cases 1 to 79 (plus the description of three of them); cases 80 to 83 are new.',
    'v1.5.1: input.payout_proof_4524 may also be malformed, absent or unchecked; rule 4 passes it through like verified. Cases 92 to 94 (stripped-record-with-malformed-4524-proof, -absent-, -unchecked-), each next to a stripped key record to a cold client, as case 39. Cases 1 to 91 are byte-identical to v1.5.0.',
  ],
  keys: [A, B, C, D].map((k) => ({ name: k.name, alg: k.alg, seed_label: label(k.name), seed_hex: k.seed_hex, public_key_b64url: b64u(k.pub), public_key_sha256: hex(sha(k.pub)) })),
  vectors,
};
const dest = process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), 'manifest-vectors.json');
writeFileSync(dest, JSON.stringify(out, null, 2) + '\n');
console.error(`wrote ${vectors.length} vectors to ${dest}`);
