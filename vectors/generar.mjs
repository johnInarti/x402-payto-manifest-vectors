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

const vectors = [];
const add = (id, description, input, expected) => vectors.push({ id, description, input, expected: { outcome: expected[0], reason: expected[1] ?? null, freshness: expected[2] ?? null } });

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

const out = {
  name: 'x402 signed payout manifest: test vectors',
  version: 1,
  generated_by: 'research/x402-manifiesto-payto/vectors/generar.mjs (deterministic; regenerate and cmp)',
  signing_input: 'UTF-8("x402-payto-manifest:v1\\n") || JCS(manifest without "sig")',
  notes: [
    'TEST KEYS ONLY. Seeds are SHA-256 of the labels below and are public on purpose.',
    'ML-DSA-65 signatures use the deterministic variant (FIPS 204 hedged=false, empty context).',
    'manifest_text is the exact body served at /.well-known/x402-payto-manifest.json (null = 404).',
    'dns maps a TXT owner name to its records, each already joined from its character strings. A name not in the map has no TXT records.',
    'client.highest_seen is the highest sequence this client has verified for the origin; client.pinned_floor is a floor obtained independently of the origin (config, witness, out of band).',
  ],
  keys: [A, B, C, D].map((k) => ({ name: k.name, alg: k.alg, seed_label: label(k.name), seed_hex: k.seed_hex, public_key_b64url: b64u(k.pub), public_key_sha256: hex(sha(k.pub)) })),
  vectors,
};
const dest = process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), 'manifest-vectors.json');
writeFileSync(dest, JSON.stringify(out, null, 2) + '\n');
console.error(`wrote ${vectors.length} vectors to ${dest}`);
