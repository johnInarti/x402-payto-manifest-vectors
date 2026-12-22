// Reference verifier (Node) for the x402 signed payout manifest profile.
// Usage: node verificar.mjs [path/to/manifest-vectors.json]
// Shares no code with the vector generator: its own strict JSON parser, its own JCS, its own checks.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519, ml_dsa65 } from '../../noble.mjs';

const DOMAIN_SEP = 'x402-payto-manifest:v1\n';
const SUPPORTED_ALGS = new Set(['Ed25519', 'ML-DSA-65']);
const MAX_SAFE = 2n ** 53n - 1n;
const MAX_BODY = 65536; // bytes; a larger body is refused-malformed (too-large) before parsing
const KEY_LEN = { 'Ed25519': 32, 'ML-DSA-65': 1952 };

class Malformed extends Error { constructor(reason) { super(reason); this.reason = reason; } }

// ---- strict JSON: RFC 8259 grammar, duplicate members refused, numbers kept as lexemes -------
class Num { constructor(lexeme) { this.lexeme = lexeme; } }
function parseStrict(t) {
  let i = 0;
  const fail = () => { throw new Malformed('invalid-json'); };
  const ws = () => { while (i < t.length && ' \t\n\r'.includes(t[i])) i++; };
  const str = () => {
    if (t[i] !== '"') fail();
    i++; let out = '';
    for (;;) {
      if (i >= t.length) fail();
      const c = t[i++];
      if (c === '"') break;
      if (c < ' ') fail();
      if (c !== '\\') { out += c; continue; }
      const e = t[i++];
      const simple = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
      if (e in simple) { out += simple[e]; continue; }
      if (e !== 'u' || !/^[0-9a-fA-F]{4}$/.test(t.slice(i, i + 4))) fail();
      out += String.fromCharCode(parseInt(t.slice(i, i + 4), 16)); i += 4;
    }
    // I-JSON (RFC 7493): no lone surrogates.
    if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(out)) fail();
    return out;
  };
  const val = (depth) => {
    if (depth > 32) fail();
    ws();
    const c = t[i];
    if (c === '{') {
      i++; const o = Object.create(null); ws();
      if (t[i] === '}') { i++; return o; }
      for (;;) {
        ws(); const k = str(); ws();
        if (t[i++] !== ':') fail();
        if (Object.prototype.hasOwnProperty.call(o, k)) throw new Malformed('duplicate-key');
        o[k] = val(depth + 1); ws();
        if (t[i] === ',') { i++; continue; }
        if (t[i] === '}') { i++; return o; }
        fail();
      }
    }
    if (c === '[') {
      i++; const a = []; ws();
      if (t[i] === ']') { i++; return a; }
      for (;;) {
        a.push(val(depth + 1)); ws();
        if (t[i] === ',') { i++; continue; }
        if (t[i] === ']') { i++; return a; }
        fail();
      }
    }
    if (c === '"') return str();
    for (const [w, v] of [['true', true], ['false', false], ['null', null]]) if (t.startsWith(w, i)) { i += w.length; return v; }
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(t.slice(i));
    if (!m || m[0] === '' || m[0] === '-') fail();
    i += m[0].length;
    return new Num(m[0]);
  };
  const v = val(0); ws();
  if (i !== t.length) fail();
  return v;
}

// Integers only: no fraction, no exponent, within 0..2^53-1.
const isInt = (v) => v instanceof Num && /^(0|[1-9][0-9]*)$/.test(v.lexeme) && BigInt(v.lexeme) <= MAX_SAFE;
const intVal = (v) => Number(v.lexeme);

// ---- JCS (RFC 8785) over the parsed tree --------------------------------------------------
function jcs(v) {
  if (v === null || v === true || v === false) return String(v);
  if (v instanceof Num) return String(intVal(v)); // schema already proved every number is a safe integer
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`;
}

// ---- schema --------------------------------------------------------------------------------
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Num);
const isStr = (v) => typeof v === 'string';
const CAIP2 = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/;
// RFC 3339 UTC: YYYY-MM-DDTHH:MM:SS[.1-9 digits]Z, ASCII digits, a real calendar date, second 00-60.
const RFC3339Z = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?Z$/;
function isRfc3339Utc(s) {
  const m = RFC3339Z.exec(s);
  if (!m) return false;
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number);
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  return mo >= 1 && mo <= 12 && d >= 1 && d <= dim && h <= 23 && mi <= 59 && se <= 60;
}
// Any number anywhere in the document must be an integer (the format has no other numbers).
function allNumbersInt(v) {
  if (v instanceof Num) return isInt(v);
  if (Array.isArray(v)) return v.every(allNumbersInt);
  if (isObj(v)) return Object.values(v).every(allNumbersInt);
  return true;
}
function checkSchema(m) {
  const ok = isObj(m) && allNumbersInt(m)
    && isInt(m.v) && isStr(m.origin) && isInt(m.sequence) && isStr(m.issued_at) && isRfc3339Utc(m.issued_at)
    && typeof m.complete === 'boolean' && Array.isArray(m.entries) && m.entries.length >= 1 && m.entries.length <= 256
    && isStr(m.alg) && isStr(m.kid) && isStr(m.sig) && (m.pub === undefined || isStr(m.pub))
    && m.entries.every((e) => isObj(e) && isStr(e.network) && CAIP2.test(e.network) && isStr(e.address)
      && e.address.length >= 1 && e.address.length <= 128 && (e.asset === undefined || isStr(e.asset))
      && (e.wallet_sig === undefined || isStr(e.wallet_sig)));
  if (!ok) throw new Malformed('schema');
}

// ---- DNS key record (ABNF in PROPOSAL.md, "Key discovery") ------------------------------------
// tag-spec = *WSP tag-name *WSP "=" *WSP tag-value *WSP; tags separated by ";", one optional trailing ";".
// Tag names are case-insensitive; a repeated tag invalidates the record; v= may be anywhere. k= and h= values
// are not decoded here: that is step 7.
const TAG_SPEC = /^[ \t]*([A-Za-z][A-Za-z0-9_]*)[ \t]*=[ \t]*((?:[\x21-\x3a\x3c-\x7e]+(?:[ \t]+[\x21-\x3a\x3c-\x7e]+)*)?)[ \t]*$/;
function parseKeyRecord(s) {
  const parts = s.split(';');
  if (parts.length > 1 && /^[ \t]*$/.test(parts[parts.length - 1])) parts.pop();
  const f = Object.create(null);
  for (const part of parts) {
    const t = TAG_SPEC.exec(part);
    if (!t) return null;
    const name = t[1].toLowerCase();
    if (name in f) return null;
    f[name] = t[2];
  }
  if (f.v !== 'x402key1' || !f.alg || (f.k === undefined) === (f.h === undefined)) return null;
  if (f.use !== undefined && !f.use.split(',').map((x) => x.replace(/^[ \t]+|[ \t]+$/g, '')).includes('payto')) return null;
  if (f.min !== undefined && !(/^(0|[1-9][0-9]*)$/.test(f.min) && BigInt(f.min) <= MAX_SAFE)) return null;
  return { alg: f.alg, k: f.k, h: f.h, min: f.min === undefined ? null : Number(f.min) };
}

const b64uDecode = (s) => { if (!/^[A-Za-z0-9_-]*$/.test(s)) return null; return new Uint8Array(Buffer.from(s, 'base64url')); };
const sha256hex = (b) => createHash('sha256').update(b).digest('hex');

function originOf(url) {
  const u = new URL(url);
  return { origin: u.origin.toLowerCase(), host: u.hostname.toLowerCase() };
}

function addrEq(network, a, b) {
  if (network.startsWith('eip155:')) {
    const re = /^0x[0-9a-fA-F]{40}$/;
    return re.test(a) && re.test(b) && a.toLowerCase() === b.toLowerCase();
  }
  return a === b;
}

// SABOTAGE (self-test only; never set in real use). The runner turns these on to prove the vectors catch them:
//   collapse-rollback    flattens rollback into binding: a cold, DNS-only floor is reported as verified / checked
//   missing-key-as-min0  treats a missing key record as "min=0": skips the signature and keeps walking to step 10
//   unverified-record-accuses  counts a key record it could not verify against the payTo (refused)
//   unsupported-accuses  on an unsupported v or alg, overrides the client's #4524 result and counts the manifest
//                        against the payTo (refused); without a #4524 result it behaves normally
//   manifest-overrides-4524  v1.3.0 combining: only not-checked takes the #4524 result; every other manifest
//                        outcome replaces it (so a refused manifest lifts a #4524 mismatch)
//   schema-before-version    v1.3.0 order: applies the v1 schema before looking at v
//   not-checked-resets-floor  a fetch that ends without passing steps 1-8 clears highest_seen (in a steps vector)
//   floor-skipped        v1.4.0 behaviour: a warm or pinned client stopped at step 6 or 7 keeps rollback not-checked (D2)
//   floor-unverifiable-accuses  lets floor-unverifiable leak into binding: reports binding mismatch for it (D2)
//   floor-unverifiable-cold     applies floor-unverifiable to a cold client too, which has no floor (D2)
//   floor-unverifiable-body-side  applies floor-unverifiable at steps 3 and 5 too (unsupported v or alg) (D2)
//   floor-unreadable-as-cold  treats a stored floor it can't read (not an integer in 0..2^53-1) as no floor at all
//   other-4524-accuses   a #4524 result other than verified or mismatch (malformed, absent, unchecked) counts as mismatch
//   other-4524-dropped   a #4524 result other than verified or mismatch is ignored, as if the client had none
const SABOTAGE = process.env.X402_SABOTAGE ?? '';

// Each return names both fields itself: `binding` (#4524 vocabulary) and `rollback` (+ rollback_reason).
// `seq` is the verified sequence, returned only when steps 1-8 passed, so the caller can update highest_seen.
// When the manifest outcome is not-checked, the manifest adds nothing: binding is the #4524 outcome for the plain
// payout proof (input.payout_proof_4524), or unchecked when the client has none. Never refused (open question 1).
// Combining with #4524 (D1): (1) a #4524 mismatch is never lifted; (2) only refused-rollback and excluded add a
// mismatch; (3) verified and not-checked-cold-floor give verified; (4) everything else passes the #4524 result
// through, or keeps the table's binding without one. Rule 1 over a verified manifest is binding-mismatch.
export function verify(input) {
  // Client state: a stored floor that isn't an integer in 0..2^53-1 is unreadable. It is never used as a value,
  // and it is never "no floor": the client is not cold on its account ("Unreadable floor").
  const hs = readFloor(input.client.highest_seen), pf = readFloor(input.client.pinned_floor);
  const unreadable = (hs.unreadable || pf.unreadable) && SABOTAGE !== 'floor-unreadable-as-cold';
  const client = { highest_seen: hs.value, pinned_floor: pf.value };
  let res = verifyManifest({ ...input, client });
  res = floorUnverifiable(res, { highest_seen: unreadable ? 0 : client.highest_seen, pinned_floor: client.pinned_floor });
  // An unreadable floor: rollback refused (floor-unreadable) on every path, except a step-8 refusal, which stays.
  // highest_seen is not updated from this fetch.
  if (unreadable && res.outcome !== 'refused-rollback') {
    res = { ...res, rollback: 'refused', rollback_reason: 'floor-unreadable' };
    delete res.seq;
  }
  let p = input.payout_proof_4524;
  const other = p != null && p !== 'verified' && p !== 'mismatch';
  if (other && SABOTAGE === 'other-4524-accuses') p = 'mismatch';
  if (other && SABOTAGE === 'other-4524-dropped') p = undefined;
  if (SABOTAGE === 'manifest-overrides-4524') {
    if (res.outcome === 'not-checked' && p != null) res.binding = p;
    return res;
  }
  const signedOk = res.outcome === 'verified' || res.outcome === 'not-checked-cold-floor';
  if (p === 'mismatch') {
    if (signedOk) res.outcome = 'binding-mismatch';
    res.binding = 'mismatch';
  } else if (res.outcome === 'refused-rollback' || res.outcome === 'excluded') res.binding = 'mismatch';
  else if (signedOk) res.binding = 'verified';
  else if (p != null) res.binding = p;
  if (SABOTAGE === 'floor-unverifiable-accuses' && res.rollback_reason === 'floor-unverifiable') res.binding = 'mismatch';
  return res;
}

// null or absent: no floor. An integer in 0..2^53-1: the floor. Anything else: unreadable.
function readFloor(v) {
  if (v === null || v === undefined) return { value: null, unreadable: false };
  if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) return { value: v, unreadable: false };
  return { value: null, unreadable: true };
}

// D2 (v1.5.0, PROPOSAL.md "Unverifiable floor"): a client with a floor (highest_seen or pinned_floor) whose fetch
// stopped at step 6 (no valid key record) or step 7 (refused-signature) can't enforce that floor. It reports
// rollback refused / floor-unverifiable. outcome, reason and binding stay as they are: this is a statement about
// the client's state, never evidence against the payTo. A cold client has no floor; steps 3 and 5 are body-side.
function floorUnverifiable(res, client) {
  if (SABOTAGE === 'floor-skipped') return res;
  const hasFloor = client.highest_seen != null || client.pinned_floor != null || SABOTAGE === 'floor-unverifiable-cold';
  const step6 = res.outcome === 'not-checked' && res.reason === 'no-key-record';
  const step7 = res.outcome === 'refused-signature';
  const step3or5 = res.outcome === 'not-checked' && (res.reason === 'unsupported-version' || res.reason === 'unsupported-alg');
  if (hasFloor && (step6 || step7 || (SABOTAGE === 'floor-unverifiable-body-side' && step3or5))) {
    return { ...res, rollback: 'refused', rollback_reason: 'floor-unverifiable' };
  }
  return res;
}

function verifyManifest({ request, manifest_text, dns, client, payout_proof_4524 }) {
  const stop = (outcome, reason, binding, rollback_reason) =>
    ({ outcome, reason, freshness: null, binding, rollback: 'not-checked', rollback_reason });
  const unsupported = (reason) => (SABOTAGE === 'unsupported-accuses' && payout_proof_4524 != null)
    ? { outcome: 'refused-rollback', reason, freshness: null, binding: 'mismatch', rollback: 'refused', rollback_reason: reason }
    : stop('not-checked', reason, 'unchecked', reason);
  if (manifest_text === null || manifest_text === undefined) return stop('absent', null, 'absent', 'no-manifest');
  // Step 2: size (before parsing), strict JSON, an object with an integer v. Step 3: version. Then the v1 schema.
  let m;
  try {
    if (Buffer.byteLength(manifest_text, 'utf8') > MAX_BODY) throw new Malformed('too-large');
    m = parseStrict(manifest_text);
    if (!isObj(m) || !isInt(m.v)) throw new Malformed('schema');
    if (SABOTAGE === 'schema-before-version' || intVal(m.v) === 1) checkSchema(m);
  } catch (e) {
    if (e instanceof Malformed) return stop('refused-malformed', e.reason, 'malformed', 'malformed');
    throw e;
  }
  if (intVal(m.v) !== 1) return unsupported('unsupported-version');

  const { origin, host } = originOf(request.resource);
  if (m.origin !== origin) return stop('refused-origin', 'origin-mismatch', 'malformed', 'origin-not-verified');
  // Selector: one label of [a-z0-9_-]{1,63} after ASCII lowercasing (never Unicode lowercasing), whole string.
  const kid = m.kid.replace(/[A-Z]/g, (c) => c.toLowerCase());
  const suffix = `._x402key.${host}`;
  if (!kid.endsWith(suffix) || !/^[a-z0-9_-]{1,63}$/.test(kid.slice(0, -suffix.length))) return stop('refused-origin', 'kid-outside-origin', 'malformed', 'origin-not-verified');

  if (!SUPPORTED_ALGS.has(m.alg)) return unsupported('unsupported-alg');
  const recs = (dns[kid] ?? []).map(parseKeyRecord).filter(Boolean);
  let rec;
  if (recs.length !== 1) {
    // Step 6: no valid key record means nothing can be verified. It is NOT a record with min=0.
    if (SABOTAGE === 'unverified-record-accuses') return { outcome: 'refused-rollback', reason: 'no-key-record', freshness: null, binding: 'mismatch', rollback: 'refused', rollback_reason: 'no-key-record' };
    if (SABOTAGE !== 'missing-key-as-min0') return stop('not-checked', 'no-key-record', 'unchecked', 'no-key-record');
    rec = null;
  } else rec = recs[0];

  if (rec) {
    if (rec.alg !== m.alg) return stop('refused-signature', 'alg-mismatch', 'malformed', 'signature-not-verified');
    // Step 7, in order: alg, then the key (bad-key / key-hash-mismatch), then the signature.
    let pub;
    if (rec.k !== undefined) pub = b64uDecode(rec.k);
    else {
      if (!rec.h.startsWith('sha256:') || m.pub === undefined) return stop('refused-signature', 'key-hash-mismatch', 'malformed', 'signature-not-verified');
      pub = b64uDecode(m.pub);
      if (!pub || sha256hex(pub) !== rec.h.slice(7).toLowerCase()) return stop('refused-signature', 'key-hash-mismatch', 'malformed', 'signature-not-verified');
    }
    if (!pub || pub.length !== KEY_LEN[m.alg]) return stop('refused-signature', 'bad-key', 'malformed', 'signature-not-verified');
    const sig = b64uDecode(m.sig);
    const body = Object.assign(Object.create(null), m); delete body.sig;
    const msg = new TextEncoder().encode(DOMAIN_SEP + jcs(body));
    let good = false;
    try {
      good = !!sig && (m.alg === 'Ed25519' ? ed25519.verify(sig, msg, pub) : ml_dsa65.verify(sig, msg, pub));
    } catch { good = false; }
    if (!good) return stop('refused-signature', 'bad-signature', 'malformed', 'signature-not-verified');
  }
  const dnsMin = rec ? rec.min : 0; // only the sabotage reaches here without a record

  // Step 8, rollback: independent floors first, then the DNS floor.
  const seq = intVal(m.sequence);
  const refuse = (why) => ({ outcome: 'refused-rollback', reason: why, freshness: null, binding: 'mismatch', rollback: 'refused', rollback_reason: why });
  if (client.highest_seen != null && seq < client.highest_seen) return refuse('below-highest-seen');
  if (client.pinned_floor != null && seq < client.pinned_floor) return refuse('below-pinned-floor');
  if (dnsMin != null && seq < dnsMin) return refuse('below-dns-min');
  const freshness = client.highest_seen != null ? 'warm' : client.pinned_floor != null ? 'pinned' : 'dns-only';
  let cold = freshness === 'dns-only';
  if (SABOTAGE === 'collapse-rollback') cold = false;
  const rollback = cold ? 'not-checked-cold-floor' : 'checked';
  const rollback_reason = cold ? 'no-independent-floor' : null;

  // Step 10, membership.
  const listed = m.entries.some((e) => e.network === request.network && addrEq(e.network, e.address, request.payTo)
    && (e.asset === undefined || (request.asset ?? '').toLowerCase() === e.asset.toLowerCase()));
  const base = { freshness, rollback, rollback_reason, seq };
  if (listed) return { outcome: cold ? 'not-checked-cold-floor' : 'verified', reason: null, binding: 'verified', ...base };
  return m.complete ? { outcome: 'excluded', reason: null, binding: 'mismatch', ...base }
    : { outcome: 'not-listed', reason: null, binding: 'absent', ...base };
}

// Runs one vector. A `steps` vector carries client state: highest_seen = max(highest_seen, seq) after every
// step that passed steps 1-8 (rollback checked or not-checked-cold-floor). Any other step leaves it alone.
const FIELDS = ['outcome', 'reason', 'freshness', 'binding', 'rollback', 'rollback_reason'];
const pick = (o) => Object.fromEntries(FIELDS.map((f) => [f, o[f] ?? null]));
function same(got, exp) {
  for (const f of FIELDS) if (f in exp && (got[f] ?? null) !== exp[f]) return false;
  return true;
}
export function runVector(v) {
  if (!v.input.steps) {
    const got = pick(verify(v.input));
    return { ok: same(got, v.expected), got, detail: [] };
  }
  let client = { highest_seen: null, pinned_floor: null, ...v.input.client };
  let ok = true; const detail = []; let got;
  v.input.steps.forEach((st, i) => {
    const res = verify({ ...st, client });
    const hs = readFloor(client.highest_seen).value; // an unreadable value is never used as a number
    if (res.seq !== undefined) client = { ...client, highest_seen: hs == null ? res.seq : Math.max(hs, res.seq) };
    else if (SABOTAGE === 'not-checked-resets-floor') client = { ...client, highest_seen: null };
    got = pick(res);
    const exp = v.expected.steps[i];
    const stepOk = same(got, exp) && client.highest_seen === exp.client_after.highest_seen && client.pinned_floor === exp.client_after.pinned_floor;
    ok &&= stepOk;
    detail.push({ i, ok: stepOk, got: { ...got, client_after: { ...client } }, exp });
  });
  return { ok: ok && same(got, v.expected), got, detail };
}

const show = (g) => `${g.outcome}${g.reason ? ` (${g.reason})` : ''}${g.freshness ? ` [${g.freshness}]` : ''} binding=${g.binding} rollback=${g.rollback}${g.rollback_reason ? `/${g.rollback_reason}` : ''}`;

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const path = process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), '../../vectors/manifest-vectors.json');
  const { vectors } = JSON.parse(readFileSync(path, 'utf8'));
  let pass = 0;
  for (const v of vectors) {
    const { ok, got, detail } = runVector(v);
    if (ok) pass++;
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${v.id.padEnd(30)} ${show(got)}`
      + (ok || detail.length ? '' : `   expected ${JSON.stringify(v.expected)}`));
    for (const d of detail) {
      console.log(`  ${d.ok ? 'ok  ' : 'FAIL'}  step ${d.i + 1}: ${show(d.got)} -> highest_seen=${d.got.client_after.highest_seen}`
        + (d.ok ? '' : `   expected ${JSON.stringify(d.exp)}`));
    }
  }
  console.log(`node${SABOTAGE ? ` [SABOTAGE=${SABOTAGE}]` : ''}: ${pass}/${vectors.length} vectors reproduce the expected outcome`);
  process.exit(pass === vectors.length ? 0 : 1);
}
