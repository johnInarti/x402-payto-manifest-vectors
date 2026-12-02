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
const RFC3339Z = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
// Any number anywhere in the document must be an integer (the format has no other numbers).
function allNumbersInt(v) {
  if (v instanceof Num) return isInt(v);
  if (Array.isArray(v)) return v.every(allNumbersInt);
  if (isObj(v)) return Object.values(v).every(allNumbersInt);
  return true;
}
function checkSchema(m) {
  const ok = isObj(m) && allNumbersInt(m)
    && isInt(m.v) && isStr(m.origin) && isInt(m.sequence) && isStr(m.issued_at) && RFC3339Z.test(m.issued_at)
    && typeof m.complete === 'boolean' && Array.isArray(m.entries) && m.entries.length >= 1 && m.entries.length <= 256
    && isStr(m.alg) && isStr(m.kid) && isStr(m.sig) && (m.pub === undefined || isStr(m.pub))
    && m.entries.every((e) => isObj(e) && isStr(e.network) && CAIP2.test(e.network) && isStr(e.address)
      && e.address.length >= 1 && e.address.length <= 128 && (e.asset === undefined || isStr(e.asset))
      && (e.wallet_sig === undefined || isStr(e.wallet_sig)));
  if (!ok) throw new Malformed('schema');
}

// ---- DNS key record: "v=x402key1; alg=...; k=<b64url> | h=sha256:<hex>; use=payto; min=N" ----
function parseKeyRecord(s) {
  const f = {};
  for (const part of s.split(';')) {
    const j = part.indexOf('=');
    if (j < 0) { if (part.trim()) return null; continue; }
    f[part.slice(0, j).trim().toLowerCase()] = part.slice(j + 1).trim();
  }
  if (f.v !== 'x402key1' || !f.alg || (f.k === undefined) === (f.h === undefined)) return null;
  if (f.use !== undefined && !f.use.split(',').map((x) => x.trim()).includes('payto')) return null;
  if (f.min !== undefined && !/^(0|[1-9][0-9]{0,15})$/.test(f.min)) return null;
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

export function verify({ request, manifest_text, dns, client }) {
  const r = (outcome, reason = null, freshness = null) => ({ outcome, reason, freshness });
  if (manifest_text === null || manifest_text === undefined) return r('absent');
  let m;
  try { m = parseStrict(manifest_text); checkSchema(m); } catch (e) {
    if (e instanceof Malformed) return r('refused-malformed', e.reason);
    throw e;
  }
  if (intVal(m.v) !== 1) return r('not-checked', 'unsupported-version');

  const { origin, host } = originOf(request.resource);
  if (m.origin !== origin) return r('refused-origin', 'origin-mismatch');
  const kid = m.kid.toLowerCase();
  const suffix = `._x402key.${host}`;
  if (!kid.endsWith(suffix) || !/^[a-z0-9-]{1,63}$/.test(kid.slice(0, -suffix.length))) return r('refused-origin', 'kid-outside-origin');

  if (!SUPPORTED_ALGS.has(m.alg)) return r('not-checked', 'unsupported-alg');
  const recs = (dns[kid] ?? []).map(parseKeyRecord).filter(Boolean);
  if (recs.length !== 1) return r('not-checked', 'no-key-record');
  const rec = recs[0];
  if (rec.alg !== m.alg) return r('refused-signature', 'alg-mismatch');

  let pub;
  if (rec.k !== undefined) pub = b64uDecode(rec.k);
  else {
    if (!rec.h.startsWith('sha256:') || m.pub === undefined) return r('refused-signature', 'key-hash-mismatch');
    pub = b64uDecode(m.pub);
    if (!pub || sha256hex(pub) !== rec.h.slice(7).toLowerCase()) return r('refused-signature', 'key-hash-mismatch');
  }
  const sig = b64uDecode(m.sig);
  const body = Object.assign(Object.create(null), m); delete body.sig;
  const msg = new TextEncoder().encode(DOMAIN_SEP + jcs(body));
  let good = false;
  try {
    good = !!pub && !!sig && (m.alg === 'Ed25519' ? ed25519.verify(sig, msg, pub) : ml_dsa65.verify(sig, msg, pub));
  } catch { good = false; }
  if (!good) return r('refused-signature', 'bad-signature');

  // Rollback: independent floors first, then the DNS floor.
  const seq = intVal(m.sequence);
  if (client.highest_seen != null && seq < client.highest_seen) return r('refused-rollback', 'below-highest-seen');
  if (client.pinned_floor != null && seq < client.pinned_floor) return r('refused-rollback', 'below-pinned-floor');
  if (rec.min != null && seq < rec.min) return r('refused-rollback', 'below-dns-min');
  const freshness = client.highest_seen != null ? 'warm' : client.pinned_floor != null ? 'pinned' : 'dns-only';

  const listed = m.entries.some((e) => e.network === request.network && addrEq(e.network, e.address, request.payTo)
    && (e.asset === undefined || (request.asset ?? '').toLowerCase() === e.asset.toLowerCase()));
  if (listed) return r(freshness === 'dns-only' ? 'not-checked-cold-floor' : 'verified', null, freshness);
  return r(m.complete ? 'excluded' : 'not-listed', null, freshness);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const path = process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), '../../vectors/manifest-vectors.json');
  const { vectors } = JSON.parse(readFileSync(path, 'utf8'));
  let pass = 0;
  for (const v of vectors) {
    const got = verify(v.input);
    const ok = got.outcome === v.expected.outcome && got.reason === v.expected.reason && got.freshness === v.expected.freshness;
    if (ok) pass++;
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${v.id.padEnd(30)} ${got.outcome}${got.reason ? ` (${got.reason})` : ''}${got.freshness ? ` [${got.freshness}]` : ''}`
      + (ok ? '' : `   expected ${JSON.stringify(v.expected)}`));
  }
  console.log(`node: ${pass}/${vectors.length} vectors reproduce the expected outcome`);
  process.exit(pass === vectors.length ? 0 : 1);
}
