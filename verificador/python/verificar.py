#!/usr/bin/env python3
"""Reference verifier (Python) for the x402 signed payout manifest profile.

Usage: python3 verificar.py [path/to/manifest-vectors.json]

Independent of the Node verifier and the generator: stdlib JSON (with duplicate, constant and float
hooks), its own JCS, `cryptography` for Ed25519 and `dilithium-py` (pure-Python FIPS 204) for
ML-DSA-65. If a library is missing, the vectors that need it are reported as SKIP, never as PASS.
"""
import base64
import hashlib
import json
import os
import re
import sys
from urllib.parse import urlsplit

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    HAVE_ED25519 = True
except ImportError:  # pragma: no cover
    HAVE_ED25519 = False
try:
    from dilithium_py.ml_dsa import ML_DSA_65
    HAVE_MLDSA = True
except ImportError:  # pragma: no cover
    HAVE_MLDSA = False

DOMAIN_SEP = b"x402-payto-manifest:v1\n"
SUPPORTED_ALGS = {"Ed25519", "ML-DSA-65"}
MAX_SAFE = 2**53 - 1
MAX_BODY = 65536  # bytes; a larger body is refused-malformed (too-large) before parsing
KEY_LEN = {"Ed25519": 32, "ML-DSA-65": 1952}
# Every pattern is applied with fullmatch and re.ASCII. re.match with "$" also matches before a final "\n",
# and \d without re.ASCII matches non-ASCII digits (v1.3.0 accepted "s1\n" as a selector that way).
CAIP2 = re.compile(r"[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}", re.ASCII)
RFC3339Z = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?Z", re.ASCII)
EVM = re.compile(r"0x[0-9a-fA-F]{40}", re.ASCII)
B64U = re.compile(r"[A-Za-z0-9_-]*", re.ASCII)
SELECTOR = re.compile(r"[a-z0-9_-]{1,63}", re.ASCII)
UINT = re.compile(r"0|[1-9][0-9]*", re.ASCII)
# Key record tag (ABNF in PROPOSAL.md): *WSP tag-name *WSP "=" *WSP tag-value *WSP
TAG_SPEC = re.compile(r"[ \t]*([A-Za-z][A-Za-z0-9_]*)[ \t]*=[ \t]*((?:[\x21-\x3a\x3c-\x7e]+(?:[ \t]+[\x21-\x3a\x3c-\x7e]+)*)?)[ \t]*",
                      re.ASCII)
ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


class Malformed(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Missing(Exception):
    """A crypto library this vector needs is not installed."""


class NonInteger:
    """A JSON number with a fraction or exponent part, or a sign."""


def _pairs(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise Malformed("duplicate-key")
        seen[k] = v
    return seen


def _no_constants(_):
    raise Malformed("invalid-json")


def _check_strings(v):
    # I-JSON (RFC 7493): no lone surrogates anywhere.
    if isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise Malformed("invalid-json")
    elif isinstance(v, list):
        for x in v:
            _check_strings(x)
    elif isinstance(v, dict):
        for k, x in v.items():
            _check_strings(k)
            _check_strings(x)


def parse_strict(text):
    try:
        v = json.loads(text, object_pairs_hook=_pairs, parse_constant=_no_constants,
                       parse_float=lambda _: NonInteger(),
                       parse_int=lambda t: NonInteger() if t.startswith("-") else int(t))
    except Malformed:
        raise
    except (ValueError, RecursionError):
        raise Malformed("invalid-json")
    _check_strings(v)
    return v


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_SAFE


def all_numbers_int(v):
    if isinstance(v, NonInteger):
        return False
    if isinstance(v, bool):
        return True
    if isinstance(v, int):
        return is_int(v)
    if isinstance(v, list):
        return all(all_numbers_int(x) for x in v)
    if isinstance(v, dict):
        return all(all_numbers_int(x) for x in v.values())
    return True


def is_rfc3339_utc(s):
    """RFC 3339 UTC with an optional 1-9 digit fraction, ASCII digits, a real calendar date, second 00-60."""
    g = RFC3339Z.fullmatch(s)
    if not g:
        return False
    y, mo, d, h, mi, se = (int(x) for x in g.groups()[:6])
    leap = (y % 4 == 0 and y % 100 != 0) or y % 400 == 0
    if not 1 <= mo <= 12:
        return False
    dim = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1]
    return 1 <= d <= dim and h <= 23 and mi <= 59 and se <= 60


def check_schema(m):
    def entry_ok(e):
        return (isinstance(e, dict) and isinstance(e.get("network"), str) and CAIP2.fullmatch(e["network"])
                and isinstance(e.get("address"), str) and 1 <= len(e["address"]) <= 128
                and ("asset" not in e or isinstance(e["asset"], str))
                and ("wallet_sig" not in e or isinstance(e["wallet_sig"], str)))
    ok = (isinstance(m, dict) and all_numbers_int(m)
          and is_int(m.get("v")) and isinstance(m.get("origin"), str) and is_int(m.get("sequence"))
          and isinstance(m.get("issued_at"), str) and is_rfc3339_utc(m["issued_at"])
          and isinstance(m.get("complete"), bool) and isinstance(m.get("entries"), list)
          and 1 <= len(m["entries"]) <= 256 and isinstance(m.get("alg"), str)
          and isinstance(m.get("kid"), str) and isinstance(m.get("sig"), str)
          and ("pub" not in m or isinstance(m["pub"], str))
          and all(entry_ok(e) for e in m["entries"]))
    if not ok:
        raise Malformed("schema")


def _jcs_str(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch in "\b\f\n\r\t":
            out.append({"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}[ch])
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(v):
    """RFC 8785 for this profile's value space (no floats)."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _jcs_str(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=lambda k: k.encode("utf-16-be"))  # UTF-16 code unit order
        return "{" + ",".join(_jcs_str(k) + ":" + jcs(v[k]) for k in keys) + "}"
    raise Malformed("schema")


def parse_key_record(s):
    """ABNF in PROPOSAL.md: tag names case-insensitive, a repeated tag invalidates the record, v= anywhere,
    one optional trailing ";". k= and h= values are not decoded here (that is step 7)."""
    parts = s.split(";")
    if len(parts) > 1 and re.fullmatch(r"[ \t]*", parts[-1]):
        parts.pop()
    f = {}
    for part in parts:
        t = TAG_SPEC.fullmatch(part)
        if not t:
            return None
        name = t.group(1).lower()
        if name in f:
            return None
        f[name] = t.group(2)
    if f.get("v") != "x402key1" or not f.get("alg") or (("k" in f) == ("h" in f)):
        return None
    if "use" in f and "payto" not in [x.strip(" \t") for x in f["use"].split(",")]:
        return None
    if "min" in f and not (UINT.fullmatch(f["min"]) and int(f["min"]) <= MAX_SAFE):
        return None
    return {"alg": f["alg"], "k": f.get("k"), "h": f.get("h"),
            "min": int(f["min"]) if "min" in f else None}


def b64u_decode(s):
    if not B64U.fullmatch(s):
        return None
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except ValueError:
        return None


def origin_of(url):
    u = urlsplit(url)
    host = (u.hostname or "").lower()
    default = {"https": 443, "http": 80}.get(u.scheme)
    port = "" if u.port in (None, default) else ":%d" % u.port
    return "%s://%s%s" % (u.scheme.lower(), host, port), host


def addr_eq(network, a, b):
    if network.startswith("eip155:"):
        return bool(EVM.fullmatch(a) and EVM.fullmatch(b)) and a.lower() == b.lower()
    return a == b


def verify_sig(alg, pub, msg, sig):
    if alg == "Ed25519":
        if not HAVE_ED25519:
            raise Missing("cryptography")
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False
    if not HAVE_MLDSA:
        raise Missing("dilithium-py")
    try:
        return bool(ML_DSA_65.verify(pub, msg, sig, ctx=b""))
    except Exception:
        return False


# SABOTAGE (self-test only; never set in real use). The runner turns these on to prove the vectors catch them:
#   collapse-rollback    flattens rollback into binding: a cold, DNS-only floor is reported as verified / checked
#   missing-key-as-min0  treats a missing key record as "min=0": skips the signature and keeps walking to step 10
#   unverified-record-accuses  counts a key record it could not verify against the payTo (refused)
#   unsupported-accuses  on an unsupported v or alg, overrides the client's #4524 result and counts the manifest
#                        against the payTo (refused); without a #4524 result it behaves normally
#   manifest-overrides-4524  v1.3.0 combining: only not-checked takes the #4524 result; every other manifest
#                        outcome replaces it (so a refused manifest lifts a #4524 mismatch)
#   schema-before-version    v1.3.0 order: applies the v1 schema before looking at v
#   not-checked-resets-floor  a fetch that ends without passing steps 1-8 clears highest_seen (in a steps vector)
#   floor-skipped        v1.4.0 behaviour: a warm or pinned client stopped at step 6 or 7 keeps rollback not-checked (D2)
#   floor-unverifiable-accuses  lets floor-unverifiable leak into binding: reports binding mismatch for it (D2)
#   floor-unverifiable-cold     applies floor-unverifiable to a cold client too, which has no floor (D2)
#   floor-unverifiable-body-side  applies floor-unverifiable at steps 3 and 5 too (unsupported v or alg) (D2)
#   floor-unreadable-as-cold  treats a stored floor it can't read (not an integer in 0..2^53-1) as no floor at all
#   other-4524-accuses   a #4524 result other than verified or mismatch (malformed, absent, unchecked) counts as mismatch
#   other-4524-dropped   a #4524 result other than verified or mismatch is ignored, as if the client had none
SABOTAGE = os.environ.get("X402_SABOTAGE", "")
FIELDS = ("outcome", "reason", "freshness", "binding", "rollback", "rollback_reason")


def verify(inp):
    """Combining with #4524 (D1): (1) a #4524 mismatch is never lifted; (2) only refused-rollback and excluded add
    a mismatch; (3) verified and not-checked-cold-floor give verified; (4) everything else passes the #4524 result
    through, or keeps the table's binding without one. Rule 1 over a verified manifest is binding-mismatch."""
    # Client state: a stored floor that isn't an integer in 0..2^53-1 is unreadable. It is never used as a value,
    # and it is never "no floor": the client is not cold on its account ("Unreadable floor").
    hs, hs_bad = read_floor(inp["client"].get("highest_seen"))
    pf, pf_bad = read_floor(inp["client"].get("pinned_floor"))
    unreadable = (hs_bad or pf_bad) and SABOTAGE != "floor-unreadable-as-cold"
    client = {"highest_seen": hs, "pinned_floor": pf}
    res = verify_manifest(dict(inp, client=client))
    res = floor_unverifiable(res, {"highest_seen": 0 if unreadable else hs, "pinned_floor": pf})
    # An unreadable floor: rollback refused (floor-unreadable) on every path, except a step-8 refusal, which
    # stays. highest_seen is not updated from this fetch.
    if unreadable and res["outcome"] != "refused-rollback":
        res = dict(res, rollback="refused", rollback_reason="floor-unreadable")
        res.pop("seq", None)
    p = inp.get("payout_proof_4524")
    other = p is not None and p not in ("verified", "mismatch")
    if other and SABOTAGE == "other-4524-accuses":
        p = "mismatch"
    if other and SABOTAGE == "other-4524-dropped":
        p = None
    if SABOTAGE == "manifest-overrides-4524":
        if res["outcome"] == "not-checked" and p is not None:
            res["binding"] = p
        return res
    signed_ok = res["outcome"] in ("verified", "not-checked-cold-floor")
    if p == "mismatch":
        if signed_ok:
            res["outcome"] = "binding-mismatch"
        res["binding"] = "mismatch"
    elif res["outcome"] in ("refused-rollback", "excluded"):
        res["binding"] = "mismatch"
    elif signed_ok:
        res["binding"] = "verified"
    elif p is not None:
        res["binding"] = p
    if SABOTAGE == "floor-unverifiable-accuses" and res["rollback_reason"] == "floor-unverifiable":
        res["binding"] = "mismatch"
    return res


def read_floor(v):
    """None: no floor. An int in 0..2^53-1 (not a bool): the floor. Anything else: unreadable."""
    if v is None:
        return None, False
    if type(v) is int and 0 <= v <= MAX_SAFE:
        return v, False
    return None, True


def floor_unverifiable(res, client):
    """D2 (v1.5.0, PROPOSAL.md "Unverifiable floor"): a client with a floor (highest_seen or pinned_floor) whose
    fetch stopped at step 6 (no valid key record) or step 7 (refused-signature) can't enforce that floor, so it
    reports rollback refused / floor-unverifiable. outcome, reason and binding are left alone: it is a statement
    about the client's state, never evidence against the payTo. Cold clients and steps 3 and 5 are unchanged."""
    if SABOTAGE == "floor-skipped":
        return res
    has_floor = (client.get("highest_seen") is not None or client.get("pinned_floor") is not None
                 or SABOTAGE == "floor-unverifiable-cold")
    step6 = res["outcome"] == "not-checked" and res["reason"] == "no-key-record"
    step7 = res["outcome"] == "refused-signature"
    step3or5 = res["outcome"] == "not-checked" and res["reason"] in ("unsupported-version", "unsupported-alg")
    if has_floor and (step6 or step7 or (SABOTAGE == "floor-unverifiable-body-side" and step3or5)):
        return dict(res, rollback="refused", rollback_reason="floor-unverifiable")
    return res


def verify_manifest(inp):
    """Returns the six asserted fields, plus "seq" only when steps 1-8 passed (so the caller can update
    highest_seen). Each return names `binding` (#4524 vocabulary) and `rollback` itself."""
    def stop(outcome, reason, binding, rollback_reason):
        return {"outcome": outcome, "reason": reason, "freshness": None, "binding": binding,
                "rollback": "not-checked", "rollback_reason": rollback_reason}

    def unsupported(reason):
        if SABOTAGE == "unsupported-accuses" and inp.get("payout_proof_4524") is not None:
            return {"outcome": "refused-rollback", "reason": reason, "freshness": None,
                    "binding": "mismatch", "rollback": "refused", "rollback_reason": reason}
        return stop("not-checked", reason, "unchecked", reason)

    req, text, dns, client = inp["request"], inp["manifest_text"], inp["dns"], inp["client"]
    if text is None:
        return stop("absent", None, "absent", "no-manifest")
    # Step 2: size (before parsing), strict JSON, an object with an integer v. Step 3: version. Then the v1 schema.
    try:
        if len(text.encode("utf-8", "surrogatepass")) > MAX_BODY:
            raise Malformed("too-large")
        m = parse_strict(text)
        if not isinstance(m, dict) or not is_int(m.get("v")):
            raise Malformed("schema")
        if SABOTAGE == "schema-before-version" or m["v"] == 1:
            check_schema(m)
    except Malformed as e:
        return stop("refused-malformed", e.reason, "malformed", "malformed")
    if m["v"] != 1:
        return unsupported("unsupported-version")

    origin, host = origin_of(req["resource"])
    if m["origin"] != origin:
        return stop("refused-origin", "origin-mismatch", "malformed", "origin-not-verified")
    # Selector: one label of [a-z0-9_-]{1,63} after ASCII lowercasing (never str.lower()), whole string.
    kid = m["kid"].translate(ASCII_LOWER)
    suffix = "._x402key." + host
    if not kid.endswith(suffix) or not SELECTOR.fullmatch(kid[: -len(suffix)]):
        return stop("refused-origin", "kid-outside-origin", "malformed", "origin-not-verified")

    if m["alg"] not in SUPPORTED_ALGS:
        return unsupported("unsupported-alg")
    recs = [x for x in (parse_key_record(s) for s in dns.get(kid, [])) if x]
    if len(recs) != 1:
        # Step 6: no valid key record means nothing can be verified. It is NOT a record with min=0.
        if SABOTAGE == "unverified-record-accuses":
            return {"outcome": "refused-rollback", "reason": "no-key-record", "freshness": None,
                    "binding": "mismatch", "rollback": "refused", "rollback_reason": "no-key-record"}
        if SABOTAGE != "missing-key-as-min0":
            return stop("not-checked", "no-key-record", "unchecked", "no-key-record")
        rec = None
    else:
        rec = recs[0]

    if rec is not None:
        if rec["alg"] != m["alg"]:
            return stop("refused-signature", "alg-mismatch", "malformed", "signature-not-verified")
        if rec["k"] is not None:
            pub = b64u_decode(rec["k"])
        else:
            if not rec["h"].startswith("sha256:") or "pub" not in m:
                return stop("refused-signature", "key-hash-mismatch", "malformed", "signature-not-verified")
            pub = b64u_decode(m["pub"])
            if pub is None or hashlib.sha256(pub).hexdigest() != rec["h"][7:].lower():
                return stop("refused-signature", "key-hash-mismatch", "malformed", "signature-not-verified")
        # Step 7, in order: alg, then the key (bad-key / key-hash-mismatch), then the signature.
        if pub is None or len(pub) != KEY_LEN[m["alg"]]:
            return stop("refused-signature", "bad-key", "malformed", "signature-not-verified")
        sig = b64u_decode(m["sig"])
        body = {k: v for k, v in m.items() if k != "sig"}
        msg = DOMAIN_SEP + jcs(body).encode("utf-8")
        if sig is None or not verify_sig(m["alg"], pub, msg, sig):
            return stop("refused-signature", "bad-signature", "malformed", "signature-not-verified")
    dns_min = rec["min"] if rec is not None else 0  # only the sabotage reaches here without a record

    # Step 8, rollback: independent floors first, then the DNS floor.
    seq = m["sequence"]

    def refuse(why):
        return {"outcome": "refused-rollback", "reason": why, "freshness": None, "binding": "mismatch",
                "rollback": "refused", "rollback_reason": why}
    if client.get("highest_seen") is not None and seq < client["highest_seen"]:
        return refuse("below-highest-seen")
    if client.get("pinned_floor") is not None and seq < client["pinned_floor"]:
        return refuse("below-pinned-floor")
    if dns_min is not None and seq < dns_min:
        return refuse("below-dns-min")
    freshness = ("warm" if client.get("highest_seen") is not None
                 else "pinned" if client.get("pinned_floor") is not None else "dns-only")
    cold = freshness == "dns-only" and SABOTAGE != "collapse-rollback"
    base = {"freshness": freshness, "seq": seq,
            "rollback": "not-checked-cold-floor" if cold else "checked",
            "rollback_reason": "no-independent-floor" if cold else None}

    # Step 10, membership.
    want_asset = (req.get("asset") or "").lower()
    listed = any(e["network"] == req["network"] and addr_eq(e["network"], e["address"], req["payTo"])
                 and ("asset" not in e or e["asset"].lower() == want_asset)
                 for e in m["entries"])
    if listed:
        return dict(base, outcome="not-checked-cold-floor" if cold else "verified", reason=None, binding="verified")
    if m["complete"]:
        return dict(base, outcome="excluded", reason=None, binding="mismatch")
    return dict(base, outcome="not-listed", reason=None, binding="absent")


def _pick(res):
    return {f: res.get(f) for f in FIELDS}


def _same(got, exp):
    return all(got[f] == exp[f] for f in FIELDS if f in exp)


def run_vector(v):
    """Single-shot vector, or a `steps` vector that carries client state: highest_seen =
    max(highest_seen, seq) after every step that passed steps 1-8."""
    if "steps" not in v["input"]:
        got = _pick(verify(v["input"]))
        return _same(got, v["expected"]), got, []
    client = {"highest_seen": None, "pinned_floor": None}
    client.update(v["input"]["client"])
    ok, detail, got = True, [], None
    for i, st in enumerate(v["input"]["steps"]):
        res = verify(dict(st, client=dict(client)))
        if "seq" in res:
            hs = read_floor(client["highest_seen"])[0]  # an unreadable value is never used as a number
            client["highest_seen"] = res["seq"] if hs is None else max(hs, res["seq"])
        elif SABOTAGE == "not-checked-resets-floor":
            client["highest_seen"] = None
        got = _pick(res)
        exp = v["expected"]["steps"][i]
        step_ok = (_same(got, exp) and client["highest_seen"] == exp["client_after"]["highest_seen"]
                   and client["pinned_floor"] == exp["client_after"]["pinned_floor"])
        ok = ok and step_ok
        detail.append((i, step_ok, dict(got, client_after=dict(client)), exp))
    return ok and _same(got, v["expected"]), got, detail


def _show(g):
    s = g["outcome"]
    if g["reason"]:
        s += " (%s)" % g["reason"]
    if g["freshness"]:
        s += " [%s]" % g["freshness"]
    s += " binding=%s rollback=%s" % (g["binding"], g["rollback"])
    if g["rollback_reason"]:
        s += "/%s" % g["rollback_reason"]
    return s


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "../../vectors/manifest-vectors.json")
    with open(path, encoding="utf-8") as fh:
        vectors = json.load(fh)["vectors"]
    passed = skipped = 0
    for v in vectors:
        try:
            ok, got, detail = run_vector(v)
        except Missing as e:
            skipped += 1
            print("SKIP  %-30s needs %s" % (v["id"], e))
            continue
        passed += ok
        line = "%s  %-30s %s" % ("PASS" if ok else "FAIL", v["id"], _show(got))
        if not ok and not detail:
            line += "   expected %s" % json.dumps(v["expected"])
        print(line)
        for i, step_ok, g, exp in detail:
            line = "  %s  step %d: %s -> highest_seen=%s" % ("ok  " if step_ok else "FAIL", i + 1, _show(g),
                                                           g["client_after"]["highest_seen"])
            if not step_ok:
                line += "   expected %s" % json.dumps(exp)
            print(line)
    print("python%s: %d/%d vectors reproduce the expected outcome%s (Ed25519: %s, ML-DSA-65: %s)" % (
        " [SABOTAGE=%s]" % SABOTAGE if SABOTAGE else "",
        passed, len(vectors), ", %d skipped" % skipped if skipped else "",
        "cryptography" if HAVE_ED25519 else "missing", "dilithium-py" if HAVE_MLDSA else "missing"))
    sys.exit(0 if passed == len(vectors) else 1)


if __name__ == "__main__":
    main()
