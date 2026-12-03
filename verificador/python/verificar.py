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
CAIP2 = re.compile(r"^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$")
RFC3339Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
EVM = re.compile(r"^0x[0-9a-fA-F]{40}$")
B64U = re.compile(r"^[A-Za-z0-9_-]*$")


class Malformed(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Missing(Exception):
    """A crypto library this vector needs is not installed."""


class NonInteger:
    """A JSON number with a fraction or exponent part."""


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
                       parse_float=lambda _: NonInteger())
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


def check_schema(m):
    def entry_ok(e):
        return (isinstance(e, dict) and isinstance(e.get("network"), str) and CAIP2.match(e["network"])
                and isinstance(e.get("address"), str) and 1 <= len(e["address"]) <= 128
                and ("asset" not in e or isinstance(e["asset"], str))
                and ("wallet_sig" not in e or isinstance(e["wallet_sig"], str)))
    ok = (isinstance(m, dict) and all_numbers_int(m)
          and is_int(m.get("v")) and isinstance(m.get("origin"), str) and is_int(m.get("sequence"))
          and isinstance(m.get("issued_at"), str) and RFC3339Z.match(m["issued_at"])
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
    f = {}
    for part in s.split(";"):
        if "=" not in part:
            if part.strip():
                return None
            continue
        k, _, val = part.partition("=")
        f[k.strip().lower()] = val.strip()
    if f.get("v") != "x402key1" or not f.get("alg") or (("k" in f) == ("h" in f)):
        return None
    if "use" in f and "payto" not in [x.strip() for x in f["use"].split(",")]:
        return None
    if "min" in f and not re.match(r"^(0|[1-9][0-9]{0,15})$", f["min"]):
        return None
    return {"alg": f["alg"], "k": f.get("k"), "h": f.get("h"),
            "min": int(f["min"]) if "min" in f else None}


def b64u_decode(s):
    if not B64U.match(s):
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
        return bool(EVM.match(a) and EVM.match(b)) and a.lower() == b.lower()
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
SABOTAGE = os.environ.get("X402_SABOTAGE", "")
FIELDS = ("outcome", "reason", "freshness", "binding", "rollback", "rollback_reason")


def verify(inp):
    """When the manifest outcome is not-checked, the manifest adds nothing: binding is the #4524 outcome for the
    plain payout proof (input payout_proof_4524), or unchecked without one. Never refused (open question 1)."""
    res = verify_manifest(inp)
    if res["outcome"] == "not-checked" and inp.get("payout_proof_4524") is not None:
        res["binding"] = inp["payout_proof_4524"]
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
    try:
        m = parse_strict(text)
        check_schema(m)
    except Malformed as e:
        return stop("refused-malformed", e.reason, "malformed", "malformed")
    if m["v"] != 1:
        return unsupported("unsupported-version")

    origin, host = origin_of(req["resource"])
    if m["origin"] != origin:
        return stop("refused-origin", "origin-mismatch", "malformed", "origin-not-verified")
    kid = m["kid"].lower()
    suffix = "._x402key." + host
    if not kid.endswith(suffix) or not re.match(r"^[a-z0-9-]{1,63}$", kid[: -len(suffix)]):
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
        sig = b64u_decode(m["sig"])
        body = {k: v for k, v in m.items() if k != "sig"}
        msg = DOMAIN_SEP + jcs(body).encode("utf-8")
        if pub is None or sig is None or not verify_sig(m["alg"], pub, msg, sig):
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
            hs = client["highest_seen"]
            client["highest_seen"] = res["seq"] if hs is None else max(hs, res["seq"])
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
