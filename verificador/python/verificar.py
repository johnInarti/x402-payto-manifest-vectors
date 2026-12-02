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


def verify(inp):
    def r(outcome, reason=None, freshness=None):
        return {"outcome": outcome, "reason": reason, "freshness": freshness}

    req, text, dns, client = inp["request"], inp["manifest_text"], inp["dns"], inp["client"]
    if text is None:
        return r("absent")
    try:
        m = parse_strict(text)
        check_schema(m)
    except Malformed as e:
        return r("refused-malformed", e.reason)
    if m["v"] != 1:
        return r("not-checked", "unsupported-version")

    origin, host = origin_of(req["resource"])
    if m["origin"] != origin:
        return r("refused-origin", "origin-mismatch")
    kid = m["kid"].lower()
    suffix = "._x402key." + host
    if not kid.endswith(suffix) or not re.match(r"^[a-z0-9-]{1,63}$", kid[: -len(suffix)]):
        return r("refused-origin", "kid-outside-origin")

    if m["alg"] not in SUPPORTED_ALGS:
        return r("not-checked", "unsupported-alg")
    recs = [x for x in (parse_key_record(s) for s in dns.get(kid, [])) if x]
    if len(recs) != 1:
        return r("not-checked", "no-key-record")
    rec = recs[0]
    if rec["alg"] != m["alg"]:
        return r("refused-signature", "alg-mismatch")

    if rec["k"] is not None:
        pub = b64u_decode(rec["k"])
    else:
        if not rec["h"].startswith("sha256:") or "pub" not in m:
            return r("refused-signature", "key-hash-mismatch")
        pub = b64u_decode(m["pub"])
        if pub is None or hashlib.sha256(pub).hexdigest() != rec["h"][7:].lower():
            return r("refused-signature", "key-hash-mismatch")
    sig = b64u_decode(m["sig"])
    body = {k: v for k, v in m.items() if k != "sig"}
    msg = DOMAIN_SEP + jcs(body).encode("utf-8")
    if pub is None or sig is None or not verify_sig(m["alg"], pub, msg, sig):
        return r("refused-signature", "bad-signature")

    seq = m["sequence"]
    if client.get("highest_seen") is not None and seq < client["highest_seen"]:
        return r("refused-rollback", "below-highest-seen")
    if client.get("pinned_floor") is not None and seq < client["pinned_floor"]:
        return r("refused-rollback", "below-pinned-floor")
    if rec["min"] is not None and seq < rec["min"]:
        return r("refused-rollback", "below-dns-min")
    freshness = ("warm" if client.get("highest_seen") is not None
                 else "pinned" if client.get("pinned_floor") is not None else "dns-only")

    want_asset = (req.get("asset") or "").lower()
    listed = any(e["network"] == req["network"] and addr_eq(e["network"], e["address"], req["payTo"])
                 and ("asset" not in e or e["asset"].lower() == want_asset)
                 for e in m["entries"])
    if listed:
        return r("not-checked-cold-floor" if freshness == "dns-only" else "verified", None, freshness)
    return r("excluded" if m["complete"] else "not-listed", None, freshness)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "../../vectors/manifest-vectors.json")
    with open(path, encoding="utf-8") as fh:
        vectors = json.load(fh)["vectors"]
    passed = skipped = 0
    for v in vectors:
        try:
            got = verify(v["input"])
        except Missing as e:
            skipped += 1
            print("SKIP  %-30s needs %s" % (v["id"], e))
            continue
        exp = v["expected"]
        ok = got == {"outcome": exp["outcome"], "reason": exp["reason"], "freshness": exp["freshness"]}
        passed += ok
        line = "%s  %-30s %s" % ("PASS" if ok else "FAIL", v["id"], got["outcome"])
        if got["reason"]:
            line += " (%s)" % got["reason"]
        if got["freshness"]:
            line += " [%s]" % got["freshness"]
        if not ok:
            line += "   expected %s" % json.dumps(exp)
        print(line)
    print("python: %d/%d vectors reproduce the expected outcome%s (Ed25519: %s, ML-DSA-65: %s)" % (
        passed, len(vectors), ", %d skipped" % skipped if skipped else "",
        "cryptography" if HAVE_ED25519 else "missing", "dilithium-py" if HAVE_MLDSA else "missing"))
    sys.exit(0 if passed == len(vectors) else 1)


if __name__ == "__main__":
    main()
