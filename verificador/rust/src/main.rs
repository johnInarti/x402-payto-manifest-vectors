//! Third verifier for the x402 signed payout manifest vectors, in Rust.
//!
//! Written from the text of PROPOSAL.md ("Client verification" and "Outcomes"). Where the text left a
//! choice open, the choice is listed in AMBIGUEDADES.md next to this file. No network: DNS answers and
//! the served manifest come from the vectors.
//!
//! Usage: verificar <manifest-vectors.json> [--sabotage=<mode>]
//! The sabotage mode can also come from X402_SABOTAGE, like the Node and Python verifiers. It exists
//! only to prove the vectors catch the shortcut; never use it for real decisions.

mod json;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use json::{ParseError, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

const SIGNING_PREFIX: &[u8] = b"x402-payto-manifest:v1\n";
const MAX_BODY: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Sabotage {
    None,
    /// Flattens rollback into binding: a cold, DNS-only floor is reported as verified / checked.
    CollapseRollback,
    /// Treats a missing or invalid key record as min=0 and keeps going past step 6.
    MissingKeyAsMin0,
    /// Counts an unverifiable key record against the payTo (refused).
    UnverifiedRecordAccuses,
    /// On an unsupported v or alg, overrides the client's #4524 result and counts the manifest against the
    /// payTo (refused). Without a #4524 result it behaves normally.
    UnsupportedAccuses,
    /// v1.3.0 combining: only not-checked takes the #4524 result; any other manifest outcome replaces it, so a
    /// refused manifest lifts a #4524 mismatch.
    ManifestOverrides4524,
    /// v1.3.0 order: the v1 schema is applied before the version is looked at.
    SchemaBeforeVersion,
    /// In a steps vector, a fetch that ends without passing steps 1 to 8 clears highest_seen.
    NotCheckedResetsFloor,
    /// v1.4.0 behaviour (D2): a warm or pinned client stopped at step 6 or 7 keeps rollback not-checked.
    FloorSkipped,
    /// Lets floor-unverifiable leak into binding: reports binding mismatch for it (D2).
    FloorUnverifiableAccuses,
    /// Applies floor-unverifiable to a cold client too, which has no floor to protect (D2).
    FloorUnverifiableCold,
    /// Applies floor-unverifiable at steps 3 and 5 too (unsupported v or alg), which are body-side (D2).
    FloorUnverifiableBodySide,
    /// Treats a stored floor it can't read (not an integer in 0..2^53-1) as no floor at all.
    FloorUnreadableAsCold,
    /// v1.5.1: a #4524 result other than verified or mismatch (malformed, absent, unchecked) counts as mismatch.
    Other4524Accuses,
    /// v1.5.1: a #4524 result other than verified or mismatch is ignored, as if the client had none.
    Other4524Dropped,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Client {
    highest_seen: Option<i64>,
    pinned_floor: Option<i64>,
    /// A stored floor is present but isn't an integer in 0..2^53-1. Its value is never used, and it never makes
    /// the client cold ("Unreadable floor").
    unreadable: bool,
}

struct Request {
    resource: String,
    network: String,
    pay_to: String,
    asset: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct Outcome {
    outcome: &'static str,
    reason: Option<&'static str>,
    freshness: Option<&'static str>,
    binding: String,
    rollback: &'static str,
    rollback_reason: Option<&'static str>,
    /// The authenticated sequence, set only when steps 1 to 8 passed.
    accepted_sequence: Option<i64>,
}

impl Outcome {
    fn stop(
        outcome: &'static str,
        reason: Option<&'static str>,
        binding: &str,
        rollback_reason: &'static str,
    ) -> Self {
        Outcome {
            outcome,
            reason,
            freshness: None,
            binding: binding.to_string(),
            rollback: "not-checked",
            rollback_reason: Some(rollback_reason),
            accepted_sequence: None,
        }
    }
    fn malformed(reason: &'static str) -> Self {
        Self::stop("refused-malformed", Some(reason), "malformed", "malformed")
    }
    fn origin(reason: &'static str) -> Self {
        Self::stop(
            "refused-origin",
            Some(reason),
            "malformed",
            "origin-not-verified",
        )
    }
    fn signature(reason: &'static str) -> Self {
        Self::stop(
            "refused-signature",
            Some(reason),
            "malformed",
            "signature-not-verified",
        )
    }
    /// The manifest adds nothing: binding is #4524's own result for the plain proof, `unchecked` without one.
    fn not_checked(reason: &'static str, proof_4524: Option<&str>) -> Self {
        Self::stop(
            "not-checked",
            Some(reason),
            proof_4524.unwrap_or("unchecked"),
            reason,
        )
    }
    fn summary(&self) -> String {
        let mut s = self.outcome.to_string();
        if let Some(r) = self.reason {
            let _ = write!(s, " ({r})");
        }
        if let Some(f) = self.freshness {
            let _ = write!(s, " [{f}]");
        }
        let _ = write!(s, " binding={} rollback={}", self.binding, self.rollback);
        if let Some(r) = self.rollback_reason {
            let _ = write!(s, "/{r}");
        }
        s
    }
}

/// The parts of a manifest this profile reads, after the schema check.
struct Manifest {
    origin: String,
    sequence: i64,
    complete: bool,
    entries: Vec<Entry>,
    alg: String,
    kid: String,
    pub_key: Option<String>,
    sig: String,
    /// The whole document, to canonicalize without "sig" (unknown members included).
    doc: Value,
}

struct Entry {
    network: String,
    address: String,
    asset: Option<String>,
}

struct KeyRecord {
    alg: String,
    key: KeyMaterial,
    min: Option<i64>,
}

/// The raw k= or h= value. It is decoded and checked at step 7, not when the record is parsed.
enum KeyMaterial {
    K(String),
    H(String),
}

// ---------------------------------------------------------------- step 2: schema

fn str_field(doc: &Value, k: &str) -> Result<String, ()> {
    match doc.get(k) {
        Some(Value::Str(s)) => Ok(s.clone()),
        _ => Err(()),
    }
}

fn opt_str_field(doc: &Value, k: &str) -> Result<Option<String>, ()> {
    match doc.get(k) {
        None => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(()),
    }
}

fn int_field(doc: &Value, k: &str) -> Result<i64, ()> {
    match doc.get(k) {
        Some(Value::Num(t)) => json::as_uint(t).ok_or(()),
        _ => Err(()),
    }
}

/// RFC 3339 date-time in UTC: YYYY-MM-DDTHH:MM:SS[.frac]Z, a fraction of 1 to 9 ASCII digits, a real
/// calendar date, second 00 to 60.
#[allow(clippy::nonminimal_bool)]
fn is_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 || *b.last().unwrap() != b'Z' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if !(digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19))
    {
        return false;
    }
    let rest = &b[19..b.len() - 1];
    if !rest.is_empty()
        && !(rest[0] == b'.'
            && (2..=10).contains(&rest.len())
            && rest[1..].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let n = |r: std::ops::Range<usize>| s[r].parse::<u32>().unwrap();
    let (y, mo, d, h, mi, se) = (
        n(0..4),
        n(5..7),
        n(8..10),
        n(11..13),
        n(14..16),
        n(17..19),
    );
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=dim).contains(&d) && h <= 23 && mi <= 59 && se <= 60
}

/// CAIP-2: namespace [-a-z0-9]{3,8} ":" reference [-_a-zA-Z0-9]{1,32}.
fn is_caip2(s: &str) -> bool {
    let Some((ns, rf)) = s.split_once(':') else {
        return false;
    };
    (3..=8).contains(&ns.len())
        && ns
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && (1..=32).contains(&rf.len())
        && rf
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn schema(doc: Value) -> Result<Manifest, ()> {
    if !matches!(doc, Value::Obj(_)) || !json::all_numbers_integral(&doc) {
        return Err(());
    }
    int_field(&doc, "v")?; // checked again here so the v1.3.0-order sabotage sees the same schema
    let origin = str_field(&doc, "origin")?;
    let sequence = int_field(&doc, "sequence")?;
    if sequence < 0 {
        return Err(());
    }
    if !is_rfc3339_utc(&str_field(&doc, "issued_at")?) {
        return Err(());
    }
    let complete = match doc.get("complete") {
        Some(Value::Bool(b)) => *b,
        _ => return Err(()),
    };
    let Some(Value::Arr(raw)) = doc.get("entries") else {
        return Err(());
    };
    if raw.is_empty() || raw.len() > 256 {
        return Err(());
    }
    let mut entries = Vec::with_capacity(raw.len());
    for e in raw {
        if !matches!(e, Value::Obj(_)) {
            return Err(());
        }
        let network = str_field(e, "network")?;
        let address = str_field(e, "address")?;
        if !is_caip2(&network) || address.is_empty() {
            return Err(());
        }
        let asset = opt_str_field(e, "asset")?;
        opt_str_field(e, "wallet_sig")?; // reported by #4524, never decides the outcome here
        entries.push(Entry {
            network,
            address,
            asset,
        });
    }
    let alg = str_field(&doc, "alg")?;
    let kid = str_field(&doc, "kid")?;
    let pub_key = opt_str_field(&doc, "pub")?;
    let sig = str_field(&doc, "sig")?;
    Ok(Manifest {
        origin,
        sequence,
        complete,
        entries,
        alg,
        kid,
        pub_key,
        sig,
        doc,
    })
}

// ---------------------------------------------------------------- step 4: origin

/// Origin of the resource URL: lowercase scheme and host, default port omitted. None if not http(s).
fn resource_origin(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => "443",
        "http" => "80",
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, after) = stripped.split_once(']')?;
        (format!("[{}]", h), after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let host = host.to_ascii_lowercase();
    let origin = match port {
        Some(p) if !p.is_empty() && p != default_port => {
            if !p.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            format!("{scheme}://{host}:{p}")
        }
        _ => format!("{scheme}://{host}"),
    };
    Some((origin, host))
}

// ---------------------------------------------------------------- step 6: key record

/// WSP = SP / HTAB.
fn trim_wsp(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// tag-name = ALPHA *( ALPHA / DIGIT / "_" )
fn is_tag_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b[0].is_ascii_alphabetic()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// tag-value = [ tval *( 1*WSP tval ) ], tval = 1*( %x21-3A / %x3C-7E ). The caller already trimmed WSP.
fn is_tag_value(s: &str) -> bool {
    s.bytes()
        .all(|c| c == b' ' || c == b'\t' || ((0x21..=0x7e).contains(&c) && c != b';'))
}

/// Parses one TXT string as an `x402key1` record (ABNF in PROPOSAL.md), or None if it is not a valid one.
/// Tag names are case-insensitive, a repeated tag invalidates the record, v= may be anywhere, one optional
/// trailing ";". k= and h= values are kept raw: step 7 decodes them.
fn parse_key_record(txt: &str) -> Option<KeyRecord> {
    let mut parts: Vec<&str> = txt.split(';').collect();
    if parts.len() > 1 && trim_wsp(parts[parts.len() - 1]).is_empty() {
        parts.pop();
    }
    let mut tags: Vec<(String, String)> = Vec::new();
    for part in parts {
        let (k, v) = part.split_once('=')?;
        let (k, v) = (trim_wsp(k), trim_wsp(v));
        if !is_tag_name(k) || !is_tag_value(v) {
            return None;
        }
        let k = k.to_ascii_lowercase();
        if tags.iter().any(|(x, _)| *x == k) {
            return None; // a repeated tag makes the record ambiguous
        }
        tags.push((k, v.to_string()));
    }
    let get = |name: &str| tags.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    if get("v").as_deref() != Some("x402key1") {
        return None;
    }
    let alg = get("alg").filter(|a| !a.is_empty())?;
    let key = match (get("k"), get("h")) {
        (Some(k), None) => KeyMaterial::K(k),
        (None, Some(h)) => KeyMaterial::H(h),
        _ => return None,
    };
    if let Some(u) = get("use") {
        if !u.split(',').any(|x| trim_wsp(x) == "payto") {
            return None;
        }
    }
    let min = match get("min") {
        None => None,
        Some(m) => {
            if m.is_empty()
                || !m.bytes().all(|c| c.is_ascii_digit())
                || (m.len() > 1 && m.starts_with('0'))
            {
                return None;
            }
            let n: i64 = m.parse().ok()?;
            if n > json::MAX_SAFE_INTEGER {
                return None;
            }
            Some(n)
        }
    };
    Some(KeyRecord { alg, key, min })
}

// ---------------------------------------------------------------- step 7: signature

fn b64url(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

fn verify_sig(alg: &str, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        "Ed25519" => {
            let (Ok(k), Ok(s)) = (<[u8; 32]>::try_from(key), <[u8; 64]>::try_from(sig)) else {
                return false;
            };
            let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&k) else {
                return false;
            };
            vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&s))
                .is_ok()
        }
        "ML-DSA-65" => {
            use fips204::ml_dsa_65;
            use fips204::traits::{SerDes, Verifier};
            let (Ok(k), Ok(s)) = (
                <[u8; ml_dsa_65::PK_LEN]>::try_from(key),
                <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig),
            ) else {
                return false;
            };
            let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(k) else {
                return false;
            };
            pk.verify(msg, &s, b"") // empty context
        }
        _ => false,
    }
}

fn signing_input(doc: &Value) -> Vec<u8> {
    let Value::Obj(members) = doc else {
        unreachable!()
    };
    let without_sig = Value::Obj(
        members
            .iter()
            .filter(|(k, _)| k != "sig")
            .cloned()
            .collect(),
    );
    let mut s = String::new();
    json::jcs(&without_sig, &mut s);
    let mut out = SIGNING_PREFIX.to_vec();
    out.extend_from_slice(s.as_bytes());
    out
}

// ---------------------------------------------------------------- step 10: matching

fn eip155_hex(addr: &str) -> Option<String> {
    let h = addr
        .strip_prefix("0x")
        .or_else(|| addr.strip_prefix("0X"))?;
    (h.len() == 40 && h.bytes().all(|c| c.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
}

fn same_address(network: &str, a: &str, b: &str) -> bool {
    if network.starts_with("eip155:") {
        matches!((eip155_hex(a), eip155_hex(b)), (Some(x), Some(y)) if x == y)
    } else {
        a.as_bytes() == b.as_bytes()
    }
}

// ---------------------------------------------------------------- steps 1 to 10

fn verify(
    req: &Request,
    manifest_text: Option<&str>,
    dns: &dyn Fn(&str) -> Vec<String>,
    client: &Client,
    proof_4524: Option<&str>,
    sabotage: Sabotage,
) -> Outcome {
    // Steps 3 and 5 end here. Sabotage unsupported-accuses: with a #4524 result in hand, accuse instead.
    let unsupported = |reason: &'static str| {
        if sabotage == Sabotage::UnsupportedAccuses && proof_4524.is_some() {
            Outcome::stop("refused-rollback", Some(reason), "mismatch", reason)
                .with_rollback("refused")
        } else {
            Outcome::not_checked(reason, proof_4524)
        }
    };
    // 1. No manifest.
    let Some(text) = manifest_text else {
        return Outcome::stop("absent", None, "absent", "no-manifest");
    };
    // 2. Strict parse and schema.
    //    Size first (bytes, before parsing), then strict JSON, then an object with an integer v.
    if text.len() > MAX_BODY {
        return Outcome::malformed("too-large");
    }
    let doc = match json::parse(text) {
        Ok(d) => d,
        Err(ParseError::DuplicateKey) => return Outcome::malformed("duplicate-key"),
        Err(ParseError::InvalidJson) => return Outcome::malformed("invalid-json"),
    };
    if !matches!(doc, Value::Obj(_)) {
        return Outcome::malformed("schema");
    }
    let Ok(v) = int_field(&doc, "v") else {
        return Outcome::malformed("schema");
    };
    // Sabotage schema-before-version: the v1.3.0 order, v1 schema first.
    if sabotage == Sabotage::SchemaBeforeVersion && schema(doc.clone()).is_err() {
        return Outcome::malformed("schema");
    }
    // 3. Version, before the v1 schema: any v other than 1 is not-checked without reading anything else.
    if v != 1 {
        return unsupported("unsupported-version");
    }
    let Ok(m) = schema(doc) else {
        return Outcome::malformed("schema");
    };
    // 4. Origin and kid.
    let Some((origin, host)) = resource_origin(&req.resource) else {
        return Outcome::origin("origin-mismatch");
    };
    if m.origin != origin {
        return Outcome::origin("origin-mismatch");
    }
    let suffix = format!("._x402key.{host}");
    let kid = m.kid.to_ascii_lowercase();
    // Selector: one label of [a-z0-9_-]{1,63} after ASCII lowercasing, whole string, no trailing dot.
    match kid.strip_suffix(&suffix) {
        Some(sel)
            if (1..=63).contains(&sel.len())
                && sel
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-') => {}
        _ => return Outcome::origin("kid-outside-origin"),
    }
    // 5. Algorithm.
    if m.alg != "Ed25519" && m.alg != "ML-DSA-65" {
        return unsupported("unsupported-alg");
    }
    // 6. Exactly one valid x402key1 record at kid.
    let mut records: Vec<KeyRecord> = dns(&kid)
        .iter()
        .filter_map(|t| parse_key_record(t))
        .collect();
    let record = if records.len() == 1 {
        Some(records.remove(0))
    } else {
        None
    };
    let dns_min: Option<i64>;
    match record {
        None => match sabotage {
            // Sabotage: a missing record read as min=0, signature skipped, carry on to step 8.
            Sabotage::MissingKeyAsMin0 => dns_min = Some(0),
            // Sabotage: the unverifiable record is used as evidence against the payTo.
            Sabotage::UnverifiedRecordAccuses => {
                return Outcome::stop(
                    "refused-rollback",
                    Some("no-key-record"),
                    "mismatch",
                    "no-key-record",
                )
                .with_rollback("refused");
            }
            _ => return Outcome::not_checked("no-key-record", proof_4524),
        },
        Some(rec) => {
            // 7. Algorithm, then the key (bad-key / key-hash-mismatch), then the signature.
            if rec.alg != m.alg {
                return Outcome::signature("alg-mismatch");
            }
            let key = match &rec.key {
                KeyMaterial::K(k) => match b64url(k) {
                    Some(k) => k,
                    None => return Outcome::signature("bad-key"),
                },
                KeyMaterial::H(h) => {
                    let Some(h) = h.strip_prefix("sha256:").map(str::to_ascii_lowercase) else {
                        return Outcome::signature("key-hash-mismatch");
                    };
                    let Some(p) = m.pub_key.as_deref().and_then(b64url) else {
                        return Outcome::signature("key-hash-mismatch");
                    };
                    let got = Sha256::digest(&p).iter().fold(String::new(), |mut acc, b| {
                        let _ = write!(acc, "{b:02x}");
                        acc
                    });
                    if got != h {
                        return Outcome::signature("key-hash-mismatch");
                    }
                    p
                }
            };
            let key_len = if m.alg == "Ed25519" {
                32
            } else {
                fips204::ml_dsa_65::PK_LEN
            };
            if key.len() != key_len {
                return Outcome::signature("bad-key");
            }
            let Some(sig) = b64url(&m.sig) else {
                return Outcome::signature("bad-signature");
            };
            if !verify_sig(&m.alg, &key, &signing_input(&m.doc), &sig) {
                return Outcome::signature("bad-signature");
            }
            dns_min = rec.min;
        }
    }
    // 8. Rollback, in order: highest_seen, pinned_floor, DNS min.
    let below = |f: Option<i64>| f.is_some_and(|f| m.sequence < f);
    let refused = if below(client.highest_seen) {
        Some("below-highest-seen")
    } else if below(client.pinned_floor) {
        Some("below-pinned-floor")
    } else if below(dns_min) {
        Some("below-dns-min")
    } else {
        None
    };
    if let Some(r) = refused {
        return Outcome {
            outcome: "refused-rollback",
            reason: Some(r),
            freshness: None,
            binding: "mismatch".into(),
            rollback: "refused",
            rollback_reason: Some(r),
            accepted_sequence: None,
        };
    }
    // 9. Freshness.
    let freshness = if client.highest_seen.is_some() {
        "warm"
    } else if client.pinned_floor.is_some() {
        "pinned"
    } else {
        "dns-only"
    };
    // A cold client has only the DNS floor, which a TXT writer controls.
    // Sabotage collapse-rollback: forget that, and report the DNS floor as if it were independent.
    let cold = freshness == "dns-only" && sabotage != Sabotage::CollapseRollback;
    let (rollback, rollback_reason) = if cold {
        ("not-checked-cold-floor", Some("no-independent-floor"))
    } else {
        ("checked", None)
    };
    // 10. Look for payTo among the entries for the network.
    let listed = m.entries.iter().any(|e| {
        e.network == req.network
            && same_address(&req.network, &e.address, &req.pay_to)
            && e.asset
                .as_deref()
                .is_none_or(|a| Some(a) == req.asset.as_deref())
    });
    let (outcome, binding) = match listed {
        true if cold => ("not-checked-cold-floor", "verified"),
        true => ("verified", "verified"),
        false if m.complete => ("excluded", "mismatch"),
        false => ("not-listed", "absent"),
    };
    Outcome {
        outcome,
        reason: None,
        freshness: Some(freshness),
        binding: binding.into(),
        rollback,
        rollback_reason,
        accepted_sequence: Some(m.sequence),
    }
}

impl Outcome {
    fn with_rollback(mut self, r: &'static str) -> Self {
        self.rollback = r;
        self
    }
}

/// Combining with #4524 (D1): (1) a #4524 mismatch is never lifted; (2) only refused-rollback and excluded add a
/// mismatch; (3) verified and not-checked-cold-floor give verified; (4) everything else passes the #4524 result
/// through, or keeps the table's binding without one. Rule 1 over a verified manifest is `binding-mismatch`;
/// rollback and the accepted sequence are kept, so highest_seen is still updated.
fn combine_4524(mut o: Outcome, proof_4524: Option<&str>, sabotage: Sabotage) -> Outcome {
    if sabotage == Sabotage::ManifestOverrides4524 {
        if o.outcome == "not-checked" {
            if let Some(p) = proof_4524 {
                o.binding = p.to_string();
            }
        }
        return o;
    }
    let signed_ok = o.outcome == "verified" || o.outcome == "not-checked-cold-floor";
    if proof_4524 == Some("mismatch") {
        if signed_ok {
            o.outcome = "binding-mismatch";
        }
        o.binding = "mismatch".into();
    } else if o.outcome == "refused-rollback" || o.outcome == "excluded" {
        o.binding = "mismatch".into();
    } else if signed_ok {
        o.binding = "verified".into();
    } else if let Some(p) = proof_4524 {
        o.binding = p.to_string();
    }
    if sabotage == Sabotage::FloorUnverifiableAccuses && o.rollback_reason == Some("floor-unverifiable") {
        o.binding = "mismatch".into();
    }
    o
}

/// D2 (v1.5.0, PROPOSAL.md "Unverifiable floor"). A client with a floor (highest_seen or pinned_floor) whose
/// fetch stopped at step 6 (no valid key record) or step 7 (refused-signature) cannot enforce that floor: rollback
/// is `refused` with reason `floor-unverifiable`. outcome, reason and binding are not touched, so the result is
/// about the client's state and never evidence against the payTo. A cold client has no floor; steps 3 and 5
/// (unsupported v or alg) are body-side and stay `not-checked`.
fn floor_unverifiable(mut o: Outcome, client: &Client, sabotage: Sabotage) -> Outcome {
    if sabotage == Sabotage::FloorSkipped {
        return o;
    }
    let has_floor = client.highest_seen.is_some()
        || client.pinned_floor.is_some()
        || sabotage == Sabotage::FloorUnverifiableCold;
    let step6 = o.outcome == "not-checked" && o.reason == Some("no-key-record");
    let step7 = o.outcome == "refused-signature";
    let step3_or_5 = o.outcome == "not-checked"
        && matches!(o.reason, Some("unsupported-version") | Some("unsupported-alg"));
    if has_floor && (step6 || step7 || (sabotage == Sabotage::FloorUnverifiableBodySide && step3_or_5)) {
        o.rollback = "refused";
        o.rollback_reason = Some("floor-unverifiable");
    }
    o
}

// ---------------------------------------------------------------- vectors harness

/// null or absent: no floor. An integer in 0..2^53-1: the floor. Anything else: unreadable.
fn read_floor(v: &serde_json::Value) -> (Option<i64>, bool) {
    const MAX_SAFE: u64 = (1u64 << 53) - 1;
    match v {
        serde_json::Value::Null => (None, false),
        serde_json::Value::Number(n) => match n.as_u64() {
            Some(x) if x <= MAX_SAFE => (Some(x as i64), false),
            _ => (None, true),
        },
        _ => (None, true),
    }
}

fn client_of(v: &serde_json::Value) -> Client {
    let (highest_seen, hs_bad) = read_floor(&v["highest_seen"]);
    let (pinned_floor, pf_bad) = read_floor(&v["pinned_floor"]);
    Client {
        highest_seen,
        pinned_floor,
        unreadable: hs_bad || pf_bad,
    }
}

fn request_of(v: &serde_json::Value) -> Request {
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    Request {
        resource: s("resource"),
        network: s("network"),
        pay_to: s("payTo"),
        asset: v["asset"].as_str().map(String::from),
    }
}

fn run_step(
    input: &serde_json::Value,
    client: &Client,
    proof: Option<&str>,
    sab: Sabotage,
) -> Outcome {
    // Sabotage other-4524-accuses / other-4524-dropped (v1.5.1): a #4524 result other than verified or mismatch
    // is read as mismatch, or ignored. Applied to the input, so every place that reads the #4524 result sees it.
    let other = matches!(proof, Some(p) if p != "verified" && p != "mismatch");
    let proof = match sab {
        Sabotage::Other4524Accuses if other => Some("mismatch"),
        Sabotage::Other4524Dropped if other => None,
        _ => proof,
    };
    let dns_map = input["dns"].clone();
    let dns = move |name: &str| -> Vec<String> {
        // Names are compared case-insensitively, like DNS.
        let Some(obj) = dns_map.as_object() else {
            return vec![];
        };
        obj.iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v.as_array().cloned().unwrap_or_default())
            .filter_map(|x| x.as_str().map(String::from))
            .collect()
    };
    let got = verify(
        &request_of(&input["request"]),
        input["manifest_text"].as_str(),
        &dns,
        client,
        proof,
        sab,
    );
    let unreadable = client.unreadable && sab != Sabotage::FloorUnreadableAsCold;
    let floor_view = Client {
        highest_seen: if unreadable { Some(0) } else { client.highest_seen },
        pinned_floor: client.pinned_floor,
        unreadable: false,
    };
    let mut got = floor_unverifiable(got, &floor_view, sab);
    // An unreadable floor: rollback refused (floor-unreadable) on every path, except a step-8 refusal, which
    // stays. highest_seen is not updated from this fetch.
    if unreadable && got.outcome != "refused-rollback" {
        got.rollback = "refused";
        got.rollback_reason = Some("floor-unreadable");
        got.accepted_sequence = None;
    }
    combine_4524(got, proof, sab)
}

fn matches_expected(got: &Outcome, exp: &serde_json::Value) -> bool {
    let s = |k: &str| exp[k].as_str();
    got.outcome == s("outcome").unwrap_or("?")
        && got.reason == s("reason")
        && got.freshness == s("freshness")
        && Some(got.binding.as_str()) == s("binding")
        && Some(got.rollback) == s("rollback")
        && got.rollback_reason == s("rollback_reason")
}

fn expected_summary(exp: &serde_json::Value) -> String {
    let s = |k: &str| exp[k].as_str();
    let mut o = s("outcome").unwrap_or("?").to_string();
    if let Some(r) = s("reason") {
        let _ = write!(o, " ({r})");
    }
    if let Some(f) = s("freshness") {
        let _ = write!(o, " [{f}]");
    }
    let _ = write!(
        o,
        " binding={} rollback={}",
        s("binding").unwrap_or("?"),
        s("rollback").unwrap_or("?")
    );
    if let Some(r) = s("rollback_reason") {
        let _ = write!(o, "/{r}");
    }
    o
}

fn fmt_opt(v: Option<i64>) -> String {
    v.map_or("null".into(), |n| n.to_string())
}

fn main() {
    let mut path = None;
    let mut sab_name = std::env::var("X402_SABOTAGE").unwrap_or_default();
    for a in std::env::args().skip(1) {
        if let Some(m) = a.strip_prefix("--sabotage=") {
            sab_name = m.to_string();
        } else {
            path = Some(a);
        }
    }
    let sabotage = match sab_name.as_str() {
        "" => Sabotage::None,
        "collapse-rollback" => Sabotage::CollapseRollback,
        "missing-key-as-min0" => Sabotage::MissingKeyAsMin0,
        "unverified-record-accuses" => Sabotage::UnverifiedRecordAccuses,
        "unsupported-accuses" => Sabotage::UnsupportedAccuses,
        "manifest-overrides-4524" => Sabotage::ManifestOverrides4524,
        "schema-before-version" => Sabotage::SchemaBeforeVersion,
        "not-checked-resets-floor" => Sabotage::NotCheckedResetsFloor,
        "floor-skipped" => Sabotage::FloorSkipped,
        "floor-unverifiable-accuses" => Sabotage::FloorUnverifiableAccuses,
        "floor-unverifiable-cold" => Sabotage::FloorUnverifiableCold,
        "floor-unverifiable-body-side" => Sabotage::FloorUnverifiableBodySide,
        "floor-unreadable-as-cold" => Sabotage::FloorUnreadableAsCold,
        "other-4524-accuses" => Sabotage::Other4524Accuses,
        "other-4524-dropped" => Sabotage::Other4524Dropped,
        other => {
            eprintln!("unknown sabotage mode: {other}");
            std::process::exit(2);
        }
    };
    let path = path.unwrap_or_else(|| {
        eprintln!("usage: verificar <manifest-vectors.json> [--sabotage=<mode>]");
        std::process::exit(2);
    });
    let text = std::fs::read_to_string(&path).expect("read vectors");
    let file: serde_json::Value = serde_json::from_str(&text).expect("vectors are JSON");
    let vectors = file["vectors"].as_array().expect("vectors array");

    let mut passed = 0;
    for vec in vectors {
        let id = vec["id"].as_str().unwrap_or("?");
        let input = &vec["input"];
        let exp = &vec["expected"];
        let proof = input["payout_proof_4524"].as_str();
        let mut client = client_of(&input["client"]);
        if let Some(steps) = input["steps"].as_array() {
            let mut lines = Vec::new();
            let mut ok = true;
            let mut last = None;
            for (i, step) in steps.iter().enumerate() {
                let got = run_step(
                    step,
                    &client,
                    step["payout_proof_4524"].as_str().or(proof),
                    sabotage,
                );
                if let Some(seq) = got.accepted_sequence {
                    client.highest_seen = Some(client.highest_seen.map_or(seq, |h| h.max(seq)));
                } else if sabotage == Sabotage::NotCheckedResetsFloor {
                    client.highest_seen = None;
                }
                let e = &exp["steps"][i];
                let want = client_of(&e["client_after"]);
                let step_ok = matches_expected(&got, e) && want == client;
                ok &= step_ok;
                lines.push(format!(
                    "  {}  step {}: {} -> highest_seen={}{}",
                    if step_ok { "ok  " } else { "FAIL" },
                    i + 1,
                    got.summary(),
                    fmt_opt(client.highest_seen),
                    if step_ok {
                        String::new()
                    } else {
                        format!(
                            "   (expected {} -> highest_seen={})",
                            expected_summary(e),
                            fmt_opt(want.highest_seen)
                        )
                    }
                ));
                last = Some(got);
            }
            let last = last.expect("at least one step");
            ok &= matches_expected(&last, exp);
            if ok {
                passed += 1;
                println!("PASS  {:<30} {}", id, last.summary());
            } else {
                println!(
                    "FAIL  {:<30} {}   (expected {})",
                    id,
                    last.summary(),
                    expected_summary(exp)
                );
            }
            for l in lines {
                println!("{l}");
            }
        } else {
            let got = run_step(input, &client, proof, sabotage);
            if matches_expected(&got, exp) {
                passed += 1;
                println!("PASS  {:<30} {}", id, got.summary());
            } else {
                println!(
                    "FAIL  {:<30} {}   (expected {})",
                    id,
                    got.summary(),
                    expected_summary(exp)
                );
            }
        }
    }
    let total = vectors.len();
    let tag = if sabotage == Sabotage::None {
        String::new()
    } else {
        format!(" [SABOTAGE={sab_name}]")
    };
    println!(
        "rust{tag}: {passed}/{total} vectors reproduce the expected outcome (Ed25519: ed25519-dalek 2.2.0, ML-DSA-65: fips204 0.4.6)"
    );
    if passed != total {
        std::process::exit(1);
    }
}
