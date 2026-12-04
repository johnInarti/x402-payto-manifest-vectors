//! Strict JSON (RFC 8259 + I-JSON, RFC 7493) and JCS (RFC 8785), written for this verifier.
//!
//! The parser keeps every number as its source token so the schema check can refuse a fraction or an
//! exponent (`7.0`, `7e0`) instead of silently reading a float. It refuses duplicate member names and
//! lone surrogates. It never depends on a general-purpose JSON library, so the parser differentials
//! the proposal warns about are decided here, in one place.

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// The number token exactly as served.
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    /// Members in source order. Duplicate names never get here.
    Obj(Vec<(String, Value)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Not RFC 8259 JSON, or not I-JSON (lone surrogate).
    InvalidJson,
    /// A duplicate member name in some object.
    DuplicateKey,
}

const MAX_DEPTH: usize = 64;

pub fn parse(text: &str) -> Result<Value, ParseError> {
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        depth: 0,
    };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.s.len() {
        return Err(ParseError::InvalidJson);
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn lit(&mut self, word: &[u8], v: Value) -> Result<Value, ParseError> {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(ParseError::InvalidJson)
        }
    }

    fn value(&mut self) -> Result<Value, ParseError> {
        match self.peek().ok_or(ParseError::InvalidJson)? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => self.lit(b"true", Value::Bool(true)),
            b'f' => self.lit(b"false", Value::Bool(false)),
            b'n' => self.lit(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(ParseError::InvalidJson),
        }
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(ParseError::InvalidJson);
        }
        Ok(())
    }

    fn object(&mut self) -> Result<Value, ParseError> {
        self.enter()?;
        self.i += 1; // {
        let mut members: Vec<(String, Value)> = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Obj(members));
        }
        // A duplicate is reported only if the whole document is otherwise JSON: a syntax error found
        // later wins, so "not JSON" never hides behind "duplicate".
        let mut dup = false;
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(ParseError::InvalidJson);
            }
            let k = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err(ParseError::InvalidJson);
            }
            self.i += 1;
            self.ws();
            let v = match self.value() {
                Ok(v) => v,
                Err(ParseError::DuplicateKey) => {
                    dup = true;
                    Value::Null
                }
                Err(e) => return Err(e),
            };
            if members.iter().any(|(m, _)| *m == k) {
                dup = true;
            }
            members.push((k, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(ParseError::InvalidJson),
            }
        }
        self.depth -= 1;
        if dup {
            return Err(ParseError::DuplicateKey);
        }
        Ok(Value::Obj(members))
    }

    fn array(&mut self) -> Result<Value, ParseError> {
        self.enter()?;
        self.i += 1; // [
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Arr(items));
        }
        let mut dup = false;
        loop {
            self.ws();
            match self.value() {
                Ok(v) => items.push(v),
                Err(ParseError::DuplicateKey) => dup = true,
                Err(e) => return Err(e),
            }
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(ParseError::InvalidJson),
            }
        }
        self.depth -= 1;
        if dup {
            return Err(ParseError::DuplicateKey);
        }
        Ok(Value::Arr(items))
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        if self.i + 4 > self.s.len() {
            return Err(ParseError::InvalidJson);
        }
        let mut n = 0u32;
        for k in 0..4 {
            let c = self.s[self.i + k];
            let d = (c as char).to_digit(16).ok_or(ParseError::InvalidJson)?;
            n = n * 16 + d;
        }
        self.i += 4;
        Ok(n)
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or(ParseError::InvalidJson)?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek().ok_or(ParseError::InvalidJson)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                // Needs a low surrogate right after, or it is a lone surrogate (not I-JSON).
                                if self.s[self.i..].starts_with(b"\\u") {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err(ParseError::InvalidJson);
                                    }
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    return Err(ParseError::InvalidJson);
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(ParseError::InvalidJson);
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or(ParseError::InvalidJson)?);
                        }
                        _ => return Err(ParseError::InvalidJson),
                    }
                }
                0x00..=0x1F => return Err(ParseError::InvalidJson),
                _ => {
                    // Copy one UTF-8 scalar. The input is a &str, so it is well formed.
                    let len = utf8_len(c);
                    let chunk = &self.s[self.i..self.i + len];
                    out.push_str(std::str::from_utf8(chunk).map_err(|_| ParseError::InvalidJson)?);
                    self.i += len;
                }
            }
        }
    }

    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(ParseError::InvalidJson),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ParseError::InvalidJson);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ParseError::InvalidJson);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        let tok =
            std::str::from_utf8(&self.s[start..self.i]).map_err(|_| ParseError::InvalidJson)?;
        Ok(Value::Num(tok.to_string()))
    }
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    }
}

pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991; // 2^53 - 1

/// An integer token (no fraction, no exponent) inside the I-JSON safe range.
pub fn as_int(tok: &str) -> Option<i64> {
    if tok.contains(['.', 'e', 'E']) {
        return None;
    }
    let n: i128 = tok.parse().ok()?;
    if n.abs() > MAX_SAFE_INTEGER as i128 {
        return None;
    }
    Some(n as i64)
}

/// An integer token written without a sign, in 0..2^53-1 (every number in a manifest, PROPOSAL.md).
/// "-0" and "-1" are refused here even though `as_int` accepts them.
pub fn as_uint(tok: &str) -> Option<i64> {
    if tok.starts_with('-') {
        return None;
    }
    as_int(tok)
}

/// True if every number anywhere in `v` is an unsigned integer token in 0..2^53-1.
pub fn all_numbers_integral(v: &Value) -> bool {
    match v {
        Value::Num(t) => as_uint(t).is_some(),
        Value::Arr(a) => a.iter().all(all_numbers_integral),
        Value::Obj(m) => m.iter().all(|(_, x)| all_numbers_integral(x)),
        _ => true,
    }
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// RFC 8785 serialization. Callers must first check `all_numbers_integral`, which this relies on:
/// an integer token in the safe range serializes as its shortest decimal form.
pub fn jcs(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Num(t) => {
            let n =
                as_int(t).expect("jcs: non-integral number must be refused before canonicalizing");
            out.push_str(&n.to_string()); // also turns -0 into 0
        }
        Value::Str(s) => jcs_string(s, out),
        Value::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs(x, out);
            }
            out.push(']');
        }
        Value::Obj(m) => {
            let mut keys: Vec<&(String, Value)> = m.iter().collect();
            // RFC 8785 3.2.3: sort by UTF-16 code units.
            keys.sort_by(|a, b| utf16_cmp(&a.0, &b.0));
            out.push('{');
            for (i, (k, x)) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_string(k, out);
                out.push(':');
                jcs(x, out);
            }
            out.push('}');
        }
    }
}

fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// ECMAScript JSON.stringify string form (RFC 8785 3.2.2.2).
fn jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(t: &str) -> String {
        let v = parse(t).unwrap();
        let mut s = String::new();
        jcs(&v, &mut s);
        s
    }

    #[test]
    fn rfc8785_key_order_and_escapes() {
        // UTF-16 order: U+20AC is the unit 0x20AC, U+1F600 starts with 0xD83D, so the euro sign sorts first.
        assert_eq!(
            canon("{\"\u{20ac}\":1,\"\u{1f600}\":2,\"a\":3}"),
            "{\"a\":3,\"\u{20ac}\":1,\"\u{1f600}\":2}"
        );
        assert_eq!(
            canon("{\"a\":\"\\u0068\\/\\u001f\"}"),
            "{\"a\":\"h/\\u001f\"}"
        );
        assert_eq!(canon("[-0, 7]"), "[0,7]");
    }

    #[test]
    fn refusals() {
        assert_eq!(parse("{\"a\":1,\"a\":2}"), Err(ParseError::DuplicateKey));
        assert_eq!(parse("[{\"a\":1,\"a\":2}]"), Err(ParseError::DuplicateKey));
        assert_eq!(parse("\"\\ud800\""), Err(ParseError::InvalidJson));
        assert_eq!(parse("\"\\udc00\""), Err(ParseError::InvalidJson));
        assert_eq!(parse("01"), Err(ParseError::InvalidJson));
        assert_eq!(parse("{\"a\":1,\"a\":2,}"), Err(ParseError::InvalidJson));
        assert!(as_int("7.0").is_none());
        assert!(as_int("7e0").is_none());
        assert!(as_int("9007199254740992").is_none());
        assert_eq!(as_int("9007199254740991"), Some(MAX_SAFE_INTEGER));
    }
}
