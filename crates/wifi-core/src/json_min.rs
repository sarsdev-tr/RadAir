// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust zero-dependency bounded JSON parser and escaping helpers.

use std::collections::BTreeMap;

pub const MAX_JSON_DEPTH: usize = 64;

/// Parsed JSON value tree backed by deterministic `BTreeMap` objects.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Num(n) if n.is_finite() => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) if n.is_finite() && *n >= 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?.get(key)
    }
}

/// Sanitizes non-finite `f32` values (`NaN`/`Inf`) to `0.0` before JSON serialization.
#[inline]
pub fn finite_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

/// Sanitizes non-finite `f64` values (`NaN`/`Inf`) to `0.0` before JSON serialization.
#[inline]
pub fn finite_f64(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

/// Escapes a string slice for safe inclusion inside JSON double quotes.
pub fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Parses JSON input without recursion stack overflow (`MAX_JSON_DEPTH = 64`).
pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut p = Parser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let val = p.parse_val(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!(
            "Trailing characters after JSON root at byte {}",
            p.pos
        ));
    }
    Ok(val)
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "Expected '{}' at byte {}, found '{}'",
                expected as char, self.pos, b as char
            )),
            None => Err(format!(
                "Unexpected EOF at byte {} (expected '{}')",
                self.pos, expected as char
            )),
        }
    }

    fn parse_val(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting exceeds maximum depth (64)".into());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b't') => self.parse_literal(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number().map(JsonVal::Num),
            Some(other) => Err(format!(
                "Unexpected character '{}' at byte {}",
                other as char, self.pos
            )),
            None => Err("Unexpected end of JSON input".into()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("Invalid literal at byte {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "Truncated \\uXXXX escape".to_owned())?;
        if !slice.iter().all(u8::is_ascii_hexdigit) {
            return Err(format!(
                "Invalid hex in \\uXXXX escape at byte {}",
                self.pos
            ));
        }
        let s = std::str::from_utf8(slice).map_err(|_| "Invalid UTF-8 in \\uXXXX".to_owned())?;
        let code = u16::from_str_radix(s, 16)
            .map_err(|_| format!("Invalid hex in \\uXXXX escape at byte {}", self.pos))?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "Unterminated escape sequence".to_owned())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code)
                            && self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u")
                        {
                            let saved = self.pos;
                            self.pos += 2;
                            if let Ok(low) = self.parse_hex4()
                                && (0xDC00..=0xDFFF).contains(&low)
                            {
                                let combined = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                out.push(
                                    char::from_u32(combined).unwrap_or(char::REPLACEMENT_CHARACTER),
                                );
                                continue;
                            }
                            self.pos = saved;
                        }
                        out.push(
                            char::from_u32(u32::from(code)).unwrap_or(char::REPLACEMENT_CHARACTER),
                        );
                    }
                    other => {
                        return Err(format!(
                            "Unknown JSON escape '\\{}' at byte {}",
                            other as char, self.pos
                        ));
                    }
                }
                continue;
            }
            if b < 0x20 {
                return Err(format!("Unescaped control byte 0x{b:02x} in JSON string"));
            }
            let Some(ch) = self.input.get(self.pos..).and_then(|s| s.chars().next()) else {
                break;
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err("Unterminated JSON string".into())
    }

    fn parse_number(&mut self) -> Result<f64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("Leading zero in JSON number at byte {start}"));
                }
            }
            Some(b'1'..=b'9') => {
                while let Some(b'0'..=b'9') = self.peek() {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(format!("Expected digit in JSON number at byte {start}"));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(format!(
                    "Expected digits after decimal point at byte {start}"
                ));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(format!("Expected digits in exponent at byte {start}"));
            }
        }
        let s = self
            .input
            .get(start..self.pos)
            .ok_or_else(|| "Invalid number UTF-8".to_owned())?;
        let n = s
            .parse::<f64>()
            .map_err(|e| format!("Invalid JSON number '{s}': {e}"))?;
        if !n.is_finite() {
            return Err(format!("Non-finite JSON number '{s}' at byte {start}"));
        }
        Ok(n)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(format!("Expected ',' or ']' in array at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            let val = self.parse_val(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => {
                    return Err(format!(
                        "Expected ',' or '}}' in object at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_nested_json_and_rejects_excess_depth() {
        let raw = r#"{"ok":true,"count":42,"ratio":-1.25,"items":[null,"hi\n\"x\"\u0041"]}"#;
        let parsed = parse_json(raw).expect("valid json");
        assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(true));
        assert_eq!(parsed.get("count").and_then(JsonVal::as_u64), Some(42));
        assert_eq!(
            parsed
                .get("items")
                .and_then(JsonVal::as_arr)
                .and_then(|a| a.get(1))
                .and_then(JsonVal::as_str),
            Some("hi\n\"x\"A")
        );

        let deep = "[".repeat(MAX_JSON_DEPTH + 4) + &"]".repeat(MAX_JSON_DEPTH + 4);
        assert!(parse_json(&deep).is_err());
    }

    #[test]
    fn escapes_control_chars_and_rejects_malformed_json_inputs() {
        assert_eq!(finite_f32(f32::NAN), 0.0);
        assert_eq!(finite_f64(f64::INFINITY), 0.0);

        let raw = "a\"b\\c\x08\x0c\n\r\t\x01z";
        let esc = escape_json_string(raw);
        let reparsed = parse_json(&format!("\"{esc}\"")).expect("escaped string parses");
        assert_eq!(reparsed.as_str(), Some(raw));

        for bad in [
            "",
            "{",
            "[1,]",
            "{\"k\":}",
            "\"unterminated",
            "\"\\u12\"",
            "\"\\uZZZZ\"",
            "tru",
            "12 trailing",
        ] {
            assert!(parse_json(bad).is_err(), "expected error for {bad:?}");
        }
    }
}
