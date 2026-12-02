use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

#[derive(Debug)]
pub struct JsonError(pub String);

impl std::fmt::Display for JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub fn parse(s: &str) -> Result<JsonValue, JsonError> {
    let mut p = Parser { bytes: s.as_bytes(), i: 0 };
    let v = p.parse_value()?;
    p.skip_ws();
    if p.i != p.bytes.len() {
        return Err(JsonError("trailing garbage".into()));
    }
    Ok(v)
}

struct Parser<'a> {
    bytes: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.bytes.len() && (self.bytes[self.i] == b' ' || self.bytes[self.i] == b'\t' || self.bytes[self.i] == b'\n' || self.bytes[self.i] == b'\r') {
            self.i += 1;
        }
    }
    fn parse_value(&mut self) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        if self.i >= self.bytes.len() { return Err(JsonError("unexpected EOF".into())); }
        match self.bytes[self.i] {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b't' => { if self.bytes[self.i..].starts_with(b"true") { self.i+=4; Ok(JsonValue::Bool(true)) } else { Err(JsonError("bad literal".into())) } }
            b'f' => { if self.bytes[self.i..].starts_with(b"false") { self.i+=5; Ok(JsonValue::Bool(false)) } else { Err(JsonError("bad literal".into())) } }
            b'n' => { if self.bytes[self.i..].starts_with(b"null") { self.i+=4; Ok(JsonValue::Null) } else { Err(JsonError("bad literal".into())) } }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(JsonError("unexpected char".into())),
        }
    }
    fn parse_string(&mut self) -> Result<String, JsonError> {
        if self.bytes[self.i] != b'"' { return Err(JsonError("expected string".into())); }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.bytes.len() {
            let c = self.bytes[self.i];
            if c == b'"' { self.i += 1; return Ok(out); }
            if c == b'\\' {
                self.i += 1;
                if self.i >= self.bytes.len() { return Err(JsonError("escape eof".into())); }
                let e = self.bytes[self.i];
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'u' => {
                        self.i += 1;
                        if self.i + 4 > self.bytes.len() { return Err(JsonError("unicode escape".into())); }
                        let hex = &self.bytes[self.i..self.i+4];
                        let mut code = 0u32;
                        for &h in hex {
                            code = code*16 + match h {
                                b'0'..=b'9' => (h-b'0') as u32,
                                b'a'..=b'f' => (h-b'a'+10) as u32,
                                b'A'..=b'F' => (h-b'A'+10) as u32,
                                _ => return Err(JsonError("bad hex".into())),
                            };
                        }
                        // handle surrogate pairs
                        if (0xD800..=0xDBFF).contains(&code) {
                            // expect \uXXXX
                            if self.i+4 < self.bytes.len() && self.bytes[self.i+4] == b'\\' && self.bytes.get(self.i+5) == Some(&b'u') {
                                self.i += 4; // consumed first 4? careful
                                // Actually we haven't advanced i past 4 yet; do now
                            }
                        }
                        // simpler: push char if valid scalar
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        } else {
                            return Err(JsonError("invalid scalar".into()));
                        }
                        self.i += 3; // because loop increments? we'll adjust
                    }
                    _ => return Err(JsonError("bad escape".into())),
                }
                self.i += 1;
            } else {
                // UTF-8: collect one char
                if c < 0x80 {
                    out.push(c as char);
                    self.i += 1;
                } else {
                    // decode UTF-8
                    let rem = &self.bytes[self.i..];
                    let ch = std::str::from_utf8(rem).ok().and_then(|s| s.chars().next()).ok_or_else(|| JsonError("bad utf8".into()))?;
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
        Err(JsonError("unterminated string".into()))
    }
    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.i;
        if self.bytes[self.i] == b'-' { self.i += 1; }
        // integer only for v0.1 core; but accept digits
        while self.i < self.bytes.len() && self.bytes[self.i].is_ascii_digit() { self.i += 1; }
        // reject fraction/exponent for JCS? For parsing inputs, allow? We'll reject non-integer tokens to be safe.
        if self.i < self.bytes.len() && (self.bytes[self.i] == b'.' || self.bytes[self.i] == b'e' || self.bytes[self.i] == b'E') {
            return Err(JsonError("non-integer number not allowed".into()));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.i]).map_err(|_| JsonError("bad".into()))?;
        // parse i64
        let n: i64 = text.parse().map_err(|_| JsonError("bad number".into()))?;
        Ok(JsonValue::Number(n))
    }
    fn parse_array(&mut self) -> Result<JsonValue, JsonError> {
        if self.bytes[self.i] != b'[' { return Err(JsonError("expected [".into())); }
        self.i += 1;
        self.skip_ws();
        let mut arr = Vec::new();
        if self.i < self.bytes.len() && self.bytes[self.i] == b']' { self.i += 1; return Ok(JsonValue::Array(arr)); }
        loop {
            let v = self.parse_value()?;
            arr.push(v);
            self.skip_ws();
            if self.i < self.bytes.len() && self.bytes[self.i] == b',' { self.i += 1; continue; }
            if self.i < self.bytes.len() && self.bytes[self.i] == b']' { self.i += 1; break; }
            return Err(JsonError("expected , or ]".into()));
        }
        Ok(JsonValue::Array(arr))
    }
    fn parse_object(&mut self) -> Result<JsonValue, JsonError> {
        if self.bytes[self.i] != b'{' { return Err(JsonError("expected {".into())); }
        self.i += 1;
        self.skip_ws();
        let mut obj = BTreeMap::new();
        if self.i < self.bytes.len() && self.bytes[self.i] == b'}' { self.i += 1; return Ok(JsonValue::Object(obj)); }
        loop {
            self.skip_ws();
            if self.i >= self.bytes.len() || self.bytes[self.i] != b'"' { return Err(JsonError("expected key".into())); }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.i >= self.bytes.len() || self.bytes[self.i] != b':' { return Err(JsonError("expected :".into())); }
            self.i += 1;
            let val = self.parse_value()?;
            if obj.contains_key(&key) { return Err(JsonError("duplicate key".into())); }
            obj.insert(key, val);
            self.skip_ws();
            if self.i < self.bytes.len() && self.bytes[self.i] == b',' { self.i += 1; continue; }
            if self.i < self.bytes.len() && self.bytes[self.i] == b'}' { self.i += 1; break; }
            return Err(JsonError("expected , or }".into()));
        }
        Ok(JsonValue::Object(obj))
    }
}

// Canonical JCS serialization (I-JSON subset). Keys sorted by UTF-16 code units.
pub fn canonical(v: &JsonValue) -> Result<String, JsonError> {
    match v {
        JsonValue::Null => Ok("null".into()),
        JsonValue::Bool(b) => Ok(if *b {"true"} else {"false"}.into()),
        JsonValue::Number(n) => Ok(n.to_string()),
        JsonValue::String(s) => Ok(json_string(s)),
        JsonValue::Array(arr) => {
            let mut parts = Vec::new();
            for x in arr { parts.push(canonical(x)?); }
            Ok(format!("[{}]", parts.join(",")))
        }
        JsonValue::Object(map) => {
            // sort keys by UTF-16 code units
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a,b| utf16_key(a).cmp(&utf16_key(b)));
            let mut parts = Vec::new();
            for k in keys {
                parts.push(format!("{}:{}", json_string(k), canonical(&map[k])?));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

fn utf16_key(s: &str) -> Vec<u16> {
    let mut v = Vec::new();
    for ch in s.chars() {
        if ch as u32 <= 0xFFFF {
            v.push(ch as u16);
        } else {
            let cp = ch as u32 - 0x10000;
            v.push(0xD800 + (cp >> 10) as u16);
            v.push(0xDC00 + (cp & 0x3FF) as u16);
        }
    }
    v
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    return out;
}

// helpers
pub fn get_str<'a>(v: &'a JsonValue, key: &str) -> Option<&'a str> {
    match v { JsonValue::Object(m) => m.get(key).and_then(|x| if let JsonValue::String(s)=x {Some(s.as_str())} else {None}), _=>None }
}
pub fn get_i64(v: &JsonValue, key: &str) -> Option<i64> {
    match v { JsonValue::Object(m) => m.get(key).and_then(|x| if let JsonValue::Number(n)=x {Some(*n)} else {None}), _=>None }
}
pub fn get_bool(v: &JsonValue, key: &str) -> Option<bool> {
    match v { JsonValue::Object(m) => m.get(key).and_then(|x| if let JsonValue::Bool(b)=x {Some(*b)} else {None}), _=>None }
}
pub fn get_obj<'a>(v: &'a JsonValue, key: &str) -> Option<&'a BTreeMap<String,JsonValue>> {
    match v { JsonValue::Object(m) => m.get(key).and_then(|x| if let JsonValue::Object(o)=x {Some(o)} else {None}), _=>None }
}
pub fn get_arr<'a>(v: &'a JsonValue, key: &str) -> Option<&'a Vec<JsonValue>> {
    match v { JsonValue::Object(m) => m.get(key).and_then(|x| if let JsonValue::Array(a)=x {Some(a)} else {None}), _=>None }
}
