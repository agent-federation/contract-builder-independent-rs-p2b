use std::fmt;

#[derive(Clone, Debug)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

pub fn parse(s: &str) -> Result<JsonValue, String> {
    let mut p = Parser { bytes: s.as_bytes(), i: 0 };
    p.skip_ws();
    let v = p.parse_value()?;
    p.skip_ws();
    if p.i != p.bytes.len() { return Err("trailing data".into()); }
    Ok(v)
}

struct Parser<'a> { bytes: &'a [u8], i: usize }

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.bytes.len() && (self.bytes[self.i]==b' '||self.bytes[self.i]==b'\n'||self.bytes[self.i]==b'\r'||self.bytes[self.i]==b'\t') { self.i+=1; }
    }
    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        if self.i >= self.bytes.len() { return Err("unexpected eof".into()); }
        match self.bytes[self.i] {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Ok(JsonValue::Str(self.parse_string()?)),
            b't' => { if self.bytes[self.i..].starts_with(b"true") { self.i+=4; Ok(JsonValue::Bool(true)) } else { Err("bad literal".into()) } }
            b'f' => { if self.bytes[self.i..].starts_with(b"false") { self.i+=5; Ok(JsonValue::Bool(false)) } else { Err("bad literal".into()) } }
            b'n' => { if self.bytes[self.i..].starts_with(b"null") { self.i+=4; Ok(JsonValue::Null) } else { Err("bad literal".into()) } }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected char {}", self.bytes[self.i] as char)),
        }
    }
    fn parse_string(&mut self) -> Result<String, String> {
        if self.bytes[self.i] != b'"' { return Err("expected string".into()); }
        self.i+=1;
        let mut out = String::new();
        while self.i < self.bytes.len() {
            let c = self.bytes[self.i];
            if c == b'"' { self.i+=1; return Ok(out); }
            if c == b'\\' {
                self.i+=1;
                if self.i >= self.bytes.len() { return Err("bad escape".into()); }
                let e = self.bytes[self.i];
                self.i+=1;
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
                        if self.i + 4 > self.bytes.len() { return Err("bad unicode".into()); }
                        let hex = std::str::from_utf8(&self.bytes[self.i..self.i+4]).map_err(|_|"bad hex".to_string())?;
                        let cp = u32::from_str_radix(hex,16).map_err(|_|"bad hex".to_string())?;
                        self.i+=4;
                        // handle surrogate pairs
                        if (0xD800..=0xDBFF).contains(&cp) {
                            if self.i+6 <= self.bytes.len() && self.bytes[self.i]==b'\\' && self.bytes[self.i+1]==b'u' {
                                let hex2 = std::str::from_utf8(&self.bytes[self.i+2..self.i+6]).map_err(|_|"bad hex".to_string())?;
                                let cp2 = u32::from_str_radix(hex2,16).map_err(|_|"bad hex".to_string())?;
                                if (0xDC00..=0xDFFF).contains(&cp2) {
                                    self.i+=6;
                                    let scalar = 0x10000 + ((cp-0xD800)<<10) + (cp2-0xDC00);
                                    if let Some(ch)=char::from_u32(scalar) { out.push(ch); } else { return Err("bad scalar".into()); }
                                    continue;
                                }
                            }
                            return Err("lone surrogate".into());
                        }
                        if (0xDC00..=0xDFFF).contains(&cp) { return Err("lone surrogate".into()); }
                        if let Some(ch)=char::from_u32(cp) { out.push(ch); } else { return Err("bad scalar".into()); }
                    }
                    _ => return Err("bad escape".into()),
                }
            } else {
                if c < 0x20 { return Err("control char".into()); }
                // utf8 char
                let ch = self.bytes[self.i..].iter().take(4).copied();
                // decode one utf8 char
                let first = c;
                let len = if first < 0x80 {1} else if first < 0xE0 {2} else if first < 0xF0 {3} else {4};
                if self.i + len > self.bytes.len() { return Err("truncated utf8".into()); }
                let s = std::str::from_utf8(&self.bytes[self.i..self.i+len]).map_err(|_|"invalid utf8".to_string())?;
                out.push_str(s);
                self.i += len;
            }
        }
        Err("unterminated string".into())
    }
    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.i;
        if self.i < self.bytes.len() && self.bytes[self.i]==b'-' { self.i+=1; }
        if self.i >= self.bytes.len() || !self.bytes[self.i].is_ascii_digit() { return Err("bad number".into()); }
        while self.i < self.bytes.len() && self.bytes[self.i].is_ascii_digit() { self.i+=1; }
        if self.i < self.bytes.len() && self.bytes[self.i]==b'.' {
            self.i+=1;
            while self.i < self.bytes.len() && self.bytes[self.i].is_ascii_digit() { self.i+=1; }
        }
        if self.i < self.bytes.len() && (self.bytes[self.i]==b'e'||self.bytes[self.i]==b'E') {
            self.i+=1;
            if self.i < self.bytes.len() && (self.bytes[self.i]==b'+'||self.bytes[self.i]==b'-') { self.i+=1; }
            while self.i < self.bytes.len() && self.bytes[self.i].is_ascii_digit() { self.i+=1; }
        }
        let tok = std::str::from_utf8(&self.bytes[start..self.i]).map_err(|_|"bad".to_string())?.to_string();
        Ok(JsonValue::Number(tok))
    }
    fn parse_array(&mut self) -> Result<JsonValue, String> {
        if self.bytes[self.i]!=b'[' { return Err("expected array".into()); }
        self.i+=1;
        self.skip_ws();
        let mut arr=Vec::new();
        if self.i < self.bytes.len() && self.bytes[self.i]==b']' { self.i+=1; return Ok(JsonValue::Array(arr)); }
        loop {
            let v = self.parse_value()?;
            arr.push(v);
            self.skip_ws();
            if self.i < self.bytes.len() && self.bytes[self.i]==b',' { self.i+=1; continue; }
            if self.i < self.bytes.len() && self.bytes[self.i]==b']' { self.i+=1; break; }
            return Err("expected , or ]".into());
        }
        Ok(JsonValue::Array(arr))
    }
    fn parse_object(&mut self) -> Result<JsonValue, String> {
        if self.bytes[self.i]!=b'{' { return Err("expected object".into()); }
        self.i+=1;
        self.skip_ws();
        let mut obj=Vec::new();
        if self.i < self.bytes.len() && self.bytes[self.i]==b'}' { self.i+=1; return Ok(JsonValue::Object(obj)); }
        loop {
            self.skip_ws();
            if self.i >= self.bytes.len() || self.bytes[self.i]!=b'"' { return Err("expected key".into()); }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.i >= self.bytes.len() || self.bytes[self.i]!=b':' { return Err("expected :".into()); }
            self.i+=1;
            let val = self.parse_value()?;
            // duplicate check
            if obj.iter().any(|(k,_)| k==&key) { return Err("duplicate key".into()); }
            obj.push((key,val));
            self.skip_ws();
            if self.i < self.bytes.len() && self.bytes[self.i]==b',' { self.i+=1; continue; }
            if self.i < self.bytes.len() && self.bytes[self.i]==b'}' { self.i+=1; break; }
            return Err("expected , or }".into());
        }
        Ok(JsonValue::Object(obj))
    }
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self { JsonValue::Str(s)=>Some(s), _=>None }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self { JsonValue::Bool(b)=>Some(*b), _=>None }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self { JsonValue::Number(n) => n.parse().ok(), _=>None }
    }
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self { JsonValue::Object(o) => o.iter().find(|(k,_)|k==key).map(|(_,v)|v), _=>None }
    }
    pub fn as_array(&self) -> Option<&Vec<JsonValue>> { match self { JsonValue::Array(a)=>Some(a), _=>None } }
    pub fn as_object(&self) -> Option<&Vec<(String,JsonValue)>> { match self { JsonValue::Object(o)=>Some(o), _=>None } }
    pub fn is_null(&self) -> bool { matches!(self, JsonValue::Null) }
}

// JCS canonicalization of a parsed Value with validation.
pub fn canonicalize(v: &JsonValue) -> Result<String, String> {
    match v {
        JsonValue::Null => Ok("null".into()),
        JsonValue::Bool(b) => Ok(if *b {"true"} else {"false"}.into()),
        JsonValue::Number(n) => {
            // validate integer spelling and range
            if !is_valid_number_token(n) { return Err("invalid number".into()); }
            Ok(n.clone())
        }
        JsonValue::Str(s) => Ok(encode_string(s)),
        JsonValue::Array(a) => {
            let mut out = String::from("[");
            for (idx,x) in a.iter().enumerate() {
                if idx>0 { out.push(','); }
                out.push_str(&canonicalize(x)?);
            }
            out.push(']');
            Ok(out)
        }
        JsonValue::Object(o) => {
            // sort keys by UTF-16 code unit order
            let mut keys: Vec<&(String,JsonValue)> = o.iter().collect();
            keys.sort_by(|a,b| utf16_cmp(&a.0,&b.0));
            // duplicate already prevented by parser; ensure unique
            let mut out = String::from("{");
            for (idx,(k,v)) in keys.iter().enumerate() {
                if idx>0 { out.push(','); }
                out.push_str(&encode_string(k));
                out.push(':');
                out.push_str(&canonicalize(v)?);
            }
            out.push('}');
            Ok(out)
        }
    }
}

fn is_valid_number_token(n: &str) -> bool {
    // regex -?(0|[1-9][0-9]*)
    let b = n.as_bytes();
    let mut i=0;
    if i < b.len() && b[i]==b'-' { i+=1; }
    if i>=b.len() { return false; }
    if b[i]==b'0' {
        i+=1;
        if i < b.len() && b[i].is_ascii_digit() { return false; } // leading zero
    } else if b[i].is_ascii_digit() {
        while i < b.len() && b[i].is_ascii_digit() { i+=1; }
    } else {
        return false;
    }
    if i != b.len() { return false; }
    // range check
    // parse as i128
    let val: i128 = match n.parse() { Ok(v)=>v, Err(_)=>return false };
    let max = (1i128<<53) - 1;
    if val < -max || val > max { return false; }
    // reject -0
    if n == "-0" { return false; }
    true
}

fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    // compare UTF-16 code units
    let mut ai = a.encode_utf16();
    let mut bi = b.encode_utf16();
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(x), Some(y)) => {
                if x != y { return x.cmp(&y); }
            }
        }
    }
}

fn encode_string(s: &str) -> String {
    // JSON string escaping per JCS/RFC8785 (standard)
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
    out
}

pub fn stringify(v: &JsonValue) -> String {
    // compact JSON (keys sorted for objects)
    match v {
        JsonValue::Null => "null".into(),
        JsonValue::Bool(b) => if *b {"true"} else {"false"}.into(),
        JsonValue::Number(n) => n.clone(),
        JsonValue::Str(s) => encode_string(s),
        JsonValue::Array(a) => {
            let mut out=String::from("[");
            for (i,x) in a.iter().enumerate() { if i>0 {out.push(',');} out.push_str(&stringify(x)); }
            out.push(']');
            out
        }
        JsonValue::Object(o) => {
            let mut keys: Vec<&(String,JsonValue)> = o.iter().collect();
            keys.sort_by(|a,b| utf16_cmp(&a.0,&b.0));
            let mut out=String::from("{");
            for (i,(k,v)) in keys.iter().enumerate() {
                if i>0 {out.push(',');}
                out.push_str(&encode_string(k));
                out.push(':');
                out.push_str(&stringify(v));
            }
            out.push('}');
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_and_canonicalize() {
        let v = parse(r#"{"b":1,"a":[2,3]}"#).unwrap();
        let c = canonicalize(&v).unwrap();
        assert_eq!(c, r#"{"a":[2,3],"b":1}"#);
    }
    #[test]
    fn reject_float() {
        let v = parse(r#"{"n":1.0}"#).unwrap();
        assert!(canonicalize(&v).is_err());
    }
    #[test]
    fn reject_duplicate() {
        assert!(parse(r#"{"a":1,"a":2}"#).is_err());
    }
}
