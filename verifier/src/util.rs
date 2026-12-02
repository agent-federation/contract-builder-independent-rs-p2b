pub fn base64_std(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i+1] as u32) << 8) | (bytes[i+2] as u32);
        out.push(A[(n>>18) as usize] as char);
        out.push(A[((n>>12)&63) as usize] as char);
        out.push(A[((n>>6)&63) as usize] as char);
        out.push(A[(n&63) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(A[(n>>18) as usize] as char);
        out.push(A[((n>>12)&63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i+1] as u32) << 8);
        out.push(A[(n>>18) as usize] as char);
        out.push(A[((n>>12)&63) as usize] as char);
        out.push(A[((n>>6)&63) as usize] as char);
        out.push('=');
    }
    out
}

pub fn frame_record(tag: &str, parts: &[Vec<u8>]) -> Vec<u8> {
    // record := u32be tagLength, tag, u32be partCount, parts...
    let mut out = Vec::new();
    out.extend_from_slice(&(tag.len() as u32).to_be_bytes());
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(&(parts.len() as u32).to_be_bytes());
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

pub fn now_rfc3339(s: &str) -> Option<i64> {
    // parse very limited RFC3339 to epoch seconds; enough for freshness
    // format YYYY-MM-DDTHH:MM:SSZ
    if s.len() < 20 { return None; }
    let b = s.as_bytes();
    if b[4]!=b'-' || b[7]!=b'-' || b[10]!=b'T' || b[13]!=b':' || b[16]!=b':' { return None; }
    // last char Z or offset; handle Z only
    if !s.ends_with('Z') { return None; }
    let y: i64 = s[0..4].parse().ok()?;
    let mo: i64 = s[5..7].parse().ok()?;
    let d: i64 = s[8..10].parse().ok()?;
    let h: i64 = s[11..13].parse().ok()?;
    let mi: i64 = s[14..16].parse().ok()?;
    let se: i64 = s[17..19].parse().ok()?;
    // days from civil
    let days = days_from_civil(y, mo, d);
    Some(days*86400 + h*3600 + mi*60 + se)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y-399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2)/5 + d-1;
    let doe = yoe * 365 + yoe/4 - yoe/100 + doy;
    era * 146097 + doe - 719468
}

pub fn safe_rel_path(p: &str) -> bool {
    if p.is_empty() { return false; }
    if p.starts_with('/') { return false; }
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." { return false; }
        if seg.contains('\\') { return false; }
    }
    true
}
