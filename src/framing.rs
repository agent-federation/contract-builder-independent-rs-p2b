pub fn encode_record(tag: &str, parts: &[&[u8]]) -> Vec<u8> {
    let tag_bytes = tag.as_bytes();
    let mut out = Vec::new();
    // u32be tagLength
    out.extend_from_slice(&(tag_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(tag_bytes);
    out.extend_from_slice(&(parts.len() as u32).to_be_bytes());
    for part in parts {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}
