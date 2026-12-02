use crate::sha256;
use crate::util::frame_record;

pub fn extension_closure_digest(
    kind: &str,
    id: &str,
    version: &str,
    files: &[(String, String)], // path, content (raw text)
    deps: &[(String, String, String)], // name, version, integrity
) -> String {
    // sort files by path
    let mut fs: Vec<&(String,String)> = files.iter().collect();
    fs.sort_by(|a,b| a.0.cmp(&b.0));
    let mut ds: Vec<&(String,String,String)> = deps.iter().collect();
    ds.sort_by(|a,b| {
        if a.0 != b.0 { a.0.cmp(&b.0) } else { a.1.cmp(&b.1) }
    });

    let mut payload: Vec<u8> = Vec::new();
    // one record("extension", [kind, id, version])
    let parts = vec![kind.as_bytes().to_vec(), id.as_bytes().to_vec(), version.as_bytes().to_vec()];
    payload.extend_from_slice(&frame_record("extension", &parts));
    for (path, content) in fs {
        // LF-normalize content
        let norm = lf_normalize(content.as_bytes());
        let parts = vec![path.as_bytes().to_vec(), norm];
        payload.extend_from_slice(&frame_record("file", &parts));
    }
    for (name, ver, integrity) in ds {
        let parts = vec![name.as_bytes().to_vec(), ver.as_bytes().to_vec(), integrity.as_bytes().to_vec()];
        payload.extend_from_slice(&frame_record("dependency", &parts));
    }
    sha256::digest("pap.extension.closure.v1", &payload)
}

fn lf_normalize(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if i+1 < bytes.len() && bytes[i+1] == b'\n' { out.push(b'\n'); i+=2; continue; }
            out.push(b'\n'); i+=1; continue;
        }
        out.push(bytes[i]); i+=1;
    }
    out
}
