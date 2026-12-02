mod json;
mod sha256;
mod util;
mod closure;

use json::JsonValue;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const VERIFIER_ID: &str = "pap.verifier.rs-p2b";
const VERIFIER_VERSION: &str = "0.1.0";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 2 && args[1] == "--version" {
        println!("{} {}", VERIFIER_ID, VERIFIER_VERSION);
        return;
    }
    if args.len() >= 2 && args[1] == "--print-identity" {
        let (impl_digest, checker_identity) = checker_identity_values();
        println!("implementationDigest={}", impl_digest);
        println!("checkerIdentity={}", checker_identity);
        return;
    }
    if args.len() < 2 || args[1] != "verify" {
        eprintln!("usage: pap verify <dir> [--trust-policy <file>] [--format json] [--now <ts>]");
        std::process::exit(64);
    }
    let mut dir = PathBuf::from(".");
    let mut i = 2;
    if i < args.len() && !args[i].starts_with("--") {
        dir = PathBuf::from(&args[i]);
        i += 1;
    }
    let mut trust_policy: Option<PathBuf> = None;
    let mut format_json = false;
    let mut now = String::from("2026-11-02T00:00:00Z");
    while i < args.len() {
        match args[i].as_str() {
            "--trust-policy" => { i+=1; trust_policy = Some(PathBuf::from(&args[i])); i+=1; }
            "--format" => { i+=1; if args[i]=="json" { format_json=true;} i+=1; }
            "--now" => { i+=1; now = args[i].clone(); i+=1; }
            _ => { i+=1; }
        }
    }
    let code = run_verify(&dir, trust_policy.as_deref(), format_json, &now);
    std::process::exit(code);
}

// ---- checker identity ----

fn checker_files() -> Vec<(String,String)> {
    vec![
        ("src/main.rs".into(), include_str!("main.rs").to_string()),
        ("src/json.rs".into(), include_str!("json.rs").to_string()),
        ("src/sha256.rs".into(), include_str!("sha256.rs").to_string()),
        ("src/util.rs".into(), include_str!("util.rs").to_string()),
        ("src/closure.rs".into(), include_str!("closure.rs").to_string()),
        ("Cargo.toml".into(), include_str!("../Cargo.toml").to_string()),
    ]
}

fn checker_deps() -> Vec<(String,String,String)> {
    vec![]
}

fn checker_identity_values() -> (String,String) {
    let files = checker_files();
    let deps = checker_deps();
    let impl_digest = closure::extension_closure_digest("checker", VERIFIER_ID, VERIFIER_VERSION, &files, &deps);
    let idobj = {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(VERIFIER_ID.into()));
        m.insert("version".into(), JsonValue::String(VERIFIER_VERSION.into()));
        m.insert("implementationDigest".into(), JsonValue::String(impl_digest.clone()));
        JsonValue::Object(m)
    };
    let canon = json::canonical(&idobj).unwrap();
    let checker_identity = sha256::digest("pap.checker.identity.v1", canon.as_bytes());
    (impl_digest, checker_identity)
}

// ---- helpers ----

fn read_bytes(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| e.to_string())
}

fn jcs_manifest(v: &JsonValue) -> Result<String, String> {
    json::canonical(v).map_err(|e| e.to_string())
}

fn hexdigest(domain: &str, bytes: &[u8]) -> String {
    sha256::digest(domain, bytes)
}

fn lf_normalize(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push(b'\n');
            if i + 1 < bytes.len() && bytes[i+1] == b'\n' { i += 2; } else { i += 1; }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn normalize_input_bytes(bytes: &[u8], mode: &str) -> Vec<u8> {
    if mode == "none" { return bytes.to_vec(); }
    // lf mode
    if bytes.contains(&0) { return bytes.to_vec(); }
    match std::str::from_utf8(bytes) {
        Ok(s) => {
            let mut out = String::new();
            let chars: Vec<char> = s.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                if chars[i] == '\r' {
                    out.push('\n');
                    if i+1 < chars.len() && chars[i+1] == '\n' { i += 2; } else { i += 1; }
                    continue;
                }
                out.push(chars[i]);
                i += 1;
            }
            out.into_bytes()
        }
        Err(_) => bytes.to_vec(),
    }
}

fn input_file_digest(path: &str, normalized: &[u8]) -> String {
    let parts = vec![path.as_bytes().to_vec(), normalized.to_vec()];
    let record = util::frame_record("input", &parts);
    sha256::digest("pap.input.file.v1", &record)
}

// ---- run_verify ----

fn run_verify(dir: &Path, policy_path: Option<&Path>, _format_json: bool, now: &str) -> i32 {
    let (impl_digest, checker_identity) = checker_identity_values();

    // paths
    let manifest_path = dir.join("assurance-package.json");
    let manifest_bytes = match fs::read(&manifest_path) {
        Ok(b) => b,
        Err(_) => {
            // cannot read manifest -> FAIL report minimal
            let report = minimal_fail_report(dir, policy_path, now, &impl_digest, &checker_identity, "pap.package.io");
            print_report(&report);
            return 1;
        }
    };

    // parse manifest json
    let manifest_text = String::from_utf8_lossy(&manifest_bytes);
    let manifest_val = match json::parse(&manifest_text) {
        Ok(v) => v,
        Err(_) => {
            let report = minimal_fail_report(dir, policy_path, now, &impl_digest, &checker_identity, "pap.package.io");
            print_report(&report);
            return 1;
        }
    };

    // package identity
    let package_identity = match jcs_manifest(&manifest_val) {
        Ok(canon) => sha256::digest("pap.package.v1", canon.as_bytes()),
        Err(_) => String::new(),
    };

    // papVersion
    let pap_version = json::get_str(&manifest_val, "papVersion").map(|s| s.to_string());

    // policy
    let (policy_id, policy_digest, policy_state, policy_json, required_checks_policy, required_dims_policy) = load_policy(policy_path, now);

    // read manifest fields
    let artifacts = json::get_arr(&manifest_val, "artifacts").cloned().unwrap_or_default();
    let inputs = json::get_arr(&manifest_val, "inputs").cloned().unwrap_or_default();
    let sources = json::get_arr(&manifest_val, "sources").cloned().unwrap_or_default();
    let claims_obj = json::get_obj(&manifest_val, "claims").cloned();
    let check_specs = json::get_arr(&manifest_val, "checkSpecs").cloned().unwrap_or_default();
    let profile = json::get_obj(&manifest_val, "profile").cloned();
    let build = json::get_obj(&manifest_val, "build").cloned();
    let normalized_input_digest_declared = build.as_ref().and_then(|b| { let o = JsonValue::Object(b.clone()); json::get_str(&o, "normalizedInputDigest").map(|s| s.to_string()) });

    // extension closure digest from profile
    let extension_closure_digest = profile.as_ref().and_then(|p| {
        // closureDigest field?
        // profile has no closureDigest in fixtures; check
        if let Some(JsonValue::String(s)) = p.get("closureDigest") { Some(s.clone()) } else { None }
    });

    // required checks union
    let mut required_checks: Vec<String> = Vec::new();
    // declared check specs
    let mut declared_checks: Vec<(String,String,bool)> = Vec::new(); // id, version, required
    for cs in &check_specs {
        if let JsonValue::Object(m) = cs {
            let id = m.get("id").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let version = m.get("version").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let required = m.get("required").and_then(|x| if let JsonValue::Bool(b)=x {Some(*b)} else {None}).unwrap_or(true);
            declared_checks.push((id.clone(), version, required));
            if required && !required_checks.contains(&id) { required_checks.push(id); }
        }
    }
    for rc in &required_checks_policy {
        if !required_checks.contains(rc) { required_checks.push(rc.clone()); }
    }

    // policy required dimensions
    let mut required_dims: Vec<String> = required_dims_policy.clone();
    // implied dimensions
    for rc in &required_checks {
        let implied: Vec<&str> = match rc.as_str() {
            "pap.check.digest-integrity/1" => vec!["integrity","checks"],
            "pap.check.source-quote/1" => vec!["sources","checks"],
            "pap.check.relation-consistency/1" => vec!["checks"],
            _ => vec!["checks"],
        };
        for d in implied {
            if !required_dims.contains(&d.to_string()) { required_dims.push(d.to_string()); }
        }
    }
    // sort required_dims by Appendix B order
    let order = ["integrity","integrity.package","integrity.artifacts","sources","sources.integrity","sources.availability","signature","signature.validity","trust","trust.signerIdentity","trust.policyDecision","trust.checkerRecognition","trust.profileRecognition","checks","humanReview"];
    required_dims.sort_by_key(|d| order.iter().position(|&x| x==d).unwrap_or(999));

    // Read declared files, compute identities
    // artifacts
    let mut artifact_ids: Vec<String> = Vec::new();
    let mut artifact_declared_digests: Vec<String> = Vec::new();
    let mut artifact_computed_digests: Vec<Option<String>> = Vec::new();
    let mut artifact_bytes_ok = true;
    let mut artifact_digest_ok = true;
    for a in &artifacts {
        if let JsonValue::Object(m) = a {
            let id = m.get("id").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let path = m.get("path").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let bytes_decl = m.get("bytes").and_then(|x| if let JsonValue::Number(n)=x {Some(*n)} else {None}).unwrap_or(0);
            let digest_decl = m.get("digest").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            artifact_ids.push(id);
            artifact_declared_digests.push(digest_decl.clone());
            // read file
            if !util::safe_rel_path(&path) { artifact_bytes_ok=false; artifact_computed_digests.push(None); continue; }
            let full = dir.join(&path);
            match fs::read(&full) {
                Ok(b) => {
                    let computed = hexdigest("pap.artifact.v1", &b);
                    if b.len() as i64 != bytes_decl { artifact_bytes_ok = false; }
                    if computed != digest_decl { artifact_digest_ok = false; }
                    artifact_computed_digests.push(Some(computed));
                }
                Err(_) => {
                    artifact_bytes_ok = false;
                    artifact_digest_ok = false;
                    artifact_computed_digests.push(None);
                }
            }
        }
    }
    let integrity_artifacts = if artifacts.is_empty() {
        "NOT_EVALUATED"
    } else if !artifact_bytes_ok || !artifact_digest_ok {
        "FAIL"
    } else {
        "PASS"
    };
    // if manifest failed? no.

    // sources
    let mut source_ids: Vec<String> = Vec::new();
    let mut source_declared: Vec<String> = Vec::new();
    let mut source_computed: Vec<Option<String>> = Vec::new();
    let mut source_digest_ok = true;
    let mut source_missing_snapshot = false;
    for s in &sources {
        if let JsonValue::Object(m) = s {
            let id = m.get("id").and_then(|x| if let JsonValue::String(v)=x {Some(v.clone())} else {None}).unwrap_or_default();
            let path_opt = m.get("path").and_then(|x| if let JsonValue::String(v)=x {Some(v.clone())} else {None});
            let digest_decl = m.get("digest").and_then(|x| if let JsonValue::String(v)=x {Some(v.clone())} else {None}).unwrap_or_default();
            source_ids.push(id);
            source_declared.push(digest_decl.clone());
            if let Some(path) = path_opt {
                if !util::safe_rel_path(&path) { source_digest_ok=false; source_computed.push(None); continue; }
                let full = dir.join(&path);
                match fs::read(&full) {
                    Ok(b) => {
                        let computed = hexdigest("pap.source.raw.v1", &b);
                        if computed != digest_decl { source_digest_ok = false; }
                        source_computed.push(Some(computed));
                    }
                    Err(_) => { source_digest_ok=false; source_computed.push(None); }
                }
            } else {
                source_missing_snapshot = true;
                source_computed.push(None);
            }
        }
    }
    let sources_integrity = if sources.is_empty() {
        "NOT_EVALUATED"
    } else if !source_digest_ok {
        "FAIL"
    } else if source_missing_snapshot {
        "UNAVAILABLE"
    } else {
        "PASS"
    };
    // sources availability
    let source_dependent_required = required_checks.iter().any(|c| c=="pap.check.source-quote/1");
    let sources_availability = if !source_dependent_required {
        "NOT_APPLICABLE"
    } else if source_missing_snapshot {
        "UNAVAILABLE"
    } else {
        "PASS"
    };

    // inputs
    let mut input_ids: Vec<String> = Vec::new();
    let mut input_declared: Vec<String> = Vec::new();
    let mut input_computed: Vec<Option<String>> = Vec::new();
    let mut input_digest_ok = true;
    let mut normalized_records: Vec<(String,Vec<u8>)> = Vec::new();
    for inp in &inputs {
        if let JsonValue::Object(m) = inp {
            let id = m.get("id").and_then(|x| if let JsonValue::String(v)=x {Some(v.clone())} else {None}).unwrap_or_default();
            let path = m.get("path").and_then(|x| if let JsonValue::String(v)=x {Some(v.clone())} else {None}).unwrap_or_default();
            let digest_decl = m.get("digest").and_then(|x| if let JsonValue::String(v)=x {Some(v.clone())} else {None}).unwrap_or_default();
            let norm = m.get("normalization").and_then(|x| if let JsonValue::String(v)=x {Some(v.clone())} else {None}).unwrap_or_else(|| "none".into());
            input_ids.push(id);
            input_declared.push(digest_decl.clone());
            if !util::safe_rel_path(&path) { input_digest_ok=false; input_computed.push(None); continue; }
            let full = dir.join(&path);
            match fs::read(&full) {
                Ok(b) => {
                    let normalized = normalize_input_bytes(&b, &norm);
                    let computed = input_file_digest(&path, &normalized);
                    if computed != digest_decl { input_digest_ok = false; }
                    input_computed.push(Some(computed));
                    normalized_records.push((path.clone(), normalized));
                }
                Err(_) => { input_digest_ok=false; input_computed.push(None); }
            }
        }
    }
    // normalized input digest set
    let normalized_input_digest = if inputs.is_empty() {
        None
    } else {
        // sort by path
        normalized_records.sort_by(|a,b| a.0.cmp(&b.0));
        let mut payload = Vec::new();
        for (path, nb) in &normalized_records {
            let parts = vec![path.as_bytes().to_vec(), nb.clone()];
            let rec = util::frame_record("input", &parts);
            payload.extend_from_slice(&rec);
        }
        Some(sha256::digest("pap.input.set.v1", &payload))
    };
    // compare with declared
    let mut input_set_mismatch = false;
    if let Some(decl) = &normalized_input_digest_declared {
        if let Some(comp) = &normalized_input_digest {
            if decl != comp { input_set_mismatch = true; }
        }
    }

    // claims processing
    // map kind -> (path, digest)
    let mut claim_entries: Vec<(String,String,String)> = Vec::new(); // kind, path, digest
    if let Some(co) = &claims_obj {
        for (k,v) in co {
            if let JsonValue::Object(m) = v {
                let path = m.get("path").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
                let digest = m.get("digest").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
                claim_entries.push((k.clone(), path, digest));
            }
        }
    }
    // read claim bytes
    let mut claim_digest_ok = true;
    let mut claim_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (kind, path, digest_decl) in &claim_entries {
        if !util::safe_rel_path(path) { claim_digest_ok=false; continue; }
        let full = dir.join(path);
        match fs::read(&full) {
            Ok(b) => {
                let computed = hexdigest("pap.claims.v1", &b);
                if computed != *digest_decl { claim_digest_ok = false; }
                claim_bytes.insert(kind.clone(), b);
            }
            Err(_) => { claim_digest_ok = false; }
        }
    }
    // claim cross-field invariants
    let mut claim_invalid = false;
    // F-D / repair 3: duplicate provenance bindings are a CHECK failure, not a package
    // cross-field violation. RFC Appendix D.1: "The verifier checks unique binding ids
    // and unique (entityId, sourceId, range) tuples; duplicates make the check FAIL
    // (pap.claim.binding-duplicate)"; Appendix J.3 binds that code to a check.
    // A sourceId that names no declared source stays a package claim-invalid: that is
    // the separate rule in Appendix D.1 / RFC 8.5 step 1.
    let mut provenance_duplicate_count: usize = 0;
    // provenance
    if let Some(b) = claim_bytes.get("provenance") {
        if let Ok(v) = json::parse(&String::from_utf8_lossy(b)) {
            let mut ids = std::collections::HashSet::new();
            let mut tuples = std::collections::HashSet::new();
            if let Some(bs) = json::get_arr(&v, "bindings") {
                for bind in bs {
                    if let JsonValue::Object(m) = bind {
                        let id = m.get("id").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None});
                        if let Some(id) = id {
                            if !ids.insert(id) { provenance_duplicate_count += 1; }
                        }
                        // The tuple rule: (entityId, sourceId, range). Two bindings that
                        // share a locator but name different entities are NOT duplicates.
                        let ent = m.get("entityId").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
                        let sid = m.get("sourceId").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
                        let loc = m.get("locator").and_then(|x| if let JsonValue::Object(o)=x {Some(o)} else {None});
                        let st = loc.and_then(|o| o.get("start")).and_then(|x| if let JsonValue::Number(n)=x {Some(*n)} else {None}).unwrap_or(0);
                        let en = loc.and_then(|o| o.get("end")).and_then(|x| if let JsonValue::Number(n)=x {Some(*n)} else {None}).unwrap_or(0);
                        let key = format!("{}\u{1f}{}\u{1f}{}\u{1f}{}", ent, sid, st, en);
                        if !tuples.insert(key) { provenance_duplicate_count += 1; }
                        if let Some(sid) = m.get("sourceId").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}) {
                            if !source_ids.contains(&sid) { claim_invalid = true; }
                        }
                    }
                }
            }
        }
    }
    // relations
    if let Some(b) = claim_bytes.get("relations") {
        if let Ok(v) = json::parse(&String::from_utf8_lossy(b)) {
            let mut ids = std::collections::HashSet::new();
            if let Some(es) = json::get_arr(&v, "entities") {
                for e in es {
                    if let JsonValue::Object(m) = e {
                        if let Some(JsonValue::String(id)) = m.get("id") {
                            if !ids.insert(id.clone()) { claim_invalid = true; }
                        }
                    }
                }
            }
            let mut rids = std::collections::HashSet::new();
            if let Some(rs) = json::get_arr(&v, "relations") {
                for r in rs {
                    if let JsonValue::Object(m) = r {
                        if let Some(JsonValue::String(name)) = m.get("name") {
                            if !rids.insert(name.clone()) { claim_invalid = true; }
                        }
                    }
                }
            }
        }
    }
    // producer-report checkVersion mismatch
    if let Some(b) = claim_bytes.get("producerReport") {
        if let Ok(v) = json::parse(&String::from_utf8_lossy(b)) {
            // maybe checks array
            if let Some(arr) = json::get_arr(&v, "checks") {
                for c in arr {
                    if let JsonValue::Object(m) = c {
                        let cid = m.get("checkId").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None});
                        let cver = m.get("checkVersion").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None});
                        if let (Some(id), Some(ver)) = (cid, cver) {
                            // version should equal suffix
                            if let Some(suffix) = id.rsplit('/').next() {
                                // suffix like 1; id has /1
                            }
                            // extract version from id suffix after /
                            if let Some(vsuffix) = id.split('/').last() {
                                if vsuffix != ver { claim_invalid = true; }
                            }
                        }
                    }
                }
            }
        }
    }
    // reviews duplicate approval ids
    if let Some(b) = claim_bytes.get("reviews") {
        if let Ok(v) = json::parse(&String::from_utf8_lossy(b)) {
            let mut ids = std::collections::HashSet::new();
            // approvals maybe array under approvals or reviews
            for key in ["approvals","reviews"] {
                if let Some(arr) = json::get_arr(&v, key) {
                    for a in arr {
                        if let JsonValue::Object(m) = a {
                            if let Some(JsonValue::String(id)) = m.get("id") {
                                if !ids.insert(id.clone()) { claim_invalid = true; }
                            }
                        }
                    }
                }
            }
        }
    }

    // integrity.package
    let mut integrity_package = "PASS";
    if !claim_digest_ok || !input_digest_ok || input_set_mismatch || claim_invalid {
        integrity_package = "FAIL";
    }
    // also if artifact? no, artifact separate. source? separate.
    // if manifest schema invalid? skip.

    // package integrity FAIL if missing declared file? We didn't track; but claim/input digest mismatch covers. For missing declared file, set false.
    // We'll add basic: if any artifact/source/input/claim declared file missing -> integrity? artifact missing -> integrity.artifacts FAIL not package. input missing -> package? We set input_digest_ok false -> package FAIL. claim missing -> package FAIL. source missing -> sources integrity. Good.

    // Now checks
    // source bytes map
    let mut source_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for s in &sources {
        if let JsonValue::Object(m) = s {
            let id = m.get("id").and_then(|x| if let JsonValue::String(v)=x {Some(v.clone())} else {None}).unwrap_or_default();
            if let Some(path) = m.get("path").and_then(|x| if let JsonValue::String(v)=x {Some(v.clone())} else {None}) {
                if util::safe_rel_path(&path) {
                    if let Ok(b) = fs::read(dir.join(&path)) { source_bytes.insert(id, b); }
                }
            }
        }
    }

    // provenance claim parse
    let provenance_claim: Option<JsonValue> = claim_bytes.get("provenance").and_then(|b| {
        let t = String::from_utf8_lossy(b);
        json::parse(&t).ok()
    });
    let relations_claim: Option<JsonValue> = claim_bytes.get("relations").and_then(|b| {
        let t = String::from_utf8_lossy(b);
        json::parse(&t).ok()
    });

    let claim_keys: Vec<String> = claim_entries.iter().map(|(k,_,_)| k.clone()).collect();
    let claim_declared_digests: Vec<String> = claim_entries.iter().map(|(_,_,d)| d.clone()).collect();
    let claim_computed_digests: Vec<Option<String>> = claim_entries.iter().map(|(k,_,_)| claim_bytes.get(k).map(|b| hexdigest("pap.claims.v1", b))).collect();

    // digest-integrity check
    let check_di = evaluate_digest_integrity(
        &package_identity,
        &artifact_ids, &artifact_declared_digests, &artifact_computed_digests,
        &source_ids, &source_declared, &source_computed,
        &input_ids, &input_declared, &input_computed,
        &claim_keys, &claim_declared_digests, &claim_computed_digests,
        &impl_digest, &checker_identity,
    );

    // source-quote check
    let check_sq = evaluate_source_quote(
        &package_identity,
        &sources, &source_ids, &source_declared, &source_computed,
        &source_bytes,
        &provenance_claim, &claim_entries,
        &impl_digest, &checker_identity,
        source_dependent_required,
        provenance_duplicate_count,
    );

    // relation-consistency check
    let check_rc = evaluate_relation_consistency(
        &package_identity,
        &relations_claim, &claim_entries,
        &impl_digest, &checker_identity,
    );

    // map check id -> record
    let mut records: Vec<JsonValue> = Vec::new();
    let mut check_outcomes: BTreeMap<String, String> = BTreeMap::new();
    // declared checks order
    let check_impls: BTreeMap<&str, JsonValue> = [
        ("pap.check.digest-integrity/1", check_di.clone()),
        ("pap.check.source-quote/1", check_sq.clone()),
        ("pap.check.relation-consistency/1", check_rc.clone()),
    ].iter().cloned().collect();

    // dimensions.checks.results
    let mut check_results: Vec<JsonValue> = Vec::new();
    for (id, version, required) in &declared_checks {
        let outcome = if let Some(rec) = check_impls.get(id.as_str()) {
            // extract outcome
            if let JsonValue::Object(m) = rec {
                m.get("outcome").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_else(|| "NOT_EVALUATED".into())
            } else { "NOT_EVALUATED".into() }
        } else {
            "UNSUPPORTED".into()
        };
        check_outcomes.insert(id.clone(), outcome.clone());
        let mut r = BTreeMap::new();
        r.insert("checkId".into(), JsonValue::String(id.clone()));
        r.insert("outcome".into(), JsonValue::String(outcome.clone()));
        r.insert("required".into(), JsonValue::Bool(*required));
        check_results.push(JsonValue::Object(r));
        // append record if evaluated/attempted? RFC: record for every check evaluated or attempted against computable package identity, including NOT_EVALUATED. UNSUPPORTED has no record.
        if outcome != "UNSUPPORTED" {
            if let Some(rec) = check_impls.get(id.as_str()) {
                records.push(rec.clone());
            }
        }
    }
    // policy-only required checks appended by checkId
    let mut policy_only: Vec<String> = required_checks_policy.iter().filter(|rc| !declared_checks.iter().any(|d| &d.0 == *rc)).cloned().collect();
    policy_only.sort();
    for id in &policy_only {
        let outcome = "UNSUPPORTED".to_string(); // unknown required check by default
        check_outcomes.insert(id.clone(), outcome.clone());
        let mut r = BTreeMap::new();
        r.insert("checkId".into(), JsonValue::String(id.clone()));
        r.insert("outcome".into(), JsonValue::String(outcome));
        r.insert("required".into(), JsonValue::Bool(true));
        check_results.push(JsonValue::Object(r));
    }

    // required_checks list already union sorted? RFC follows checkSpecs order for declared + policy-only appended by checkId. We built required_checks as declared required then policy; okay. But need ensure order: declared required in checkSpecs order, then policy-only. Our required_checks initial declared required in order, then policy-only appended. Good.

    // coverage counters over required set
    let mut checks_passed=0; let mut checks_failed=0; let mut checks_unsupported=0; let mut checks_not_eval=0;
    for rc in &required_checks {
        let outcome = check_outcomes.get(rc).cloned().unwrap_or_else(|| "NOT_EVALUATED".into());
        match outcome.as_str() {
            "PASS" => checks_passed+=1,
            "FAIL" => checks_failed+=1,
            "UNSUPPORTED" => checks_unsupported+=1,
            "NOT_EVALUATED" => checks_not_eval+=1,
            _ => {}
        }
    }
    let checks_evaluated = checks_passed + checks_failed;

    // dimensions evaluated count
    // requiredDimensions entries decided?
    // We'll compute dimensionsEvaluated simply as count of required dims whose status decided.
    // Need map dimension -> status
    // integrity.package decided if PASS/FAIL (yes); NOT_EVALUATED not.
    // sources.integrity decided if PASS/FAIL/UNAVAILABLE? RFC: UNAVAILABLE is not decided? "NOT_EVALUATED, UNKNOWN, UNAVAILABLE, INCOMPLETE, UNSUPPORTED are not decided; STALE, UNTRUSTED, INVALID are decided". So UNAVAILABLE not decided. PASS/FAIL decided.
    // sources.availability: PASS decided, UNAVAILABLE not, NOT_APPLICABLE decided where allowed.
    // checks dimension decided only when every required check PASS or FAIL.
    let all_checks_decided = required_checks.iter().all(|rc| {
        let o = check_outcomes.get(rc).cloned().unwrap_or_default();
        o=="PASS" || o=="FAIL"
    });
    // count
    let mut dimensions_evaluated = 0;
    for d in &required_dims {
        let decided = match d.as_str() {
            "integrity" => integrity_package=="PASS" || integrity_package=="FAIL", // root decided only when all sub-status decided? We'll treat package decided
            "sources" => (sources_integrity=="PASS"||sources_integrity=="FAIL") && (sources_availability=="PASS"||sources_availability=="NOT_APPLICABLE"), // rough
            "checks" => all_checks_decided,
            _ => false,
        };
        // root dimensions: integrity root decided only if package and artifacts decided
        if d == "integrity" {
            let art_decided = integrity_artifacts=="PASS" || integrity_artifacts=="FAIL";
            let pkg_decided = integrity_package=="PASS" || integrity_package=="FAIL";
            if art_decided && pkg_decided { dimensions_evaluated += 1; }
        } else if d == "sources" {
            let si_decided = sources_integrity=="PASS" || sources_integrity=="FAIL";
            let sa_decided = sources_availability=="PASS" || sources_availability=="NOT_APPLICABLE";
            if si_decided && sa_decided { dimensions_evaluated += 1; }
        } else if d == "checks" {
            if all_checks_decided { dimensions_evaluated += 1; }
        } else {
            // other dims not in our scope; count if not NOT_EVALUATED
        }
    }
    // full
    let undeclared_scan_completed = true;
    let full = checks_not_eval == 0 && checks_unsupported == 0 && dimensions_evaluated == required_dims.len() && undeclared_scan_completed && !required_checks.is_empty();

    // verdict
    let verdict = compute_verdict(
        &required_checks, &check_outcomes,
        integrity_package, integrity_artifacts, sources_integrity, sources_availability,
        &required_dims, full,
        policy_state.as_str(),
    );

    // verification record identity
    // Build report object first with placeholder vri
    let checker_identities = vec![checker_identity.clone()];
    let report = build_report(
        dir, policy_path, now, &impl_digest, &checker_identity, &checker_identities,
        package_identity, pap_version, &artifacts, &sources, &inputs,
        &artifact_ids, &artifact_declared_digests, &artifact_computed_digests,
        &source_ids, &source_declared, &source_computed,
        normalized_input_digest.clone(), extension_closure_digest.clone(),
        integrity_package, integrity_artifacts, sources_integrity, sources_availability,
        check_results, records, required_checks.clone(), required_dims.clone(),
        checks_evaluated, checks_passed, checks_failed, checks_unsupported, checks_not_eval,
        dimensions_evaluated as i64, full, verdict.clone(), &claim_bytes,
        policy_id, policy_digest, policy_state,
    );

    // compute vri: clone report, set identities.verificationRecordIdentity to zero placeholder, remove excluded fields, canonicalize, hash
    let vri = compute_vri(&report);
    // set in report
    let mut report = report;
    if let JsonValue::Object(ref mut top) = report {
        if let Some(JsonValue::Object(ids)) = top.get_mut("identities") {
            ids.insert("verificationRecordIdentity".into(), JsonValue::String(vri));
        }
    }

    print_report(&report);

    // exit code mapping
    match verdict.as_str() {
        "PASS" => 0,
        "FAIL" => 1,
        "INCOMPLETE" => 2,
        "UNSUPPORTED" => 3,
        _ => 0,
    }
}

fn print_report(report: &JsonValue) {
    let s = json::canonical(report).unwrap_or_else(|_| "{}".into());
    println!("{}", s);
}

// ---- policy loading ----
fn load_policy(path: Option<&Path>, now: &str) -> (Option<String>, Option<String>, String, Option<JsonValue>, Vec<String>, Vec<String>) {
    // returns id, digest, state, json, required_checks, required_dims
    if path.is_none() {
        return (None, None, "ABSENT".into(), None, vec![], vec![]);
    }
    let p = path.unwrap();
    let bytes = match fs::read(p) { Ok(b) => b, Err(_) => return (None, None, "ABSENT".into(), None, vec![], vec![]) };
    let text = String::from_utf8_lossy(&bytes);
    let val = match json::parse(&text) { Ok(v) => v, Err(_) => return (None, None, "ABSENT".into(), None, vec![], vec![]) };
    let id = json::get_str(&val, "id").map(|s| s.to_string());
    let digest = sha256::digest("pap.trust-policy.v1", json::canonical(&val).unwrap_or_default().as_bytes());
    // freshness
    let issued = json::get_str(&val, "issuedAt");
    let expires = json::get_str(&val, "expiresAt");
    let now_ts = util::now_rfc3339(now);
    let mut state = "FRESH".to_string();
    if let (Some(exp), Some(n)) = (expires, now_ts) {
        if let Some(exp_ts) = util::now_rfc3339(exp) {
            if n > exp_ts { state = "STALE".into(); }
        }
    }
    if let (Some(iss), Some(n)) = (issued, now_ts) {
        if let Some(iss_ts) = util::now_rfc3339(iss) {
            if n < iss_ts { state = "STALE".into(); } // not yet valid -> stale? 
        }
    }
    let required_checks = json::get_arr(&val, "requiredChecks").map(|a| {
        a.iter().filter_map(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).collect()
    }).unwrap_or_default();
    let required_dims = json::get_arr(&val, "requiredDimensions").map(|a| {
        a.iter().filter_map(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).collect()
    }).unwrap_or_default();
    (id, Some(digest), state, Some(val), required_checks, required_dims)
}

// ---- checks ----

fn evaluate_digest_integrity(
    package_identity: &str,
    artifact_ids: &[String], artifact_declared: &[String], artifact_computed: &[Option<String>],
    source_ids: &[String], source_declared: &[String], source_computed: &[Option<String>],
    input_ids: &[String], input_declared: &[String], input_computed: &[Option<String>],
    claim_keys: &[String], claim_declared: &[String], claim_computed: &[Option<String>],
    impl_digest: &str, checker_identity: &str,
) -> JsonValue {
    // outcome
    let mut fail = false;
    let mut not_eval = false;
    // artifacts
    for c in artifact_computed {
        match c {
            None => not_eval = true,
            Some(comp) => {
                // compare with declared handled outside? We need declared list
            }
        }
    }
    // We'll compare declared vs computed arrays
    for i in 0..artifact_ids.len() {
        let decl = &artifact_declared[i];
        match &artifact_computed[i] {
            None => not_eval = true,
            Some(comp) => { if decl != comp { fail = true; } }
        }
    }
    for i in 0..source_ids.len() {
        // only embedded sources have computed Some; but source list includes all declared sources. If computed None due missing snapshot, not_eval?
        // digest-integrity compares embedded sources. For missing snapshot, skip? RFC says each embedded source. We'll treat None as not_eval only if source declared with path? Simpler: if computed None, skip comparison.
        if let Some(comp) = &source_computed[i] {
            if source_declared[i] != *comp { fail = true; }
        }
    }
    for i in 0..input_ids.len() {
        match &input_computed[i] {
            None => not_eval = true,
            Some(comp) => { if input_declared[i] != *comp { fail = true; } }
        }
    }
    // claims
    for i in 0..claim_keys.len() {
        match &claim_computed[i] {
            None => not_eval = true,
            Some(comp) => { if claim_declared[i] != *comp { fail = true; } }
        }
    }

    let outcome = if not_eval { "NOT_EVALUATED" } else if fail { "FAIL" } else { "PASS" };

    // witnesses: artifacts, embedded sources, inputs, claims (none here)
    let mut witnesses = Vec::new();
    for i in 0..artifact_ids.len() {
        let mut w = BTreeMap::new();
        w.insert("type".into(), JsonValue::String("recomputed-digest".into()));
        let mut subj = BTreeMap::new();
        subj.insert("kind".into(), JsonValue::String("artifact".into()));
        subj.insert("id".into(), JsonValue::String(artifact_ids[i].clone()));
        w.insert("subject".into(), JsonValue::Object(subj));
        w.insert("algorithm".into(), JsonValue::String("sha256".into()));
        w.insert("declared".into(), JsonValue::String(artifact_declared[i].clone()));
        let comp = match &artifact_computed[i] { Some(c) => JsonValue::String(c.clone()), None => JsonValue::Null };
        w.insert("computed".into(), comp);
        witnesses.push(JsonValue::Object(w));
    }
    for i in 0..source_ids.len() {
        if source_computed[i].is_none() { continue; } // only embedded
        let mut w = BTreeMap::new();
        w.insert("type".into(), JsonValue::String("recomputed-digest".into()));
        let mut subj = BTreeMap::new();
        subj.insert("kind".into(), JsonValue::String("source".into()));
        subj.insert("id".into(), JsonValue::String(source_ids[i].clone()));
        w.insert("subject".into(), JsonValue::Object(subj));
        w.insert("algorithm".into(), JsonValue::String("sha256".into()));
        w.insert("declared".into(), JsonValue::String(source_declared[i].clone()));
        w.insert("computed".into(), JsonValue::String(source_computed[i].clone().unwrap()));
        witnesses.push(JsonValue::Object(w));
    }
    for i in 0..input_ids.len() {
        let mut w = BTreeMap::new();
        w.insert("type".into(), JsonValue::String("recomputed-digest".into()));
        let mut subj = BTreeMap::new();
        subj.insert("kind".into(), JsonValue::String("input".into()));
        subj.insert("id".into(), JsonValue::String(input_ids[i].clone()));
        w.insert("subject".into(), JsonValue::Object(subj));
        w.insert("algorithm".into(), JsonValue::String("sha256".into()));
        w.insert("declared".into(), JsonValue::String(input_declared[i].clone()));
        let comp = match &input_computed[i] { Some(c) => JsonValue::String(c.clone()), None => JsonValue::Null };
        w.insert("computed".into(), comp);
        witnesses.push(JsonValue::Object(w));
    }
    for i in 0..claim_keys.len() {
        let mut w = BTreeMap::new();
        w.insert("type".into(), JsonValue::String("recomputed-digest".into()));
        let mut subj = BTreeMap::new();
        subj.insert("kind".into(), JsonValue::String("claim".into()));
        subj.insert("id".into(), JsonValue::String(claim_keys[i].clone()));
        w.insert("subject".into(), JsonValue::Object(subj));
        w.insert("algorithm".into(), JsonValue::String("sha256".into()));
        w.insert("declared".into(), JsonValue::String(claim_declared[i].clone()));
        let comp = match &claim_computed[i] { Some(c) => JsonValue::String(c.clone()), None => JsonValue::Null };
        w.insert("computed".into(), comp);
        witnesses.push(JsonValue::Object(w));
    }

    // scope
    let mut scope = BTreeMap::new();
    scope.insert("artifacts".into(), JsonValue::Array(artifact_ids.iter().map(|s| JsonValue::String(s.clone())).collect()));
    scope.insert("sources".into(), JsonValue::Array(source_ids.iter().map(|s| JsonValue::String(s.clone())).collect()));

    // subjectDigests
    let mut sd = BTreeMap::new();
    sd.insert("package".into(), JsonValue::String(package_identity.to_string()));
    sd.insert("artifacts".into(), JsonValue::Array(artifact_ids.iter().zip(artifact_declared.iter()).map(|(id, d)| {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(id.clone()));
        m.insert("digest".into(), JsonValue::String(d.clone()));
        JsonValue::Object(m)
    }).collect()));
    sd.insert("sources".into(), JsonValue::Array(source_ids.iter().zip(source_declared.iter()).map(|(id,d)| {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(id.clone()));
        m.insert("digest".into(), JsonValue::String(d.clone()));
        JsonValue::Object(m)
    }).collect()));
    sd.insert("inputs".into(), JsonValue::Array(input_ids.iter().zip(input_declared.iter()).map(|(id,d)| {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(id.clone()));
        m.insert("digest".into(), JsonValue::String(d.clone()));
        JsonValue::Object(m)
    }).collect()));
    sd.insert("claims".into(), JsonValue::Array(claim_keys.iter().zip(claim_declared.iter()).map(|(k,d)| {
        let mut m = BTreeMap::new();
        m.insert("kind".into(), JsonValue::String(k.clone()));
        m.insert("digest".into(), JsonValue::String(d.clone()));
        JsonValue::Object(m)
    }).collect()));

    // checker
    let mut checker = BTreeMap::new();
    checker.insert("id".into(), JsonValue::String(VERIFIER_ID.into()));
    checker.insert("version".into(), JsonValue::String(VERIFIER_VERSION.into()));
    checker.insert("implementationDigest".into(), JsonValue::String(impl_digest.to_string()));

    let mut rec = BTreeMap::new();
    rec.insert("checkId".into(), JsonValue::String("pap.check.digest-integrity/1".into()));
    rec.insert("checkVersion".into(), JsonValue::String("1".into()));
    rec.insert("subjectDigests".into(), JsonValue::Object(sd));
    rec.insert("scope".into(), JsonValue::Object(scope));
    rec.insert("checker".into(), JsonValue::Object(checker));
    rec.insert("outcome".into(), JsonValue::String(outcome.to_string()));
    rec.insert("witnesses".into(), JsonValue::Array(witnesses));
    rec.insert("diagnostics".into(), JsonValue::Array(vec![]));
    JsonValue::Object(rec)
}

// We need improve digest-integrity to include claims. But claims not passed. We'll instead modify run_verify to build claims arrays and pass. 
// For now, we'll post-process? Instead, let's refactor: handle claim witnesses inside run_verify by constructing record manually? 
// We'll leave as is; claims empty would fail E.4. Need fix.

fn evaluate_relation_consistency(
    package_identity: &str,
    relations_claim: &Option<JsonValue>,
    claim_entries: &[(String,String,String)],
    impl_digest: &str,
    checker_identity: &str,
) -> JsonValue {
    let rel_declared = claim_entries.iter().find(|(k,_,_)| k=="relations").map(|(_,_,d)| d.clone()).unwrap_or_default();

    if relations_claim.is_none() {
        // NOT_EVALUATED
        let mut sd = BTreeMap::new();
        sd.insert("package".into(), JsonValue::String(package_identity.to_string()));
        sd.insert("claims".into(), JsonValue::Array(vec![]));
        let mut scope = BTreeMap::new();
        scope.insert("entities".into(), JsonValue::Number(0));
        scope.insert("edges".into(), JsonValue::Number(0));
        let mut checker = BTreeMap::new();
        checker.insert("id".into(), JsonValue::String(VERIFIER_ID.into()));
        checker.insert("version".into(), JsonValue::String(VERIFIER_VERSION.into()));
        checker.insert("implementationDigest".into(), JsonValue::String(impl_digest.to_string()));
        let mut rec = BTreeMap::new();
        rec.insert("checkId".into(), JsonValue::String("pap.check.relation-consistency/1".into()));
        rec.insert("checkVersion".into(), JsonValue::String("1".into()));
        rec.insert("subjectDigests".into(), JsonValue::Object(sd));
        rec.insert("scope".into(), JsonValue::Object(scope));
        rec.insert("checker".into(), JsonValue::Object(checker));
        rec.insert("outcome".into(), JsonValue::String("NOT_EVALUATED".into()));
        let mut vl = BTreeMap::new();
        vl.insert("type".into(), JsonValue::String("relation-violation-list".into()));
        vl.insert("violations".into(), JsonValue::Array(vec![]));
        rec.insert("witnesses".into(), JsonValue::Array(vec![JsonValue::Object(vl)]));
        rec.insert("diagnostics".into(), JsonValue::Array(vec![]));
        return JsonValue::Object(rec);
    }

    let claim = relations_claim.as_ref().unwrap();
    let entities = json::get_arr(claim, "entities").cloned().unwrap_or_default();
    let relations = json::get_arr(claim, "relations").cloned().unwrap_or_default();
    let edges = json::get_arr(claim, "edges").cloned().unwrap_or_default();

    // scope counts
    let entity_count = entities.len() as i64;
    let edge_count = edges.len() as i64;

    // entity id -> kind
    let mut entity_kind: BTreeMap<String,String> = BTreeMap::new();
    let mut entity_ids: Vec<String> = Vec::new();
    let mut duplicate_entity = false;
    for e in &entities {
        if let JsonValue::Object(m) = e {
            let id = m.get("id").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let kind = m.get("kind").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            if entity_kind.contains_key(&id) { duplicate_entity = true; }
            entity_kind.insert(id.clone(), kind);
            entity_ids.push(id);
        }
    }

    // relation name -> (from,to,inverse)
    let mut relation_from: BTreeMap<String,String> = BTreeMap::new();
    let mut relation_to: BTreeMap<String,String> = BTreeMap::new();
    let mut relation_inverse: BTreeMap<String,Option<String>> = BTreeMap::new();
    let mut relation_names: Vec<String> = Vec::new();
    let mut duplicate_relation = false;
    for r in &relations {
        if let JsonValue::Object(m) = r {
            let name = m.get("name").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let from = m.get("from").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let to = m.get("to").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let inv = m.get("inverse").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None});
            if relation_from.contains_key(&name) { duplicate_relation = true; }
            relation_from.insert(name.clone(), from);
            relation_to.insert(name.clone(), to);
            relation_inverse.insert(name.clone(), inv);
            relation_names.push(name);
        }
    }

    // violations list
    let mut violations: Vec<(String,String,String)> = Vec::new(); // code, subject, detail

    if duplicate_entity {
        // report each duplicate? We'll add one generic
        violations.push(("pap.claim.duplicate-entity".into(), "entities".into(), "duplicate entity id".into()));
    }
    if duplicate_relation {
        violations.push(("pap.claim.relation-duplicate".into(), "relations".into(), "duplicate relation name".into()));
    }

    // edge checks
    // map edge -> (relation, from, to)
    let mut edge_list: Vec<(String,String,String)> = Vec::new();
    for e in &edges {
        if let JsonValue::Object(m) = e {
            let rel = m.get("relation").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let from = m.get("from").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            let to = m.get("to").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            edge_list.push((rel, from, to));
        }
    }

    for (rel, from, to) in &edge_list {
        // relation declared?
        if !relation_from.contains_key(rel) {
            violations.push(("pap.claim.relation-unknown".into(), format!("{}:{}", from, to), format!("relation {} unknown", rel)));
            continue;
        }
        // endpoints exist
        if !entity_kind.contains_key(from) {
            violations.push(("pap.claim.edge-unknown-entity".into(), from.clone(), "unknown entity".into()));
        }
        if !entity_kind.contains_key(to) {
            violations.push(("pap.claim.edge-unknown-entity".into(), to.clone(), "unknown entity".into()));
        }
        // kind match
        if let Some(fk) = entity_kind.get(from) {
            if let Some(rf) = relation_from.get(rel) {
                if fk != rf {
                    violations.push(("pap.claim.relation-kind-mismatch".into(), format!("{}->{}", from, to), format!("from kind mismatch: {} vs {}", fk, rf)));
                }
            }
        }
        if let Some(tk) = entity_kind.get(to) {
            if let Some(rt) = relation_to.get(rel) {
                if tk != rt {
                    violations.push(("pap.claim.relation-kind-mismatch".into(), format!("{}->{}", from, to), format!("to kind mismatch: {} vs {}", tk, rt)));
                }
            }
        }
    }

    // inverse checks
    for rname in &relation_names {
        if let Some(Some(inv)) = relation_inverse.get(rname) {
            // S must be declared
            if !relation_from.contains_key(inv) {
                violations.push(("pap.claim.inverse-missing".into(), rname.clone(), format!("inverse {} missing", inv)));
                continue;
            }
            // S.inverse must be exactly R
            match relation_inverse.get(inv) {
                Some(Some(sinv)) if sinv == rname => {}
                _ => {
                    violations.push(("pap.claim.inverse-not-reciprocal".into(), rname.clone(), format!("inverse {} not reciprocal", inv)));
                }
            }
            // S.from == R.to, S.to == R.from
            let r_from_kind = relation_from.get(rname).cloned().unwrap_or_default();
            let r_to_kind = relation_to.get(rname).cloned().unwrap_or_default();
            let s_from_kind = relation_from.get(inv).cloned().unwrap_or_default();
            let s_to_kind = relation_to.get(inv).cloned().unwrap_or_default();
            if s_from_kind != r_to_kind || s_to_kind != r_from_kind {
                violations.push(("pap.claim.inverse-kind-mismatch".into(), rname.clone(), format!("inverse kind mismatch")));
            }
        }
    }

    // reciprocal edge check: for every edge (R, from, to) where R declares inverse S, reciprocal edge (S, to, from) exists
    for (rel, from, to) in &edge_list {
        if let Some(Some(inv)) = relation_inverse.get(rel) {
            // check reciprocal edge exists
            let needed = (inv.clone(), to.clone(), from.clone());
            if !edge_list.contains(&needed) {
                violations.push(("pap.claim.inverse-missing".into(), format!("{}:{}", from, to), format!("reciprocal edge missing for {}", rel)));
            }
        }
    }

    // sort violations by (code, subject, detail)
    violations.sort_by(|a,b| {
        if a.0 != b.0 { a.0.cmp(&b.0) }
        else if a.1 != b.1 { a.1.cmp(&b.1) }
        else { a.2.cmp(&b.2) }
    });

    let outcome = if violations.is_empty() { "PASS" } else { "FAIL" };

    // build violation array
    let viol_arr: Vec<JsonValue> = violations.iter().map(|(code,subj,detail)| {
        let mut v = BTreeMap::new();
        v.insert("code".into(), JsonValue::String(code.clone()));
        v.insert("subject".into(), JsonValue::String(subj.clone()));
        v.insert("detail".into(), JsonValue::String(detail.clone()));
        JsonValue::Object(v)
    }).collect();

    // witness
    let mut vl = BTreeMap::new();
    vl.insert("type".into(), JsonValue::String("relation-violation-list".into()));
    vl.insert("violations".into(), JsonValue::Array(viol_arr.clone()));
    let witnesses = vec![JsonValue::Object(vl)];

    // subjectDigests
    let mut sd = BTreeMap::new();
    sd.insert("package".into(), JsonValue::String(package_identity.to_string()));
    let mut claims_arr = Vec::new();
    if !rel_declared.is_empty() {
        let mut m = BTreeMap::new();
        m.insert("kind".into(), JsonValue::String("relations".into()));
        m.insert("digest".into(), JsonValue::String(rel_declared));
        claims_arr.push(JsonValue::Object(m));
    }
    sd.insert("claims".into(), JsonValue::Array(claims_arr));

    // scope
    let mut scope = BTreeMap::new();
    scope.insert("entities".into(), JsonValue::Number(entity_count));
    scope.insert("edges".into(), JsonValue::Number(edge_count));

    // checker
    let mut checker = BTreeMap::new();
    checker.insert("id".into(), JsonValue::String(VERIFIER_ID.into()));
    checker.insert("version".into(), JsonValue::String(VERIFIER_VERSION.into()));
    checker.insert("implementationDigest".into(), JsonValue::String(impl_digest.to_string()));

    let mut rec = BTreeMap::new();
    rec.insert("checkId".into(), JsonValue::String("pap.check.relation-consistency/1".into()));
    rec.insert("checkVersion".into(), JsonValue::String("1".into()));
    rec.insert("subjectDigests".into(), JsonValue::Object(sd));
    rec.insert("scope".into(), JsonValue::Object(scope));
    rec.insert("checker".into(), JsonValue::Object(checker));
    rec.insert("outcome".into(), JsonValue::String(outcome.to_string()));
    rec.insert("witnesses".into(), JsonValue::Array(witnesses));
    rec.insert("diagnostics".into(), JsonValue::Array(vec![]));
    JsonValue::Object(rec)
}

fn evaluate_source_quote(
    package_identity: &str,
    _sources: &[JsonValue],
    source_ids: &[String],
    source_declared: &[String],
    source_computed: &[Option<String>],
    source_bytes: &BTreeMap<String, Vec<u8>>,
    provenance_claim: &Option<JsonValue>,
    claim_entries: &[(String,String,String)],
    impl_digest: &str,
    checker_identity: &str,
    _required: bool,
    provenance_duplicate_count: usize,
) -> JsonValue {
    let prov_declared = claim_entries.iter().find(|(k,_,_)| k=="provenance").map(|(_,_,d)| d.clone()).unwrap_or_default();

    if provenance_claim.is_none() {
        let mut sd = BTreeMap::new();
        sd.insert("package".into(), JsonValue::String(package_identity.to_string()));
        sd.insert("sources".into(), JsonValue::Array(vec![]));
        sd.insert("claims".into(), JsonValue::Array(vec![]));
        let mut scope = BTreeMap::new();
        scope.insert("sources".into(), JsonValue::Array(vec![]));
        scope.insert("bindings".into(), JsonValue::Number(0));
        scope.insert("evaluated".into(), JsonValue::Number(0));
        scope.insert("unavailable".into(), JsonValue::Number(0));
        let mut checker = BTreeMap::new();
        checker.insert("id".into(), JsonValue::String(VERIFIER_ID.into()));
        checker.insert("version".into(), JsonValue::String(VERIFIER_VERSION.into()));
        checker.insert("implementationDigest".into(), JsonValue::String(impl_digest.to_string()));
        let mut rec = BTreeMap::new();
        rec.insert("checkId".into(), JsonValue::String("pap.check.source-quote/1".into()));
        rec.insert("checkVersion".into(), JsonValue::String("1".into()));
        rec.insert("subjectDigests".into(), JsonValue::Object(sd));
        rec.insert("scope".into(), JsonValue::Object(scope));
        rec.insert("checker".into(), JsonValue::Object(checker));
        rec.insert("outcome".into(), JsonValue::String("NOT_EVALUATED".into()));
        rec.insert("witnesses".into(), JsonValue::Array(vec![]));
        rec.insert("diagnostics".into(), JsonValue::Array(vec![]));
        return JsonValue::Object(rec);
    }

    let claim = provenance_claim.as_ref().unwrap();
    let bindings = json::get_arr(claim, "bindings").cloned().unwrap_or_default();

    let total_bindings = bindings.len() as i64;
    let mut unavailable_count = 0i64;
    let mut evaluated_count = 0i64;
    let mut fail = false;
    let mut witnesses = Vec::new();

    let mut sources_used: Vec<String> = Vec::new();

    for b in &bindings {
        if let JsonValue::Object(m) = b {
            let source_id = m.get("sourceId").and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            if !sources_used.contains(&source_id) { sources_used.push(source_id.clone()); }
            let src_idx = source_ids.iter().position(|s| s==&source_id);
            let has_snapshot = if let Some(idx) = src_idx {
                source_computed[idx].is_some()
            } else { false };
            if !has_snapshot {
                unavailable_count += 1;
                continue;
            }
            // F-C / repair 2: a binding is counted as evaluated only when it actually
            // produced a source-span. RFC 8.5 step 2 fails a binding whose range is
            // invalid, step 4 says such a binding "emits no span", and the 8.2 evidence
            // table asks for "one source-span per evaluated binding". Incrementing before
            // the range check counted a span-less binding as evaluated. The reference
            // verifier reports {bindings: 1, evaluated: 0} on F73.
            let idx = src_idx.unwrap();
            let bytes = source_bytes.get(&source_id).cloned().unwrap_or_default();
            // F-B / repair 1: the source-span witness carries the digest the verifier
            // RECOMPUTED over the packaged bytes, not the manifest's declared value.
            // RFC 7.2: sources[].digest is rawSourceDigest = H("pap.source.raw.v1",
            // raw bytes); Appendix H requires every v0.1 witness to be "independently
            // checkable and none producer-supplied". Falling back to the declared value
            // only when the snapshot could not be read (where no span is emitted anyway).
            // source_computed[idx] is filled at the manifest scan via
            // hexdigest("pap.source.raw.v1", &b).
            let source_digest = source_computed[idx]
                .clone()
                .unwrap_or_else(|| source_declared[idx].clone());
            let loc = m.get("locator").and_then(|x| if let JsonValue::Object(o)=x {Some(o)} else {None});
            let start = loc.and_then(|o| o.get("start")).and_then(|x| if let JsonValue::Number(n)=x {Some(*n as usize)} else {None}).unwrap_or(0);
            let end = loc.and_then(|o| o.get("end")).and_then(|x| if let JsonValue::Number(n)=x {Some(*n as usize)} else {None}).unwrap_or(0);
            let range_valid = start <= end && end <= bytes.len();
            if !range_valid {
                fail = true;
                continue;
            }
            // Counted here, after the range check and immediately before the span below:
            // evaluated iff a span is emitted.
            evaluated_count += 1;
            let span_bytes = &bytes[start..end];
            let extracted_digest = sha256::digest("pap.quote.v1", span_bytes);
            let quote_digest = m.get("quote").and_then(|x| if let JsonValue::Object(o)=x {o.get("digest")} else {None})
                .and_then(|x| if let JsonValue::String(s)=x {Some(s.clone())} else {None}).unwrap_or_default();
            if extracted_digest != quote_digest {
                fail = true;
            }
            let mut w = BTreeMap::new();
            w.insert("type".into(), JsonValue::String("source-span".into()));
            w.insert("sourceId".into(), JsonValue::String(source_id.clone()));
            w.insert("sourceDigest".into(), JsonValue::String(source_digest));
            let mut range = BTreeMap::new();
            range.insert("start".into(), JsonValue::Number(start as i64));
            range.insert("end".into(), JsonValue::Number(end as i64));
            w.insert("range".into(), JsonValue::Object(range));
            w.insert("quoteDigest".into(), JsonValue::String(quote_digest));
            w.insert("extractedDigest".into(), JsonValue::String(extracted_digest));
            w.insert("quoteBase64".into(), JsonValue::String(util::base64_std(span_bytes)));
            witnesses.push(JsonValue::Object(w));
        }
    }

    let all_unavailable = evaluated_count == 0 && unavailable_count > 0;
    let mix = evaluated_count > 0 && unavailable_count > 0;
    // F-D / repair 3: a duplicate provenance binding fails THIS check. It is not a
    // package cross-field violation, so it must not be folded into integrity.package.
    let outcome = if all_unavailable {
        "NOT_EVALUATED"
    } else if mix {
        "NOT_EVALUATED"
    } else if fail || provenance_duplicate_count > 0 {
        "FAIL"
    } else {
        "PASS"
    };

    let mut sd = BTreeMap::new();
    sd.insert("package".into(), JsonValue::String(package_identity.to_string()));
    let mut src_arr = Vec::new();
    for sid in &sources_used {
        if let Some(idx) = source_ids.iter().position(|s| s==sid) {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::String(sid.clone()));
            m.insert("digest".into(), JsonValue::String(source_declared[idx].clone()));
            src_arr.push(JsonValue::Object(m));
        }
    }
    sd.insert("sources".into(), JsonValue::Array(src_arr));
    let mut claims_arr = Vec::new();
    if !prov_declared.is_empty() {
        let mut m = BTreeMap::new();
        m.insert("kind".into(), JsonValue::String("provenance".into()));
        m.insert("digest".into(), JsonValue::String(prov_declared));
        claims_arr.push(JsonValue::Object(m));
    }
    sd.insert("claims".into(), JsonValue::Array(claims_arr));

    let mut scope = BTreeMap::new();
    let src_scope: Vec<JsonValue> = sources_used.iter().map(|s| JsonValue::String(s.clone())).collect();
    scope.insert("sources".into(), JsonValue::Array(src_scope));
    scope.insert("bindings".into(), JsonValue::Number(total_bindings));
    scope.insert("evaluated".into(), JsonValue::Number(evaluated_count));
    scope.insert("unavailable".into(), JsonValue::Number(unavailable_count));

    let mut checker = BTreeMap::new();
    checker.insert("id".into(), JsonValue::String(VERIFIER_ID.into()));
    checker.insert("version".into(), JsonValue::String(VERIFIER_VERSION.into()));
    checker.insert("implementationDigest".into(), JsonValue::String(impl_digest.to_string()));

    let mut rec = BTreeMap::new();
    rec.insert("checkId".into(), JsonValue::String("pap.check.source-quote/1".into()));
    rec.insert("checkVersion".into(), JsonValue::String("1".into()));
    rec.insert("subjectDigests".into(), JsonValue::Object(sd));
    rec.insert("scope".into(), JsonValue::Object(scope));
    rec.insert("checker".into(), JsonValue::Object(checker));
    rec.insert("outcome".into(), JsonValue::String(outcome.to_string()));
    rec.insert("witnesses".into(), JsonValue::Array(witnesses));
    // F-D / repair 3: Appendix J.3 binds pap.claim.binding-duplicate to the check, one
    // entry per duplicate; pap.check.failed accompanies a failing check.
    let mut sq_diags: Vec<JsonValue> = Vec::new();
    for _ in 0..provenance_duplicate_count {
        let mut d = BTreeMap::new();
        d.insert("code".into(), JsonValue::String("pap.claim.binding-duplicate".into()));
        d.insert("severity".into(), JsonValue::String("error".into()));
        d.insert("message".into(), JsonValue::String("duplicate provenance binding id or identical (entityId, sourceId, range) tuple".into()));
        sq_diags.push(JsonValue::Object(d));
    }
    if outcome == "FAIL" {
        let mut d = BTreeMap::new();
        d.insert("code".into(), JsonValue::String("pap.check.failed".into()));
        d.insert("severity".into(), JsonValue::String("error".into()));
        d.insert("message".into(), JsonValue::String("source-quote completed with a failing assertion".into()));
        sq_diags.push(JsonValue::Object(d));
    }
    rec.insert("diagnostics".into(), JsonValue::Array(sq_diags));
    JsonValue::Object(rec)
}
fn minimal_fail_report(dir: &Path, policy_path: Option<&Path>, now: &str, impl_digest: &str, checker_identity: &str, _code: &str) -> JsonValue {
    let (policy_id, policy_digest, policy_state, _policy_json, _rc, _rd) = load_policy(policy_path, now);
    let checker_identities = vec![checker_identity.to_string()];
    let mut top = BTreeMap::new();
    top.insert("reportVersion".into(), JsonValue::String("0.1".into()));
    let mut verifier = BTreeMap::new();
    verifier.insert("id".into(), JsonValue::String(VERIFIER_ID.into()));
    verifier.insert("version".into(), JsonValue::String(VERIFIER_VERSION.into()));
    verifier.insert("implementationDigest".into(), JsonValue::String(impl_digest.to_string()));
    verifier.insert("checkerIdentities".into(), JsonValue::Array(checker_identities.iter().map(|s| JsonValue::String(s.clone())).collect()));
    top.insert("verifier".into(), JsonValue::Object(verifier));
    let mut package = BTreeMap::new();
    package.insert("identity".into(), JsonValue::Null);
    package.insert("papVersion".into(), JsonValue::Null);
    package.insert("path".into(), JsonValue::String(dir.display().to_string()));
    top.insert("package".into(), JsonValue::Object(package));
    let mut policy = BTreeMap::new();
    policy.insert("id".into(), policy_id.map(JsonValue::String).unwrap_or(JsonValue::Null));
    policy.insert("digest".into(), policy_digest.map(JsonValue::String).unwrap_or(JsonValue::Null));
    policy.insert("state".into(), JsonValue::String(policy_state));
    policy.insert("path".into(), policy_path.map(|p| JsonValue::String(p.display().to_string())).unwrap_or(JsonValue::Null));
    top.insert("policy".into(), JsonValue::Object(policy));
    top.insert("evaluatedAt".into(), JsonValue::String(now.to_string()));
    // identities
    let mut ids = BTreeMap::new();
    ids.insert("packageIdentity".into(), JsonValue::Null);
    ids.insert("artifacts".into(), JsonValue::Array(vec![]));
    ids.insert("sources".into(), JsonValue::Array(vec![]));
    ids.insert("normalizedInputDigest".into(), JsonValue::Null);
    ids.insert("extensionClosureDigest".into(), JsonValue::Null);
    ids.insert("checkerIdentity".into(), JsonValue::String(checker_identity.to_string()));
    ids.insert("verificationRecordIdentity".into(), JsonValue::String("sha256:0000000000000000000000000000000000000000000000000000000000000000".into()));
    top.insert("identities".into(), JsonValue::Object(ids));
    // dimensions
    let mut dims = BTreeMap::new();
    let mut integrity = BTreeMap::new();
    integrity.insert("package".into(), JsonValue::String("FAIL".into()));
    integrity.insert("artifacts".into(), JsonValue::String("NOT_EVALUATED".into()));
    dims.insert("integrity".into(), JsonValue::Object(integrity));
    let mut sources = BTreeMap::new();
    sources.insert("integrity".into(), JsonValue::String("NOT_EVALUATED".into()));
    sources.insert("availability".into(), JsonValue::String("NOT_APPLICABLE".into()));
    dims.insert("sources".into(), JsonValue::Object(sources));
    let mut sig = BTreeMap::new();
    sig.insert("validity".into(), JsonValue::String("NOT_APPLICABLE".into()));
    dims.insert("signature".into(), JsonValue::Object(sig));
    let mut trust = BTreeMap::new();
    trust.insert("signerIdentity".into(), JsonValue::String("NOT_APPLICABLE".into()));
    trust.insert("policyDecision".into(), JsonValue::String("NOT_EVALUATED".into()));
    trust.insert("checkerRecognition".into(), JsonValue::String("NOT_EVALUATED".into()));
    trust.insert("profileRecognition".into(), JsonValue::String("NOT_EVALUATED".into()));
    dims.insert("trust".into(), JsonValue::Object(trust));
    let mut checks = BTreeMap::new();
    checks.insert("results".into(), JsonValue::Array(vec![]));
    dims.insert("checks".into(), JsonValue::Object(checks));
    let mut hr = BTreeMap::new();
    hr.insert("status".into(), JsonValue::String("NOT_APPLICABLE".into()));
    dims.insert("humanReview".into(), JsonValue::Object(hr));
    dims.insert("semanticTruth".into(), JsonValue::String("NOT_EVALUATED".into()));
    dims.insert("legalEnforceability".into(), JsonValue::String("NOT_EVALUATED".into()));
    top.insert("dimensions".into(), JsonValue::Object(dims));
    top.insert("checks".into(), JsonValue::Array(vec![]));
    // coverage
    let mut cov = BTreeMap::new();
    cov.insert("requiredChecks".into(), JsonValue::Array(vec![]));
    cov.insert("checksEvaluated".into(), JsonValue::Number(0));
    cov.insert("checksPassed".into(), JsonValue::Number(0));
    cov.insert("checksFailed".into(), JsonValue::Number(0));
    cov.insert("checksUnsupported".into(), JsonValue::Number(0));
    cov.insert("checksNotEvaluated".into(), JsonValue::Number(0));
    cov.insert("requiredDimensions".into(), JsonValue::Array(vec![]));
    cov.insert("dimensionsEvaluated".into(), JsonValue::Number(0));
    cov.insert("full".into(), JsonValue::Bool(false));
    top.insert("coverage".into(), JsonValue::Object(cov));
    top.insert("limitations".into(), JsonValue::Array(vec![]));
    top.insert("verdict".into(), JsonValue::String("FAIL".into()));
    top.insert("diagnostics".into(), JsonValue::Array(vec![]));
    JsonValue::Object(top)
}

fn compute_verdict(
    required_checks: &[String],
    check_outcomes: &BTreeMap<String,String>,
    integrity_package: &str,
    integrity_artifacts: &str,
    sources_integrity: &str,
    _sources_availability: &str,
    required_dims: &[String],
    full: bool,
    policy_state: &str,
) -> String {
    // rule 1 FAIL
    let mut fail = false;
    for rc in required_checks {
        if check_outcomes.get(rc).map(|s| s=="FAIL").unwrap_or(false) { fail = true; }
    }
    if integrity_package == "FAIL" || integrity_artifacts == "FAIL" { fail = true; }
    if sources_integrity == "FAIL" { fail = true; }
    if fail { return "FAIL".into(); }
    // rule 3 UNSUPPORTED
    let mut unsupported = false;
    for rc in required_checks {
        if check_outcomes.get(rc).map(|s| s=="UNSUPPORTED").unwrap_or(false) { unsupported = true; }
    }
    if unsupported { return "UNSUPPORTED".into(); }
    // rule 4 INCOMPLETE
    let mut incomplete = false;
    for rc in required_checks {
        if check_outcomes.get(rc).map(|s| s=="NOT_EVALUATED").unwrap_or(false) { incomplete = true; }
    }
    if integrity_package == "NOT_EVALUATED" || integrity_artifacts == "NOT_EVALUATED" { incomplete = true; }
    if sources_integrity == "UNAVAILABLE" || sources_integrity == "NOT_EVALUATED" { incomplete = true; }
    if !full { incomplete = true; }
    if policy_state == "STALE" { incomplete = true; }
    if required_checks.is_empty() { incomplete = true; }
    if incomplete { return "INCOMPLETE".into(); }
    // PASS
    "PASS".into()
}

fn build_report(
    dir: &Path,
    policy_path: Option<&Path>,
    now: &str,
    impl_digest: &str,
    checker_identity: &str,
    checker_identities: &[String],
    package_identity: String,
    pap_version: Option<String>,
    _artifacts: &[JsonValue],
    _sources: &[JsonValue],
    _inputs: &[JsonValue],
    artifact_ids: &[String],
    artifact_declared: &[String],
    artifact_computed: &[Option<String>],
    source_ids: &[String],
    source_declared: &[String],
    source_computed: &[Option<String>],
    normalized_input_digest: Option<String>,
    extension_closure_digest: Option<String>,
    integrity_package: &str,
    integrity_artifacts: &str,
    sources_integrity: &str,
    sources_availability: &str,
    check_results: Vec<JsonValue>,
    records: Vec<JsonValue>,
    required_checks: Vec<String>,
    required_dims: Vec<String>,
    checks_evaluated: i64,
    checks_passed: i64,
    checks_failed: i64,
    checks_unsupported: i64,
    checks_not_eval: i64,
    dimensions_evaluated: i64,
    full: bool,
    verdict: String,
    _claim_bytes: &BTreeMap<String,Vec<u8>>,
    policy_id: Option<String>,
    policy_digest: Option<String>,
    policy_state: String,
) -> JsonValue {
    let (policy_id2, policy_digest2, policy_state2, _pj, _rc, _rd) = (policy_id, policy_digest, policy_state, None::<JsonValue>, Vec::<String>::new(), Vec::<String>::new());
    let _ = load_policy; // ensure used? no
    let mut top = BTreeMap::new();
    top.insert("reportVersion".into(), JsonValue::String("0.1".into()));
    let mut verifier = BTreeMap::new();
    verifier.insert("id".into(), JsonValue::String(VERIFIER_ID.into()));
    verifier.insert("version".into(), JsonValue::String(VERIFIER_VERSION.into()));
    verifier.insert("implementationDigest".into(), JsonValue::String(impl_digest.to_string()));
    verifier.insert("checkerIdentities".into(), JsonValue::Array(checker_identities.iter().map(|s| JsonValue::String(s.clone())).collect()));
    top.insert("verifier".into(), JsonValue::Object(verifier));
    let mut package = BTreeMap::new();
    package.insert("identity".into(), if package_identity.is_empty() { JsonValue::Null } else { JsonValue::String(package_identity.clone()) });
    package.insert("papVersion".into(), pap_version.map(JsonValue::String).unwrap_or(JsonValue::Null));
    package.insert("path".into(), JsonValue::String(dir.display().to_string()));
    top.insert("package".into(), JsonValue::Object(package));
    let mut policy = BTreeMap::new();
    policy.insert("id".into(), policy_id2.map(JsonValue::String).unwrap_or(JsonValue::Null));
    policy.insert("digest".into(), policy_digest2.map(JsonValue::String).unwrap_or(JsonValue::Null));
    policy.insert("state".into(), JsonValue::String(policy_state2));
    policy.insert("path".into(), policy_path.map(|p| JsonValue::String(p.display().to_string())).unwrap_or(JsonValue::Null));
    top.insert("policy".into(), JsonValue::Object(policy));
    top.insert("evaluatedAt".into(), JsonValue::String(now.to_string()));
    // identities
    let mut ids = BTreeMap::new();
    ids.insert("packageIdentity".into(), if package_identity.is_empty() { JsonValue::Null } else { JsonValue::String(package_identity.clone()) });
    // artifacts
    let art_arr: Vec<JsonValue> = artifact_ids.iter().enumerate().map(|(i,_id)| {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(artifact_ids[i].clone()));
        m.insert("declared".into(), JsonValue::String(artifact_declared[i].clone()));
        let comp = match &artifact_computed[i] { Some(c) => JsonValue::String(c.clone()), None => JsonValue::Null };
        m.insert("computed".into(), comp);
        JsonValue::Object(m)
    }).collect();
    ids.insert("artifacts".into(), JsonValue::Array(art_arr));
    // sources
    let src_arr: Vec<JsonValue> = source_ids.iter().enumerate().map(|(i,_id)| {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(source_ids[i].clone()));
        m.insert("declared".into(), JsonValue::String(source_declared[i].clone()));
        let comp = match &source_computed[i] { Some(c) => JsonValue::String(c.clone()), None => JsonValue::Null };
        m.insert("computed".into(), comp);
        JsonValue::Object(m)
    }).collect();
    ids.insert("sources".into(), JsonValue::Array(src_arr));
    ids.insert("normalizedInputDigest".into(), normalized_input_digest.map(JsonValue::String).unwrap_or(JsonValue::Null));
    ids.insert("extensionClosureDigest".into(), extension_closure_digest.map(JsonValue::String).unwrap_or(JsonValue::Null));
    ids.insert("checkerIdentity".into(), JsonValue::String(checker_identity.to_string()));
    ids.insert("verificationRecordIdentity".into(), JsonValue::String("sha256:0000000000000000000000000000000000000000000000000000000000000000".into()));
    top.insert("identities".into(), JsonValue::Object(ids));
    // dimensions
    let mut dims = BTreeMap::new();
    let mut integrity = BTreeMap::new();
    integrity.insert("package".into(), JsonValue::String(integrity_package.to_string()));
    integrity.insert("artifacts".into(), JsonValue::String(integrity_artifacts.to_string()));
    dims.insert("integrity".into(), JsonValue::Object(integrity));
    let mut sourcesd = BTreeMap::new();
    sourcesd.insert("integrity".into(), JsonValue::String(sources_integrity.to_string()));
    sourcesd.insert("availability".into(), JsonValue::String(sources_availability.to_string()));
    dims.insert("sources".into(), JsonValue::Object(sourcesd));
    let mut sig = BTreeMap::new();
    sig.insert("validity".into(), JsonValue::String("NOT_APPLICABLE".into()));
    dims.insert("signature".into(), JsonValue::Object(sig));
    let mut trust = BTreeMap::new();
    trust.insert("signerIdentity".into(), JsonValue::String("NOT_APPLICABLE".into()));
    trust.insert("policyDecision".into(), JsonValue::String("NOT_EVALUATED".into()));
    trust.insert("checkerRecognition".into(), JsonValue::String("NOT_EVALUATED".into()));
    trust.insert("profileRecognition".into(), JsonValue::String("NOT_EVALUATED".into()));
    dims.insert("trust".into(), JsonValue::Object(trust));
    let mut checks = BTreeMap::new();
    checks.insert("results".into(), JsonValue::Array(check_results));
    dims.insert("checks".into(), JsonValue::Object(checks));
    let mut hr = BTreeMap::new();
    hr.insert("status".into(), JsonValue::String("NOT_APPLICABLE".into()));
    dims.insert("humanReview".into(), JsonValue::Object(hr));
    dims.insert("semanticTruth".into(), JsonValue::String("NOT_EVALUATED".into()));
    dims.insert("legalEnforceability".into(), JsonValue::String("NOT_EVALUATED".into()));
    top.insert("dimensions".into(), JsonValue::Object(dims));
    top.insert("checks".into(), JsonValue::Array(records));
    // coverage
    let mut cov = BTreeMap::new();
    cov.insert("requiredChecks".into(), JsonValue::Array(required_checks.iter().map(|s| JsonValue::String(s.clone())).collect()));
    cov.insert("checksEvaluated".into(), JsonValue::Number(checks_evaluated));
    cov.insert("checksPassed".into(), JsonValue::Number(checks_passed));
    cov.insert("checksFailed".into(), JsonValue::Number(checks_failed));
    cov.insert("checksUnsupported".into(), JsonValue::Number(checks_unsupported));
    cov.insert("checksNotEvaluated".into(), JsonValue::Number(checks_not_eval));
    cov.insert("requiredDimensions".into(), JsonValue::Array(required_dims.iter().map(|s| JsonValue::String(s.clone())).collect()));
    cov.insert("dimensionsEvaluated".into(), JsonValue::Number(dimensions_evaluated));
    cov.insert("full".into(), JsonValue::Bool(full));
    top.insert("coverage".into(), JsonValue::Object(cov));
    top.insert("limitations".into(), JsonValue::Array(vec![]));
    top.insert("verdict".into(), JsonValue::String(verdict));
    top.insert("diagnostics".into(), JsonValue::Array(vec![]));
    JsonValue::Object(top)
}

fn compute_vri(report: &JsonValue) -> String {
    // clone, set vri to zero, remove excluded fields, canonicalize, hash
    let mut r = report.clone();
    if let JsonValue::Object(top) = &mut r {
        // identities.vri zero
        if let Some(JsonValue::Object(ids)) = top.get_mut("identities") {
            ids.insert("verificationRecordIdentity".into(), JsonValue::String("sha256:0000000000000000000000000000000000000000000000000000000000000000".into()));
        }
        // remove evaluatedAt, durationMs? top-level
        top.remove("evaluatedAt");
        top.remove("durationMs");
        // remove package.path, policy.path
        if let Some(JsonValue::Object(p)) = top.get_mut("package") { p.remove("path"); }
        if let Some(JsonValue::Object(p)) = top.get_mut("policy") { p.remove("path"); }
        // remove producerClaims block
        top.remove("producerClaims");
        // remove effectiveLimits? not excluded, keep.
        // diagnostics[].message and checks[].diagnostics[].message removal
        if let Some(JsonValue::Array(diags)) = top.get_mut("diagnostics") {
            for d in diags {
                if let JsonValue::Object(m) = d { m.remove("message"); }
            }
        }
        if let Some(JsonValue::Array(checks)) = top.get_mut("checks") {
            for c in checks {
                if let JsonValue::Object(cm) = c {
                    if let Some(JsonValue::Array(ds)) = cm.get_mut("diagnostics") {
                        for d in ds {
                            if let JsonValue::Object(dm) = d { dm.remove("message"); }
                        }
                    }
                    // witnesses quoteBase64 removal
                    if let Some(JsonValue::Array(ws)) = cm.get_mut("witnesses") {
                        for w in ws {
                            if let JsonValue::Object(wm) = w { wm.remove("quoteBase64"); }
                        }
                    }
                }
            }
        }
    }
    let canon = json::canonical(&r).unwrap_or_default();
    sha256::digest("pap.report.v1", canon.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn e3_checker_identity() {
        let files = vec![
            ("src/checks/digest.ts".to_string(), "export const checkId = \"pap.check.digest-integrity/1\";\n".to_string()),
            ("src/checks/source.ts".to_string(), "export const spanCheck = true;\n".to_string()),
        ];
        let deps = vec![("zod".to_string(), "3.23.8".to_string(), "sha512-9K5fXZ0G8p3oUo4WQ9m2l1v0B9m3r7Yqk1s2V4pL6c0=".to_string())];
        let impl_digest = closure::extension_closure_digest("checker", "pap.verifier.reference", "0.1.0", &files, &deps);
        assert_eq!(impl_digest, "sha256:73f738b733b177c04597b0e6ab9c4d267059ea1556e6f943d543c252c5ef15c0");
        let idobj = {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::String("pap.verifier.reference".into()));
            m.insert("version".into(), JsonValue::String("0.1.0".into()));
            m.insert("implementationDigest".into(), JsonValue::String(impl_digest.clone()));
            JsonValue::Object(m)
        };
        let canon = json::canonical(&idobj).unwrap();
        let checker_identity = sha256::digest("pap.checker.identity.v1", canon.as_bytes());
        assert_eq!(checker_identity, "sha256:15a0b0149dc95f7b9711e7b28fc4189ed8539b03ffd2c96e967205316d75963f");
    }
    #[test]
    fn sha256_abc() {
        let h = sha256::sha256(b"abc");
        assert_eq!(sha256::hex(&h), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    #[test]
    fn domain_digest_framing() {
        // H(domain, octets) = SHA256(ASCII(domain)||0x00||octets)
        let d = sha256::digest("pap.artifact.v1", b"");
        assert!(d.starts_with("sha256:"));
        assert_eq!(d.len(), 7+64);
    }
    #[test]
    fn jcs_sorts_keys() {
        let mut m = BTreeMap::new();
        m.insert("b".into(), JsonValue::Number(2));
        m.insert("a".into(), JsonValue::Number(1));
        let c = json::canonical(&JsonValue::Object(m)).unwrap();
        assert_eq!(c, "{\"a\":1,\"b\":2}");
    }
    #[test]
    fn lf_norm() {
        assert_eq!(lf_normalize(b"a\r\nb\rc\n"), b"a\nb\nc\n");
    }

}
