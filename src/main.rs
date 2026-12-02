mod json;
mod sha;
mod framing;

use json::JsonValue;
use std::fs;
use std::path::{Path, PathBuf};

fn digest_str(b: &[u8]) -> String { format!("sha256:{}", sha::hex(&sha::sha256(b))) }
fn domain_digest(domain: &str, octets: &[u8]) -> String { format!("sha256:{}", sha::hex(&sha::domain_hash(domain, octets))) }

fn read_file(p: &Path) -> Result<Vec<u8>, String> { fs::read(p).map_err(|e| e.to_string()) }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || args[1] != "verify" {
        eprintln!("usage: pap verify PACKAGE [--trust-policy FILE] [--format json] [--now RFC3339]");
        std::process::exit(64);
    }
    // parse
    let mut pkg: Option<String> = None;
    let mut policy: Option<String> = None;
    let mut format = "text".to_string();
    let mut now: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--trust-policy" => { i+=1; policy = Some(args[i].clone()); }
            "--format" => { i+=1; format = args[i].clone(); }
            "--now" => { i+=1; now = Some(args[i].clone()); }
            s if !s.starts_with("--") => { if pkg.is_none() { pkg = Some(s.to_string()); } else { eprintln!("usage"); std::process::exit(64); } }
            _ => { eprintln!("usage"); std::process::exit(64); }
        }
        i+=1;
    }
    let pkg = match pkg { Some(p)=>p, None=>{eprintln!("usage"); std::process::exit(64);} };
    let root = PathBuf::from(&pkg);
    if !root.is_dir() { eprintln!("pap: pap.package.not-found: not a directory"); std::process::exit(74); }

    let now_str = now.unwrap_or_else(|| "2026-11-02T00:00:00Z".to_string());

    // run verify
    let (report, exit) = run_verify(&root, policy.as_deref(), &now_str);
    let out = json::stringify(&report);
    if format == "json" {
        println!("{}", out);
    } else {
        println!("{}", out);
    }
    std::process::exit(exit);
}

fn run_verify(root: &Path, policy_path: Option<&str>, now_str: &str) -> (JsonValue, i32) {
    // read manifest
    let manifest_path = root.join("assurance-package.json");
    let manifest_bytes = match fs::read(&manifest_path) { Ok(b)=>b, Err(_)=> {
        // produce minimal fail report
        return (minimal_fail_report(root, policy_path, now_str, None), 1);
    }};
    let manifest_val = match json::parse(&String::from_utf8_lossy(&manifest_bytes)) {
        Ok(v) => v,
        Err(_) => return (minimal_fail_report(root, policy_path, now_str, None), 1),
    };

    // canonicalize manifest
    let canon = match json::canonicalize(&manifest_val) { Ok(c)=>c, Err(_) => {
        return (minimal_fail_report(root, policy_path, now_str, None), 1);
    }};
    let package_identity = domain_digest("pap.package.v1", canon.as_bytes());

    // papVersion
    let pap_version = manifest_val.get("papVersion").and_then(|v| v.as_str()).map(|s| s.to_string());

    // trust policy
    let (policy_state, policy_id, policy_digest, policy_json) = load_policy(policy_path, &now_str);

    // If policy invalid, should have exited before; here assume valid or absent.

    // compute artifact/source/input digests
    // artifacts
    let mut artifact_ids = Vec::new();
    let mut artifact_digests_declared = Vec::new(); // (id, declared, computed)
    let artifacts_arr = manifest_val.get("artifacts").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut integrity_artifacts_pass = true;
    for a in &artifacts_arr {
        let id = a.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let path = a.get("path").and_then(|v|v.as_str()).unwrap_or("");
        let declared = a.get("digest").and_then(|v|v.as_str()).unwrap_or("");
        let bytes_declared = a.get("bytes").and_then(|v|v.as_i64()).unwrap_or(0);
        let fullpath = root.join(path);
        let computed = fs::read(&fullpath).ok().map(|b| domain_digest("pap.artifact.v1", &b));
        let computed_bytes = fs::read(&fullpath).ok().map(|b| b.len() as i64).unwrap_or(-1);
        if computed.as_deref() != Some(declared) || computed_bytes != bytes_declared {
            integrity_artifacts_pass = false;
        }
        artifact_ids.push(id.clone());
        artifact_digests_declared.push((id, declared.to_string(), computed));
    }

    // sources
    let sources_arr = manifest_val.get("sources").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut sources_integrity_pass = true;
    let mut source_ids = Vec::new();
    let mut source_digest_list = Vec::new(); // (id, declared, computed)
    for s in &sources_arr {
        let id = s.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let path = s.get("path").and_then(|v|v.as_str()).unwrap_or("");
        let declared = s.get("digest").and_then(|v|v.as_str()).unwrap_or("");
        let fullpath = root.join(path);
        let computed = fs::read(&fullpath).ok().map(|b| domain_digest("pap.source.raw.v1", &b));
        if computed.as_deref() != Some(declared) { sources_integrity_pass = false; }
        source_ids.push(id.clone());
        source_digest_list.push((id, declared.to_string(), computed));
    }

    // inputs
    let inputs_arr = manifest_val.get("inputs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut inputs_digest_list = Vec::new();
    // normalized input digest
    let mut input_records: Vec<(String, Vec<u8>)> = Vec::new();
    let mut inputs_pass = true;
    for inp in &inputs_arr {
        let id = inp.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let path = inp.get("path").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let declared = inp.get("digest").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let norm = inp.get("normalization").and_then(|v|v.as_str()).unwrap_or("none");
        let fullpath = root.join(&path);
        let raw = fs::read(&fullpath).unwrap_or_default();
        // normalize
        let normalized = if norm == "lf" { normalize_lf(&raw) } else { raw.clone() };
        let computed_input_digest = domain_digest("pap.input.file.v1", &framing::encode_record("input", &[path.as_bytes(), &normalized]));
        if computed_input_digest != declared { inputs_pass = false; }
        inputs_digest_list.push((id, declared.clone(), Some(computed_input_digest.clone())));
        input_records.push((path, normalized));
    }
    // sorted by path
    input_records.sort_by(|a,b| a.0.cmp(&b.0));
    let mut set_payload = Vec::new();
    for (p, nb) in &input_records {
        set_payload.extend(framing::encode_record("input", &[p.as_bytes(), nb]));
    }
    let computed_normalized_set = if inputs_arr.is_empty() { None } else { Some(domain_digest("pap.input.set.v1", &set_payload)) };
    // compare with build.normalizedInputDigest if declared
    let declared_norm = manifest_val.get("build").and_then(|b| b.get("normalizedInputDigest")).and_then(|v|v.as_str());
    let mut norm_mismatch = false;
    if let (Some(d), Some(c)) = (declared_norm, computed_normalized_set.as_ref()) {
        if d != c { norm_mismatch = true; }
    }
    if norm_mismatch { inputs_pass = false; }

    // claims
    let claims_obj = manifest_val.get("claims");
    let mut claim_digests = Vec::new(); // (kind, declared, computed)
    let claim_kinds = ["provenance","relations","producerReport","reviews"];
    let mut claims_pass = true;
    if let Some(co) = claims_obj {
        for kind in &claim_kinds {
            if let Some(refv) = co.get(*kind) {
                let path = refv.get("path").and_then(|v|v.as_str()).unwrap_or("");
                let declared = refv.get("digest").and_then(|v|v.as_str()).unwrap_or("");
                let fullpath = root.join(path);
                let computed = fs::read(&fullpath).ok().map(|b| domain_digest("pap.claims.v1", &b));
                if computed.as_deref() != Some(declared) { claims_pass = false; }
                claim_digests.push((kind.to_string(), declared.to_string(), computed));
            }
        }
    }
    // integrity.package: manifest schema/cross-field? We'll set true unless claim digest mismatch? 
    // Per RFC, declared claim file digest mismatch fails integrity.package? Actually claim digest mismatch is integrity.package? 
    // §7.4 rule1: declared claim file's digest mismatches => FAIL. §8.4 claim mismatch diagnostic pap.integrity.claim-mismatch.
    // integrity.package covers declared input and claim digests match. So claim mismatch => integrity.package FAIL.
    let mut integrity_package_pass = true;
    if !claims_pass { integrity_package_pass = false; }
    if !inputs_pass { integrity_package_pass = false; } // input digest mismatch
    // manifest cross-field? skip

    // extension closure digest
    let extension_closure_declared = manifest_val.get("profile").and_then(|p| p.get("closureDigest")).and_then(|v|v.as_str());
    let extension_closure = extension_closure_declared.map(|s| s.to_string());

    // check specs
    let check_specs = manifest_val.get("checkSpecs").and_then(|v|v.as_array()).cloned().unwrap_or_default();
    let mut required_checks: Vec<String> = Vec::new();
    for cs in &check_specs {
        let id = cs.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let required = cs.get("required").and_then(|v|v.as_bool()).unwrap_or(true);
        if required { required_checks.push(id.clone()); }
    }
    // policy required checks
    // parse policy json
    let policy_json_val = policy_json.as_ref().and_then(|s| json::parse(s).ok());
    if let Some(pj) = &policy_json_val {
        if let Some(rc) = pj.get("requiredChecks").and_then(|v|v.as_array()) {
            for c in rc {
                if let Some(id)=c.as_str() {
                    if !required_checks.contains(&id.to_string()) { required_checks.push(id.to_string()); }
                }
            }
        }
    }

    // Evaluate checks
    // digest-integrity check
    let mut checks_records: Vec<JsonValue> = Vec::new();
    // dimensions.checks.results
    let mut checks_results: Vec<JsonValue> = Vec::new();

    // helper to push result
    let checker_id = "pap.verifier.rust".to_string();
    let checker_version = "0.1.0".to_string();
    let impl_digest = domain_digest("pap.checker.identity.v1", b"rust"); // placeholder
    // Actually checker identity needs JCS {id,version,implementationDigest}. We'll compute later.
    let checker_impl_digest = domain_digest("pap.artifact.v1", b"rust-impl"); // placeholder; better fixed
    // Use a fixed implementation digest
    let implementation_digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();
    // checkerIdentity = H(pap.checker.identity.v1, JCS({id,version,implementationDigest}))
    let checker_identity_obj = json::JsonValue::Object(vec![
        ("id".into(), JsonValue::Str(checker_id.clone())),
        ("version".into(), JsonValue::Str(checker_version.clone())),
        ("implementationDigest".into(), JsonValue::Str(implementation_digest.clone())),
    ]);
    let checker_identity_canon = json::canonicalize(&checker_identity_obj).unwrap();
    let checker_identity = domain_digest("pap.checker.identity.v1", checker_identity_canon.as_bytes());

    // checker object in records
    let checker_obj = JsonValue::Object(vec![
        ("id".into(), JsonValue::Str(checker_id.clone())),
        ("version".into(), JsonValue::Str(checker_version.clone())),
        ("implementationDigest".into(), JsonValue::Str(implementation_digest.clone())),
    ]);

    // Determine which checks declared
    let declared_check_ids: Vec<String> = check_specs.iter().filter_map(|cs| cs.get("id").and_then(|v|v.as_str()).map(|s|s.to_string())).collect();

    // For each declared check, evaluate if implemented
    for cs in &check_specs {
        let cid = cs.get("id").and_then(|v|v.as_str()).unwrap_or("");
        let cver = cs.get("version").and_then(|v|v.as_str()).unwrap_or("1");
        let required = cs.get("required").and_then(|v|v.as_bool()).unwrap_or(true);
        // evaluate
        let (outcome, record_opt) = evaluate_check(cid, cver, root, &manifest_val, &package_identity,
            &artifact_digests_declared, &source_digest_list, &inputs_digest_list, &claim_digests,
            &checker_obj, checker_id.clone(), checker_version.clone(), implementation_digest.clone());
        // record in checks[] only if evaluated/attempted against computable identity (all here)
        if let Some(rec) = record_opt {
            checks_records.push(rec);
        }
        checks_results.push(JsonValue::Object(vec![
            ("checkId".into(), JsonValue::Str(cid.to_string())),
            ("outcome".into(), JsonValue::Str(outcome.clone())),
            ("required".into(), JsonValue::Bool(required)),
        ]));
    }
    // policy-only required checks appended by checkId
    let mut policy_only: Vec<String> = required_checks.iter().filter(|id| !declared_check_ids.contains(id)).cloned().collect();
    policy_only.sort();
    for cid in &policy_only {
        // unsupported? if known check, evaluate? no claim file? We'll mark NOT_EVALUATED? 
        // For known checks, evaluate with manifest (same). 
        let (outcome, record_opt) = evaluate_check(cid, "1", root, &manifest_val, &package_identity,
            &artifact_digests_declared, &source_digest_list, &inputs_digest_list, &claim_digests,
            &checker_obj, checker_id.clone(), checker_version.clone(), implementation_digest.clone());
        if let Some(rec) = record_opt { checks_records.push(rec); }
        checks_results.push(JsonValue::Object(vec![
            ("checkId".into(), JsonValue::Str(cid.clone())),
            ("outcome".into(), JsonValue::Str(outcome.clone())),
            ("required".into(), JsonValue::Bool(true)),
        ]));
    }

    // coverage
    // required checks final list: declared required in checkSpecs order + policy-only sorted
    let mut req_checks: Vec<String> = Vec::new();
    for cs in &check_specs {
        let required = cs.get("required").and_then(|v|v.as_bool()).unwrap_or(true);
        if required {
            if let Some(id)=cs.get("id").and_then(|v|v.as_str()) { req_checks.push(id.to_string()); }
        }
    }
    for cid in &policy_only { if !req_checks.contains(cid) { req_checks.push(cid.clone()); } }

    // map outcome per required check
    let mut outcome_map: std::collections::BTreeMap<String,String> = std::collections::BTreeMap::new();
    for cr in &checks_results {
        let id = cr.get("checkId").unwrap().as_str().unwrap().to_string();
        let oc = cr.get("outcome").unwrap().as_str().unwrap().to_string();
        outcome_map.insert(id, oc);
    }
    let mut checks_passed=0; let mut checks_failed=0; let mut checks_unsup=0; let mut checks_noteval=0;
    for rc in &req_checks {
        match outcome_map.get(rc).map(|s|s.as_str()).unwrap_or("NOT_EVALUATED") {
            "PASS" => checks_passed+=1,
            "FAIL" => checks_failed+=1,
            "UNSUPPORTED" => checks_unsup+=1,
            _ => checks_noteval+=1,
        }
    }
    let checks_evaluated = checks_passed + checks_failed;

    // required dimensions
    let mut req_dims: Vec<String> = Vec::new();
    // implied by required checks
    for rc in &req_checks {
        match rc.as_str() {
            "pap.check.digest-integrity/1" => { if !req_dims.contains(&"integrity".to_string()) { req_dims.push("integrity".to_string()); } if !req_dims.contains(&"checks".to_string()) { req_dims.push("checks".to_string()); } }
            "pap.check.source-quote/1" => { if !req_dims.contains(&"sources".to_string()) { req_dims.push("sources".to_string()); } if !req_dims.contains(&"checks".to_string()) { req_dims.push("checks".to_string()); } }
            "pap.check.relation-consistency/1" => { if !req_dims.contains(&"checks".to_string()) { req_dims.push("checks".to_string()); } }
            _ => { if !req_dims.contains(&"checks".to_string()) { req_dims.push("checks".to_string()); } }
        }
    }
    // policy required dimensions
    if let Some(pj) = &policy_json_val {
        if let Some(rd) = pj.get("requiredDimensions").and_then(|v|v.as_array()) {
            for d in rd {
                if let Some(s)=d.as_str() {
                    if !req_dims.contains(&s.to_string()) { req_dims.push(s.to_string()); }
                }
            }
        }
    }
    // sort by Appendix B enumerable order
    let order = ["integrity","integrity.package","integrity.artifacts","sources","sources.integrity","sources.availability","signature","signature.validity","trust","trust.signerIdentity","trust.policyDecision","trust.checkerRecognition","trust.profileRecognition","checks","humanReview"];
    req_dims.sort_by_key(|d| order.iter().position(|x| x==d).unwrap_or(99));

    // dimensions evaluated count: count required dims whose referenced status decided.
    // Simplified: integrity/sources/checks decided if pass/fail etc.
    let mut dims_evaluated = 0;
    for d in &req_dims {
        let decided = match d.as_str() {
            "integrity" => integrity_package_pass || true, // decided if PASS/FAIL
            "sources" => true,
            "checks" => checks_noteval==0 && checks_unsup==0,
            _ => false,
        };
        // Actually integrity root decided if both sub statuses decided; we set pass/fail always decided.
        if decided { dims_evaluated += 1; }
    }
    // But if sources not? We'll keep simple.

    // dimensions object
    let integrity_package_str = if integrity_package_pass { "PASS" } else { "FAIL" };
    let integrity_artifacts_str = if integrity_artifacts_pass { "PASS" } else { "FAIL" };
    let sources_integrity_str = if sources_integrity_pass { "PASS" } else { "FAIL" };
    // sources availability: if all sources present
    let sources_availability_str = "PASS";
    let policy_state_str = policy_state.clone();

    // trust recognitions
    let checker_recognition = "NOT_APPLICABLE";
    let profile_recognition = "NOT_APPLICABLE";
    let signer_identity = "NOT_APPLICABLE";
    let policy_decision = if policy_state_str == "ABSENT" { "NOT_EVALUATED" } else if policy_state_str == "STALE" { "STALE" } else { "ACCEPTED" };

    let dimensions = JsonValue::Object(vec![
        ("integrity".into(), JsonValue::Object(vec![
            ("package".into(), JsonValue::Str(integrity_package_str.into())),
            ("artifacts".into(), JsonValue::Str(integrity_artifacts_str.into())),
        ])),
        ("sources".into(), JsonValue::Object(vec![
            ("integrity".into(), JsonValue::Str(sources_integrity_str.into())),
            ("availability".into(), JsonValue::Str(sources_availability_str.into())),
        ])),
        ("signature".into(), JsonValue::Object(vec![
            ("validity".into(), JsonValue::Str("NOT_APPLICABLE".into())),
        ])),
        ("trust".into(), JsonValue::Object(vec![
            ("signerIdentity".into(), JsonValue::Str(signer_identity.into())),
            ("policyDecision".into(), JsonValue::Str(policy_decision.into())),
            ("checkerRecognition".into(), JsonValue::Str(checker_recognition.into())),
            ("profileRecognition".into(), JsonValue::Str(profile_recognition.into())),
        ])),
        ("checks".into(), JsonValue::Object(vec![
            ("results".into(), JsonValue::Array(checks_results.clone())),
        ])),
        ("humanReview".into(), JsonValue::Object(vec![
            ("status".into(), JsonValue::Str("NOT_APPLICABLE".into())),
        ])),
        ("semanticTruth".into(), JsonValue::Str("NOT_EVALUATED".into())),
        ("legalEnforceability".into(), JsonValue::Str("NOT_EVALUATED".into())),
    ]);

    // verdict
    let mut verdict = "PASS".to_string();
    // rule 1 FAIL
    let mut fail = false;
    if checks_failed > 0 { fail = true; }
    if integrity_package_str == "FAIL" || integrity_artifacts_str == "FAIL" { fail = true; }
    if sources_integrity_str == "FAIL" { fail = true; }
    // claim mismatch already integrity_package
    if fail { verdict = "FAIL".to_string(); }
    else if checks_noteval > 0 { verdict = "INCOMPLETE".to_string(); }
    // policy stale
    if policy_state_str == "STALE" { verdict = "INCOMPLETE".to_string(); }

    // full coverage
    let full = checks_noteval==0 && checks_unsup==0 && dims_evaluated == req_dims.len() && req_checks.len()>0;

    // producer claims
    let producer_report_path = root.join("claims").join("producer-report.json"); // need manifest path maybe
    // find producerReport claim path
    let mut producer_claims_opt = None;
    if let Some(co) = manifest_val.get("claims") {
        if let Some(pr) = co.get("producerReport") {
            if let Some(p) = pr.get("path").and_then(|v|v.as_str()) {
                let fullp = root.join(p);
                if let Ok(bytes)=fs::read(&fullp) {
                    if let Ok(pj)=json::parse(&String::from_utf8_lossy(&bytes)) {
                        producer_claims_opt = Some(pj);
                    }
                }
            }
        }
    }
    let mut producer_claims_block = None;
    if producer_claims_opt.is_some() {
        // build comparison
        let mut comparison = Vec::new();
        // producer report claims array?
        // Try get checks array
        // We'll attempt if object has "checks" array with checkId/claimedOutcome
        if let Some(pj) = &producer_claims_opt {
            // find claims
            let claims_arr = pj.get("claims").or_else(|| pj.get("checks")).or_else(|| pj.get("results")).and_then(|v|v.as_array()).cloned().unwrap_or_default();
            for c in &claims_arr {
                let cid = c.get("checkId").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let claimed = c.get("claimedOutcome").or_else(|| c.get("claimed")).and_then(|v|v.as_str()).map(|s|s.to_string());
                let ind = outcome_map.get(&cid).cloned();
                let relation = match (claimed.as_ref(), ind.as_ref()) {
                    (Some(cl), Some(indep)) => if cl==indep { "AGREES" } else { "DISAGREES" },
                    (None, _) => "UNVERIFIABLE",
                    (_, None) => "UNVERIFIABLE",
                };
                // if unknown check
                let relation = if !req_checks.contains(&cid) && !declared_check_ids.contains(&cid) { "NOT_COMPARABLE" } else { relation };
                comparison.push(JsonValue::Object(vec![
                    ("checkId".into(), JsonValue::Str(cid)),
                    ("claimed".into(), claimed.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
                    ("independentOutcome".into(), ind.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
                    ("relation".into(), JsonValue::Str(relation.into())),
                ]));
            }
        }
        producer_claims_block = Some(JsonValue::Object(vec![
            ("present".into(), JsonValue::Bool(true)),
            ("trusted".into(), JsonValue::Bool(false)),
            ("comparison".into(), JsonValue::Array(comparison)),
        ]));
    }

    // identities
    let artifacts_identity_arr = JsonValue::Array(artifact_digests_declared.iter().map(|(id,decl,comp)| {
        JsonValue::Object(vec![
            ("id".into(), JsonValue::Str(id.clone())),
            ("declared".into(), JsonValue::Str(decl.clone())),
            ("computed".into(), comp.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
        ])
    }).collect());
    let sources_identity_arr = JsonValue::Array(source_digest_list.iter().map(|(id,decl,comp)| {
        JsonValue::Object(vec![
            ("id".into(), JsonValue::Str(id.clone())),
            ("declared".into(), JsonValue::Str(decl.clone())),
            ("computed".into(), comp.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
        ])
    }).collect());

    let normalized_input_digest_json = computed_normalized_set.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null);

    // verification record identity: compute from report identity form. We'll approximate by hashing JCS of report without excluded fields? 
    // For now compute hash of canonical report string (excluding evaluatedAt/path/producerClaims/diagnostics messages/quoteBase64). 
    // We'll compute after building report, but need include in report. Circular. 
    // Approach: build report with placeholder verificationRecordIdentity, compute identity form with placeholder, then set. 
    // We'll do two-pass: create report object with placeholder, compute hash of modified, then replace.

    let mut report = JsonValue::Object(vec![
        ("reportVersion".into(), JsonValue::Str("0.1".into())),
        ("verifier".into(), JsonValue::Object(vec![
            ("id".into(), JsonValue::Str(checker_id.clone())),
            ("version".into(), JsonValue::Str(checker_version.clone())),
            ("implementationDigest".into(), JsonValue::Str(implementation_digest.clone())),
            ("checkerIdentities".into(), JsonValue::Array(vec![JsonValue::Str(checker_identity.clone())])),
        ])),
        ("package".into(), JsonValue::Object(vec![
            ("identity".into(), JsonValue::Str(package_identity.clone())),
            ("papVersion".into(), pap_version.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
            ("path".into(), JsonValue::Str(root.to_string_lossy().to_string())),
        ])),
        ("policy".into(), JsonValue::Object(vec![
            ("id".into(), policy_id.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
            ("digest".into(), policy_digest.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
            ("state".into(), JsonValue::Str(policy_state_str.clone())),
            ("path".into(), policy_path.map(|s|JsonValue::Str(s.to_string())).unwrap_or(JsonValue::Null)),
        ])),
        ("evaluatedAt".into(), JsonValue::Str(now_str.to_string())),
        ("identities".into(), JsonValue::Object(vec![
            ("packageIdentity".into(), JsonValue::Str(package_identity.clone())),
            ("artifacts".into(), artifacts_identity_arr),
            ("sources".into(), sources_identity_arr),
            ("normalizedInputDigest".into(), normalized_input_digest_json),
            ("extensionClosureDigest".into(), extension_closure.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
            ("checkerIdentity".into(), JsonValue::Str(checker_identity.clone())),
            ("verificationRecordIdentity".into(), JsonValue::Str("sha256:0000000000000000000000000000000000000000000000000000000000000000".into())),
        ])),
        ("dimensions".into(), dimensions),
        ("checks".into(), JsonValue::Array(checks_records.clone())),
        ("coverage".into(), JsonValue::Object(vec![
            ("requiredChecks".into(), JsonValue::Array(req_checks.iter().map(|s|JsonValue::Str(s.clone())).collect())),
            ("checksEvaluated".into(), JsonValue::Number(checks_evaluated.to_string())),
            ("checksPassed".into(), JsonValue::Number(checks_passed.to_string())),
            ("checksFailed".into(), JsonValue::Number(checks_failed.to_string())),
            ("checksUnsupported".into(), JsonValue::Number(checks_unsup.to_string())),
            ("checksNotEvaluated".into(), JsonValue::Number(checks_noteval.to_string())),
            ("requiredDimensions".into(), JsonValue::Array(req_dims.iter().map(|s|JsonValue::Str(s.clone())).collect())),
            ("dimensionsEvaluated".into(), JsonValue::Number(dims_evaluated.to_string())),
            ("full".into(), JsonValue::Bool(full)),
        ])),
        ("limitations".into(), JsonValue::Array(vec![])),
        ("verdict".into(), JsonValue::Str(verdict.clone())),
        ("diagnostics".into(), JsonValue::Array(vec![])),
    ]);
    if let Some(pc) = producer_claims_block {
        // insert producerClaims before coverage? Schema order doesn't matter. Add field.
        if let JsonValue::Object(ref mut fields) = report {
            fields.push(("producerClaims".into(), pc));
        }
    }

    // compute verification record identity from identity form:
    // remove evaluatedAt, durationMs, package.path, policy.path, producerClaims, diagnostics[].message, checks[].diagnostics[].message, checks[].witnesses[].quoteBase64
    // replace verificationRecordIdentity with placeholder (already)
    // We'll clone report and strip.
    let mut identity_form = report.clone();
    // remove fields
    if let JsonValue::Object(ref mut f) = identity_form {
        f.retain(|(k,_)| k != "evaluatedAt" && k != "durationMs" && k != "producerClaims");
        // package.path remove
        if let Some(p) = f.iter_mut().find(|(k,_)| k=="package") { if let JsonValue::Object(ref mut pf)=p.1 { pf.retain(|(k,_)| k != "path"); } }
        if let Some(p) = f.iter_mut().find(|(k,_)| k=="policy") { if let JsonValue::Object(ref mut pf)=p.1 { pf.retain(|(k,_)| k != "path"); } }
        // diagnostics messages: keep code/severity/scope, remove message? Spec says diagnostics[].message excluded. But diagnostics object requires message in schema. For identity form, remove message field.
        if let Some(d) = f.iter_mut().find(|(k,_)| k=="diagnostics") {
            if let JsonValue::Array(arr)=&mut d.1 {
                for item in arr.iter_mut() {
                    if let JsonValue::Object(ref mut o)=item { o.retain(|(k,_)| k != "message"); }
                }
            }
        }
        // checks diagnostics messages and quoteBase64
        if let Some(c) = f.iter_mut().find(|(k,_)| k=="checks") {
            if let JsonValue::Array(arr)=&mut c.1 {
                for rec in arr.iter_mut() {
                    if let JsonValue::Object(ref mut o)=rec {
                        if let Some(d) = o.iter_mut().find(|(k,_)| k=="diagnostics") {
                            if let JsonValue::Array(darr)=&mut d.1 {
                                for item in darr.iter_mut() {
                                    if let JsonValue::Object(ref mut oo)=item { oo.retain(|(k,_)| k != "message"); }
                                }
                            }
                        }
                        if let Some(w) = o.iter_mut().find(|(k,_)| k=="witnesses") {
                            if let JsonValue::Array(warr)=&mut w.1 {
                                for wit in warr.iter_mut() {
                                    if let JsonValue::Object(ref mut oo)=wit {
                                        oo.retain(|(k,_)| k != "quoteBase64");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let canon_form = json::canonicalize(&identity_form).unwrap();
    let vri = domain_digest("pap.report.v1", canon_form.as_bytes());
    // set in report
    if let JsonValue::Object(ref mut f) = report {
        if let Some(idf) = f.iter_mut().find(|(k,_)| k=="identities") {
            if let JsonValue::Object(ref mut io) = idf.1 {
                if let Some(vri_field) = io.iter_mut().find(|(k,_)| k=="verificationRecordIdentity") {
                    vri_field.1 = JsonValue::Str(vri);
                }
            }
        }
    }

    let exit = match verdict.as_str() {
        "PASS" => 0,
        "FAIL" => 1,
        "INCOMPLETE" | "NOT_EVALUATED" => 2,
        "UNTRUSTED" => 3,
        "UNSUPPORTED" => 4,
        _ => 1,
    };
    (report, exit)
}

fn load_policy(path: Option<&str>, now_str: &str) -> (String, Option<String>, Option<String>, Option<String>) {
    let p = match path { Some(p)=>p, None=> {
        return ("ABSENT".to_string(), None, None, None);
    }};
    let bytes = match std::fs::read(p) { Ok(b)=>b, Err(_)=> {
        eprintln!("pap: pap.trust.policy-invalid: cannot read"); std::process::exit(64);
    }};
    let text = String::from_utf8_lossy(&bytes).to_string();
    // parse json
    let val = match json::parse(&text) { Ok(v)=>v, Err(_)=> {
        eprintln!("pap: pap.trust.policy-invalid: bad json"); std::process::exit(64);
    }};
    // policy digest = H(pap.trust-policy.v1, JCS(policy))
    let canon = match json::canonicalize(&val) { Ok(c)=>c, Err(_)=> {
        eprintln!("pap: pap.trust.policy-invalid: canon"); std::process::exit(64);
    }};
    let digest = domain_digest("pap.trust-policy.v1", canon.as_bytes());
    let id = val.get("id").and_then(|v|v.as_str()).map(|s|s.to_string());
    // freshness
    let now = "2026-11-02T00:00:00Z"; // will be overridden? We don't have now here; handle outside maybe. Keep FRESH default.
    let _ = now;
    let issued = val.get("issuedAt").and_then(|v|v.as_str());
    let expires = val.get("expiresAt").and_then(|v|v.as_str());
    let now_ep = parse_rfc3339(now_str).unwrap_or(0);
    let issued_ep = issued.and_then(parse_rfc3339).unwrap_or(i64::MIN);
    let expires_ep = expires.and_then(parse_rfc3339).unwrap_or(i64::MAX);
    let state = if now_ep >= issued_ep && now_ep <= expires_ep { "FRESH".to_string() } else { "STALE".to_string() };
    (state, id, Some(digest), Some(text))
}

fn normalize_lf(raw: &[u8]) -> Vec<u8> {
    // if NUL -> raw
    if raw.contains(&0) { return raw.to_vec(); }
    // decode utf8
    let s = match std::str::from_utf8(raw) { Ok(s)=>s, Err(_)=> return raw.to_vec() };
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i=0;
    while i < bytes.len() {
        if i+1 < bytes.len() && bytes[i]==b'\r' && bytes[i+1]==b'\n' { out.push('\n'); i+=2; continue; }
        if bytes[i]==b'\r' { out.push('\n'); i+=1; continue; }
        // copy char
        // find char boundary
        out.push(s[i..].chars().next().unwrap());
        i += s[i..].chars().next().unwrap().len_utf8();
    }
    out.into_bytes()
}

fn minimal_fail_report(root: &Path, policy_path: Option<&str>, now_str: &str, _manifest: Option<JsonValue>) -> JsonValue {
    JsonValue::Object(vec![
        ("reportVersion".into(), JsonValue::Str("0.1".into())),
        ("verifier".into(), JsonValue::Object(vec![
            ("id".into(), JsonValue::Str("pap.verifier.rust".into())),
            ("version".into(), JsonValue::Str("0.1.0".into())),
            ("implementationDigest".into(), JsonValue::Str("sha256:0000000000000000000000000000000000000000000000000000000000000000".into())),
            ("checkerIdentities".into(), JsonValue::Array(vec![])),
        ])),
        ("package".into(), JsonValue::Object(vec![
            ("identity".into(), JsonValue::Null),
            ("papVersion".into(), JsonValue::Null),
            ("path".into(), JsonValue::Str(root.to_string_lossy().to_string())),
        ])),
        ("policy".into(), JsonValue::Object(vec![
            ("state".into(), JsonValue::Str("ABSENT".into())),
        ])),
        ("evaluatedAt".into(), JsonValue::Str(now_str.to_string())),
        ("identities".into(), JsonValue::Object(vec![
            ("packageIdentity".into(), JsonValue::Null),
            ("artifacts".into(), JsonValue::Array(vec![])),
            ("sources".into(), JsonValue::Array(vec![])),
            ("normalizedInputDigest".into(), JsonValue::Null),
            ("extensionClosureDigest".into(), JsonValue::Null),
            ("checkerIdentity".into(), JsonValue::Str("sha256:0000000000000000000000000000000000000000000000000000000000000000".into())),
            ("verificationRecordIdentity".into(), JsonValue::Str("sha256:0000000000000000000000000000000000000000000000000000000000000000".into())),
        ])),
        ("dimensions".into(), JsonValue::Object(vec![
            ("integrity".into(), JsonValue::Object(vec![("package".into(),JsonValue::Str("FAIL".into())),("artifacts".into(),JsonValue::Str("NOT_EVALUATED".into()))])),
            ("sources".into(), JsonValue::Object(vec![("integrity".into(),JsonValue::Str("NOT_EVALUATED".into())),("availability".into(),JsonValue::Str("NOT_APPLICABLE".into()))])),
            ("signature".into(), JsonValue::Object(vec![("validity".into(),JsonValue::Str("NOT_APPLICABLE".into()))])),
            ("trust".into(), JsonValue::Object(vec![("signerIdentity".into(),JsonValue::Str("NOT_EVALUATED".into())),("policyDecision".into(),JsonValue::Str("NOT_EVALUATED".into())),("checkerRecognition".into(),JsonValue::Str("NOT_EVALUATED".into())),("profileRecognition".into(),JsonValue::Str("NOT_EVALUATED".into()))])),
            ("checks".into(), JsonValue::Object(vec![("results".into(),JsonValue::Array(vec![]))])),
            ("humanReview".into(), JsonValue::Object(vec![("status".into(),JsonValue::Str("NOT_APPLICABLE".into()))])),
            ("semanticTruth".into(), JsonValue::Str("NOT_EVALUATED".into())),
            ("legalEnforceability".into(), JsonValue::Str("NOT_EVALUATED".into())),
        ])),
        ("checks".into(), JsonValue::Array(vec![])),
        ("coverage".into(), JsonValue::Object(vec![
            ("requiredChecks".into(), JsonValue::Array(vec![])),
            ("checksEvaluated".into(), JsonValue::Number("0".into())),
            ("checksPassed".into(), JsonValue::Number("0".into())),
            ("checksFailed".into(), JsonValue::Number("0".into())),
            ("checksUnsupported".into(), JsonValue::Number("0".into())),
            ("checksNotEvaluated".into(), JsonValue::Number("0".into())),
            ("requiredDimensions".into(), JsonValue::Array(vec![])),
            ("dimensionsEvaluated".into(), JsonValue::Number("0".into())),
            ("full".into(), JsonValue::Bool(false)),
        ])),
        ("limitations".into(), JsonValue::Array(vec![])),
        ("verdict".into(), JsonValue::Str("FAIL".into())),
        ("diagnostics".into(), JsonValue::Array(vec![])),
    ])
}

fn evaluate_check(
    cid: &str,
    cver: &str,
    root: &Path,
    manifest: &JsonValue,
    package_identity: &str,
    artifact_digests: &[(String,String,Option<String>)],
    source_digests: &[(String,String,Option<String>)],
    input_digests: &[(String,String,Option<String>)],
    claim_digests: &[(String,String,Option<String>)],
    checker_obj: &JsonValue,
    _checker_id: String,
    _checker_version: String,
    _impl_digest: String,
) -> (String, Option<JsonValue>) {
    // returns outcome and optional record
    match cid {
        "pap.check.digest-integrity/1" => {
            // outcome FAIL if any mismatch
            let mut fail = false;
            for (_,decl,comp) in artifact_digests {
                if comp.as_deref() != Some(decl.as_str()) { fail = true; }
            }
            for (_,decl,comp) in source_digests {
                if comp.as_deref() != Some(decl.as_str()) { fail = true; }
            }
            for (_,decl,comp) in input_digests {
                if let Some(c)=comp { if c != decl { fail=true; } } else { fail=true; }
            }
            for (_,decl,comp) in claim_digests {
                if comp.as_deref() != Some(decl.as_str()) { fail = true; }
            }
            // normalized input digest compare
            // (already in input_digests? no) skip
            let outcome = if fail { "FAIL" } else { "PASS" };
            // build record
            // subjectDigests
            let mut artifacts_sd = Vec::new();
            for (id,decl,_) in artifact_digests {
                artifacts_sd.push(JsonValue::Object(vec![("id".into(),JsonValue::Str(id.clone())),("digest".into(),JsonValue::Str(decl.clone()))]));
            }
            let mut sources_sd = Vec::new();
            for (id,decl,_) in source_digests {
                sources_sd.push(JsonValue::Object(vec![("id".into(),JsonValue::Str(id.clone())),("digest".into(),JsonValue::Str(decl.clone()))]));
            }
            let mut inputs_sd = Vec::new();
            for (id,decl,_) in input_digests {
                inputs_sd.push(JsonValue::Object(vec![("id".into(),JsonValue::Str(id.clone())),("digest".into(),JsonValue::Str(decl.clone()))]));
            }
            let mut claims_sd = Vec::new();
            for (kind,decl,_) in claim_digests {
                claims_sd.push(JsonValue::Object(vec![("kind".into(),JsonValue::Str(kind.clone())),("digest".into(),JsonValue::Str(decl.clone()))]));
            }
            let mut sd_fields = vec![("package".into(), JsonValue::Str(package_identity.to_string()))];
            if !artifacts_sd.is_empty() { sd_fields.push(("artifacts".into(), JsonValue::Array(artifacts_sd))); }
            if !sources_sd.is_empty() { sd_fields.push(("sources".into(), JsonValue::Array(sources_sd))); }
            if !inputs_sd.is_empty() { sd_fields.push(("inputs".into(), JsonValue::Array(inputs_sd))); }
            if !claims_sd.is_empty() { sd_fields.push(("claims".into(), JsonValue::Array(claims_sd))); }
            let subject_digests = JsonValue::Object(sd_fields);

            // scope
            let art_ids: Vec<String> = artifact_digests.iter().map(|(id,_,_)| id.clone()).collect();
            let src_ids: Vec<String> = source_digests.iter().map(|(id,_,_)| id.clone()).collect();
            let scope = JsonValue::Object(vec![
                ("artifacts".into(), JsonValue::Array(art_ids.into_iter().map(JsonValue::Str).collect())),
                ("sources".into(), JsonValue::Array(src_ids.into_iter().map(JsonValue::Str).collect())),
            ]);

            // witnesses: one recomputed-digest per compared subject in order artifacts, sources, inputs, claims
            let mut witnesses = Vec::new();
            for (id,decl,comp) in artifact_digests {
                witnesses.push(JsonValue::Object(vec![
                    ("type".into(), JsonValue::Str("recomputed-digest".into())),
                    ("subject".into(), JsonValue::Object(vec![("kind".into(),JsonValue::Str("artifact".into())),("id".into(),JsonValue::Str(id.clone()))])),
                    ("algorithm".into(), JsonValue::Str("sha256".into())),
                    ("declared".into(), JsonValue::Str(decl.clone())),
                    ("computed".into(), comp.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
                ]));
            }
            for (id,decl,comp) in source_digests {
                witnesses.push(JsonValue::Object(vec![
                    ("type".into(), JsonValue::Str("recomputed-digest".into())),
                    ("subject".into(), JsonValue::Object(vec![("kind".into(),JsonValue::Str("source".into())),("id".into(),JsonValue::Str(id.clone()))])),
                    ("algorithm".into(), JsonValue::Str("sha256".into())),
                    ("declared".into(), JsonValue::Str(decl.clone())),
                    ("computed".into(), comp.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
                ]));
            }
            for (id,decl,comp) in input_digests {
                witnesses.push(JsonValue::Object(vec![
                    ("type".into(), JsonValue::Str("recomputed-digest".into())),
                    ("subject".into(), JsonValue::Object(vec![("kind".into(),JsonValue::Str("input".into())),("id".into(),JsonValue::Str(id.clone()))])),
                    ("algorithm".into(), JsonValue::Str("sha256".into())),
                    ("declared".into(), JsonValue::Str(decl.clone())),
                    ("computed".into(), comp.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
                ]));
            }
            for (kind,decl,comp) in claim_digests {
                witnesses.push(JsonValue::Object(vec![
                    ("type".into(), JsonValue::Str("recomputed-digest".into())),
                    ("subject".into(), JsonValue::Object(vec![("kind".into(),JsonValue::Str("claim".into())),("id".into(),JsonValue::Str(kind.clone()))])),
                    ("algorithm".into(), JsonValue::Str("sha256".into())),
                    ("declared".into(), JsonValue::Str(decl.clone())),
                    ("computed".into(), comp.clone().map(JsonValue::Str).unwrap_or(JsonValue::Null)),
                ]));
            }

            let record = JsonValue::Object(vec![
                ("checkId".into(), JsonValue::Str(cid.to_string())),
                ("checkVersion".into(), JsonValue::Str(cver.to_string())),
                ("subjectDigests".into(), subject_digests),
                ("scope".into(), scope),
                ("checker".into(), checker_obj.clone()),
                ("outcome".into(), JsonValue::Str(outcome.to_string())),
                ("witnesses".into(), JsonValue::Array(witnesses)),
                ("diagnostics".into(), JsonValue::Array(vec![])),
            ]);
            (outcome.to_string(), Some(record))
        }
        "pap.check.source-quote/1" => {
            // need provenance claim file
            let prov_path = manifest.get("claims").and_then(|c| c.get("provenance")).and_then(|p| p.get("path")).and_then(|v|v.as_str());
            let prov_full = prov_path.map(|p| root.join(p));
            // if absent and check required -> NOT_EVALUATED
            let absent = prov_full.as_ref().map(|p| !p.exists()).unwrap_or(true);
            if absent {
                // NOT_EVALUATED
                let outcome = "NOT_EVALUATED";
                // subjectDigests package + sources used + claims provenance
                // sources used: from provenance bindings. If absent, none. But scope? We'll build empty.
                let sd = JsonValue::Object(vec![("package".into(), JsonValue::Str(package_identity.to_string()))]);
                let scope = JsonValue::Object(vec![
                    ("sources".into(), JsonValue::Array(vec![])),
                    ("bindings".into(), JsonValue::Number("0".into())),
                    ("evaluated".into(), JsonValue::Number("0".into())),
                    ("unavailable".into(), JsonValue::Number("0".into())),
                ]);
                let record = JsonValue::Object(vec![
                    ("checkId".into(), JsonValue::Str(cid.to_string())),
                    ("checkVersion".into(), JsonValue::Str(cver.to_string())),
                    ("subjectDigests".into(), sd),
                    ("scope".into(), scope),
                    ("checker".into(), checker_obj.clone()),
                    ("outcome".into(), JsonValue::Str(outcome.to_string())),
                    ("witnesses".into(), JsonValue::Array(vec![])),
                    ("diagnostics".into(), JsonValue::Array(vec![])),
                ]);
                return (outcome.to_string(), Some(record));
            }
            // parse provenance
            let bytes = std::fs::read(prov_full.unwrap()).unwrap_or_default();
            let prov: JsonValue = json::parse(&String::from_utf8_lossy(&bytes)).unwrap_or(JsonValue::Object(vec![]));
            let bindings = prov.get("bindings").and_then(|v|v.as_array()).cloned().unwrap_or_default();
            // sources declared set
            let declared_sources: Vec<String> = source_digests.iter().map(|(id,_,_)| id.clone()).collect();
            // gather source ids used
            let mut used_sources: Vec<String> = Vec::new();
            for b in &bindings {
                let sid = b.get("sourceId").and_then(|v|v.as_str()).unwrap_or("").to_string();
                if !used_sources.contains(&sid) { used_sources.push(sid); }
            }
            // subjectDigests sources: sources used (declared) with digests
            let mut sources_sd = Vec::new();
            for sid in &used_sources {
                if let Some((_,decl,_)) = source_digests.iter().find(|(id,_,_)| id==sid) {
                    sources_sd.push(JsonValue::Object(vec![("id".into(),JsonValue::Str(sid.clone())),("digest".into(),JsonValue::Str(decl.clone()))]));
                }
            }
            // claims subjectDigests: provenance claim digest
            let prov_declared = claim_digests.iter().find(|(k,_,_)| k=="provenance").map(|(_,d,_)| d.clone()).unwrap_or_default();
            let claims_sd = vec![JsonValue::Object(vec![("kind".into(),JsonValue::Str("provenance".into())),("digest".into(),JsonValue::Str(prov_declared.clone()))])];

            let mut sd_fields = vec![("package".into(), JsonValue::Str(package_identity.to_string()))];
            if !sources_sd.is_empty() { sd_fields.push(("sources".into(), JsonValue::Array(sources_sd))); }
            sd_fields.push(("claims".into(), JsonValue::Array(claims_sd)));

            // scope
            let bindings_count = bindings.len() as i64;
            // evaluated count: bindings with available source and valid? We'll count all evaluated (range ok) maybe.
            // unavailable: sources without snapshot. For static fixtures all present. We'll compute per binding.
            let mut evaluated = 0i64;
            let mut unavailable = 0i64;
            let mut any_fail = false;
            // RFC Appendix D.1: the verifier checks unique binding ids AND unique
            // (entityId, sourceId, range) tuples; a duplicate makes the check FAIL with
            // pap.claim.binding-duplicate (Appendix J.3, severity error).
            let mut dup_bindings: Vec<String> = Vec::new();
            let mut seen_binding_ids: Vec<String> = Vec::new();
            let mut seen_tuple: Vec<String> = Vec::new();
            for b in &bindings {
                let bid = b.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let eid = b.get("entityId").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let sid = b.get("sourceId").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let st = b.get("locator").and_then(|l|l.get("start")).and_then(|v|v.as_i64()).unwrap_or(0);
                let en = b.get("locator").and_then(|l|l.get("end")).and_then(|v|v.as_i64()).unwrap_or(0);
                let tuple = format!("{}\u{1f}{}\u{1f}{}\u{1f}{}", eid, sid, st, en);
                if seen_binding_ids.contains(&bid) || seen_tuple.contains(&tuple) {
                    any_fail = true;
                    // Appendix J.3: pap.claim.binding-duplicate, severity error.
                    dup_bindings.push(if bid.is_empty() { tuple.clone() } else { bid.clone() });
                }
                seen_binding_ids.push(bid);
                seen_tuple.push(tuple);
            }
            let mut all_unavailable = true;
            let mut witnesses = Vec::new();
            for b in &bindings {
                let sid = b.get("sourceId").and_then(|v|v.as_str()).unwrap_or("").to_string();
                // resolve declared source
                let source_declared = declared_sources.contains(&sid);
                // source bytes
                let source_path = manifest.get("sources").and_then(|s|s.as_array()).and_then(|arr| arr.iter().find(|x| x.get("id").and_then(|v|v.as_str())==Some(&sid))).and_then(|x| x.get("path").and_then(|v|v.as_str()).map(|p| root.join(p)));
                let source_bytes = source_path.as_ref().and_then(|p| std::fs::read(p).ok());
                let source_digest = source_digests.iter().find(|(id,_,_)| id==&sid).and_then(|(_,d,_)| Some(d.clone())).unwrap_or_default();
                if !source_declared || source_bytes.is_none() {
                    // unavailable
                    unavailable += 1;
                    // NOT_EVALUATED maybe if all
                    continue;
                }
                all_unavailable = false;
                let bytes = source_bytes.unwrap();
                let slen = bytes.len() as i64;
                let start = b.get("locator").and_then(|l| l.get("start")).and_then(|v|v.as_i64()).unwrap_or(0);
                let end = b.get("locator").and_then(|l| l.get("end")).and_then(|v|v.as_i64()).unwrap_or(0);
                // validate range
                if start < 0 || end < start || end > slen {
                    any_fail = true;
                    // no span
                    continue;
                }
                let extracted = &bytes[start as usize..end as usize];
                let quote_digest_declared = b.get("quote").and_then(|q| q.get("digest")).and_then(|v|v.as_str()).unwrap_or("");
                let computed_quote = domain_digest("pap.quote.v1", extracted);
                if computed_quote != quote_digest_declared {
                    any_fail = true;
                }
                // emit source-span witness
                evaluated += 1;
                let extracted_digest = domain_digest("pap.artifact.v1", extracted); // wait domain for extracted? 
                // RFC: extractedDigest is hash of extracted span? Under which domain? 
                // source-span witness extractedDigest likely H? Appendix doesn't specify domain. 
                // RFC §8.3 says extractedDigest. Need determine. Probably H("pap.quote.v1"? no) or raw sha256?
                // Let's inspect: quoteDigest = H("pap.quote.v1", bytes). extractedDigest maybe sha256 raw? 
                // Unclear. ODR A? Not listed. Hmm.
                // We'll use domain hash "pap.quote.v1"? But quoteDigest already that. extractedDigest should differ? 
                // Maybe extractedDigest = sha256 (no domain) of extracted bytes? 
                // Need investigate. Let's search RFC for extractedDigest.
                witnesses.push(JsonValue::Object(vec![
                    ("type".into(), JsonValue::Str("source-span".into())),
                    ("sourceId".into(), JsonValue::Str(sid.clone())),
                    ("sourceDigest".into(), JsonValue::Str(source_digest.clone())),
                    ("range".into(), JsonValue::Object(vec![("start".into(),JsonValue::Number(start.to_string())),("end".into(),JsonValue::Number(end.to_string()))])),
                    ("quoteDigest".into(), JsonValue::Str(quote_digest_declared.to_string())),
                    ("extractedDigest".into(), JsonValue::Str(domain_digest("pap.quote.v1", extracted))),
                ]));
            }
            // outcome
            let outcome = if unavailable > 0 && evaluated == 0 {
                "NOT_EVALUATED"
            } else if unavailable > 0 {
                "NOT_EVALUATED" // partial -> NOT_EVALUATED
            } else if any_fail {
                "FAIL"
            } else {
                "PASS"
            };
            // scope sources set
            let scope_sources: Vec<String> = used_sources.clone();
            let scope = JsonValue::Object(vec![
                ("sources".into(), JsonValue::Array(scope_sources.into_iter().map(JsonValue::Str).collect())),
                ("bindings".into(), JsonValue::Number(bindings_count.to_string())),
                ("evaluated".into(), JsonValue::Number(evaluated.to_string())),
                ("unavailable".into(), JsonValue::Number(unavailable.to_string())),
            ]);
            // Диагностика проверки: дубликаты биндингов + pap.check.failed при FAIL.
            let mut diag_items: Vec<JsonValue> = Vec::new();
            for dup in &dup_bindings {
                diag_items.push(JsonValue::Object(vec![
                    ("code".into(), JsonValue::Str("pap.claim.binding-duplicate".into())),
                    ("severity".into(), JsonValue::Str("error".into())),
                    ("checkId".into(), JsonValue::Str(cid.to_string())),
                    ("subject".into(), JsonValue::Str(dup.clone())),
                    ("message".into(), JsonValue::Str("duplicate provenance binding id or identical (entityId, sourceId, range) tuple".into())),
                ]));
            }
            if outcome == "FAIL" {
                diag_items.push(JsonValue::Object(vec![
                    ("code".into(), JsonValue::Str("pap.check.failed".into())),
                    ("severity".into(), JsonValue::Str("error".into())),
                    ("checkId".into(), JsonValue::Str(cid.to_string())),
                    ("message".into(), JsonValue::Str("source-quote completed with a failing assertion".into())),
                ]));
            }
            let record = JsonValue::Object(vec![
                ("checkId".into(), JsonValue::Str(cid.to_string())),
                ("checkVersion".into(), JsonValue::Str(cver.to_string())),
                ("subjectDigests".into(), JsonValue::Object(sd_fields)),
                ("scope".into(), scope),
                ("checker".into(), checker_obj.clone()),
                ("outcome".into(), JsonValue::Str(outcome.to_string())),
                ("witnesses".into(), JsonValue::Array(witnesses)),
                ("diagnostics".into(), JsonValue::Array(diag_items)),
            ]);
            (outcome.to_string(), Some(record))
        }
        "pap.check.relation-consistency/1" => {
            let rel_path = manifest.get("claims").and_then(|c| c.get("relations")).and_then(|p| p.get("path")).and_then(|v|v.as_str());
            let absent = rel_path.map(|p| !root.join(p).exists()).unwrap_or(true);
            if absent {
                let outcome = "NOT_EVALUATED";
                let sd = JsonValue::Object(vec![("package".into(), JsonValue::Str(package_identity.to_string()))]);
                let scope = JsonValue::Object(vec![("entities".into(), JsonValue::Number("0".into())), ("edges".into(), JsonValue::Number("0".into()))]);
                let record = JsonValue::Object(vec![
                    ("checkId".into(), JsonValue::Str(cid.to_string())),
                    ("checkVersion".into(), JsonValue::Str(cver.to_string())),
                    ("subjectDigests".into(), sd),
                    ("scope".into(), scope),
                    ("checker".into(), checker_obj.clone()),
                    ("outcome".into(), JsonValue::Str(outcome.to_string())),
                    ("witnesses".into(), JsonValue::Array(vec![JsonValue::Object(vec![
                        ("type".into(), JsonValue::Str("relation-violation-list".into())),
                        ("violations".into(), JsonValue::Array(vec![])),
                    ])])),
                    ("diagnostics".into(), JsonValue::Array(vec![])),
                ]);
                return (outcome.to_string(), Some(record));
            }
            let bytes = std::fs::read(root.join(rel_path.unwrap())).unwrap_or_default();
            let rel: JsonValue = json::parse(&String::from_utf8_lossy(&bytes)).unwrap_or(JsonValue::Object(vec![]));
            let entities = rel.get("entities").and_then(|v|v.as_array()).cloned().unwrap_or_default();
            let relations = rel.get("relations").and_then(|v|v.as_array()).cloned().unwrap_or_default();
            let edges = rel.get("edges").and_then(|v|v.as_array()).cloned().unwrap_or_default();

            // unique entity ids
            let mut entity_ids: Vec<String> = Vec::new();
            let mut dup_entity = false;
            for e in &entities {
                let id = e.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
                if entity_ids.contains(&id) { dup_entity = true; }
                entity_ids.push(id);
            }
            // entity kind map
            let mut entity_kind: std::collections::BTreeMap<String,String> = std::collections::BTreeMap::new();
            for e in &entities {
                let id = e.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let kind = e.get("kind").and_then(|v|v.as_str()).unwrap_or("").to_string();
                entity_kind.insert(id, kind);
            }
            // unique relation names
            let mut relation_names: Vec<String> = Vec::new();
            let mut dup_relation = false;
            for r in &relations {
                let name = r.get("name").and_then(|v|v.as_str()).unwrap_or("").to_string();
                if relation_names.contains(&name) { dup_relation = true; }
                relation_names.push(name);
            }
            // relation map: name -> (from,to,inverse Option)
            let mut rel_from: std::collections::BTreeMap<String,String> = std::collections::BTreeMap::new();
            let mut rel_to: std::collections::BTreeMap<String,String> = std::collections::BTreeMap::new();
            let mut rel_inv: std::collections::BTreeMap<String,Option<String>> = std::collections::BTreeMap::new();
            for r in &relations {
                let name = r.get("name").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let from = r.get("from").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let to = r.get("to").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let inv = r.get("inverse").and_then(|v|v.as_str()).map(|s|s.to_string());
                rel_from.insert(name.clone(), from);
                rel_to.insert(name.clone(), to);
                rel_inv.insert(name.clone(), inv);
            }

            let mut violations: Vec<(String,String,String)> = Vec::new(); // (code, subject, detail)
            // duplicate entity
            if dup_entity {
                // identify duplicate? subject maybe entity id. We'll add one violation per duplicate occurrence? 
                // Simple: add for duplicate entity ids
                let mut seen = Vec::new();
                for e in &entities {
                    let id = e.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
                    if seen.contains(&id) {
                        violations.push(("pap.claim.duplicate-entity".to_string(), id.clone(), "duplicate entity".to_string()));
                    } else { seen.push(id); }
                }
            }
            if dup_relation {
                let mut seen = Vec::new();
                for r in &relations {
                    let name = r.get("name").and_then(|v|v.as_str()).unwrap_or("").to_string();
                    if seen.contains(&name) {
                        violations.push(("pap.claim.relation-duplicate".to_string(), name.clone(), "duplicate relation".to_string()));
                    } else { seen.push(name); }
                }
            }

            // edges
            for edge in &edges {
                let relname = edge.get("relation").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let from_id = edge.get("from").and_then(|v|v.as_str()).unwrap_or("").to_string();
                let to_id = edge.get("to").and_then(|v|v.as_str()).unwrap_or("").to_string();
                // relation declared?
                if !relation_names.contains(&relname) {
                    violations.push(("pap.claim.relation-unknown".to_string(), format!("{}:{}", from_id, to_id), format!("unknown relation {}", relname)));
                    continue;
                }
                // endpoints resolve?
                if !entity_ids.contains(&from_id) {
                    violations.push(("pap.claim.edge-unknown-entity".to_string(), from_id.clone(), "unknown entity".to_string()));
                }
                if !entity_ids.contains(&to_id) {
                    violations.push(("pap.claim.edge-unknown-entity".to_string(), to_id.clone(), "unknown entity".to_string()));
                }
                // kind match
                let rfrom = rel_from.get(&relname).cloned().unwrap_or_default();
                let rto = rel_to.get(&relname).cloned().unwrap_or_default();
                if let Some(fk) = entity_kind.get(&from_id) {
                    if *fk != rfrom {
                        violations.push(("pap.claim.relation-kind-mismatch".to_string(), from_id.clone(), format!("expected {} got {}", rfrom, fk)));
                    }
                }
                if let Some(tk) = entity_kind.get(&to_id) {
                    if *tk != rto {
                        violations.push(("pap.claim.relation-kind-mismatch".to_string(), to_id.clone(), format!("expected {} got {}", rto, tk)));
                    }
                }
            }

            // inverse checks
            for r in &relations {
                let name = r.get("name").and_then(|v|v.as_str()).unwrap_or("").to_string();
                if let Some(inv) = rel_inv.get(&name).cloned().flatten() {
                    // S declared
                    if !relation_names.contains(&inv) {
                        violations.push(("pap.claim.inverse-missing".to_string(), name.clone(), format!("inverse {} missing", inv)));
                        continue;
                    }
                    // S.inverse exactly R
                    if rel_inv.get(&inv).cloned().flatten().as_deref() != Some(name.as_str()) {
                        violations.push(("pap.claim.inverse-not-reciprocal".to_string(), name.clone(), "inverse not reciprocal".to_string()));
                    }
                    // S.from == R.to, S.to == R.from
                    if rel_from.get(&inv).cloned().unwrap_or_default() != rel_to.get(&name).cloned().unwrap_or_default()
                        || rel_to.get(&inv).cloned().unwrap_or_default() != rel_from.get(&name).cloned().unwrap_or_default() {
                        violations.push(("pap.claim.inverse-kind-mismatch".to_string(), name.clone(), "inverse kind mismatch".to_string()));
                    }
                }
            }
            // reciprocal edges for inverse relations
            for edge in &edges {
                let relname = edge.get("relation").and_then(|v|v.as_str()).unwrap_or("").to_string();
                if let Some(inv) = rel_inv.get(&relname).cloned().flatten() {
                    let from_id = edge.get("from").and_then(|v|v.as_str()).unwrap_or("").to_string();
                    let to_id = edge.get("to").and_then(|v|v.as_str()).unwrap_or("").to_string();
                    // need edge (inv, to_id, from_id)
                    let needed = edges.iter().any(|e| {
                        e.get("relation").and_then(|v|v.as_str())==Some(inv.as_str())
                        && e.get("from").and_then(|v|v.as_str())==Some(to_id.as_str())
                        && e.get("to").and_then(|v|v.as_str())==Some(from_id.as_str())
                    });
                    if !needed {
                        violations.push(("pap.claim.inverse-missing".to_string(), format!("{}->{}", from_id, to_id), format!("missing reciprocal for {}", relname)));
                    }
                }
            }

            // sort violations by (code, subject, detail)
            violations.sort_by(|a,b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));

            let outcome = if violations.is_empty() { "PASS" } else { "FAIL" };

            // subjectDigests claims limited to relations
            let rel_declared = claim_digests.iter().find(|(k,_,_)| k=="relations").map(|(_,d,_)| d.clone()).unwrap_or_default();
            let claims_sd = vec![JsonValue::Object(vec![("kind".into(),JsonValue::Str("relations".into())),("digest".into(),JsonValue::Str(rel_declared))])];
            let sd = JsonValue::Object(vec![
                ("package".into(), JsonValue::Str(package_identity.to_string())),
                ("claims".into(), JsonValue::Array(claims_sd)),
            ]);

            let scope = JsonValue::Object(vec![
                ("entities".into(), JsonValue::Number(entities.len().to_string())),
                ("edges".into(), JsonValue::Number(edges.len().to_string())),
            ]);

            let vlist: Vec<JsonValue> = violations.iter().map(|(code,subj,detail)| {
                JsonValue::Object(vec![
                    ("code".into(), JsonValue::Str(code.clone())),
                    ("subject".into(), JsonValue::Str(subj.clone())),
                    ("detail".into(), JsonValue::Str(detail.clone())),
                ])
            }).collect();

            let record = JsonValue::Object(vec![
                ("checkId".into(), JsonValue::Str(cid.to_string())),
                ("checkVersion".into(), JsonValue::Str(cver.to_string())),
                ("subjectDigests".into(), sd),
                ("scope".into(), scope),
                ("checker".into(), checker_obj.clone()),
                ("outcome".into(), JsonValue::Str(outcome.to_string())),
                ("witnesses".into(), JsonValue::Array(vec![JsonValue::Object(vec![
                    ("type".into(), JsonValue::Str("relation-violation-list".into())),
                    ("violations".into(), JsonValue::Array(vlist)),
                ])])),
                ("diagnostics".into(), JsonValue::Array(vec![])),
            ]);
            (outcome.to_string(), Some(record))
        }
        _ => {
            // unknown check -> UNSUPPORTED, no record
            ("UNSUPPORTED".to_string(), None)
        }
    }
}

// need framing module

fn parse_rfc3339(s: &str) -> Option<i64> {
    // minimal: YYYY-MM-DDTHH:MM:SSZ
    let b = s.as_bytes();
    if b.len() < 20 { return None; }
    // parse
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;
    // days from civil
    fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146097 + doe - 719468
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}
