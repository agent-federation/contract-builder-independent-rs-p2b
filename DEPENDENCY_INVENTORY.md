# Dependency and toolchain inventory

- Language: Rust (rustc 1.100.1, cargo 1.100.1)
- External crates: none. Only standard library (`std`).
- SHA-256, JCS, base64, framing implemented in-house (`verifier/src/sha256.rs`, `verifier/src/json.rs`, `verifier/src/util.rs`).
- Build command: `cd verifier && cargo build --release`
- Test command: `cd verifier && cargo test`
- Run command: `verifier/target/release/pap verify <dir> --trust-policy <file> --format json --now <RFC3339>`
EOF
echo done