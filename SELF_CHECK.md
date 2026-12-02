# Two-way closure self-check

Included file (inside checker closure): `verifier/src/main.rs`
- beforeDigest: `sha256:902c62f92e9d2be22cfabd3b833fd0a3c31ee38f2999ff2927a2f36de3f5a8da`
- afterDigest: `sha256:a6a7c3e8c47317a5785bd57812fbc2d2adbe393ad83292616ede8c48a55e15ec`
- changed: `true`
- command: append one byte (comment) to `verifier/src/main.rs`, rebuild with `cargo build --release`, run `verifier/target/release/pap --print-identity`

Excluded file (outside checker closure): `README.md`
- beforeDigest: `sha256:902c62f92e9d2be22cfabd3b833fd0a3c31ee38f2999ff2927a2f36de3f5a8da`
- afterDigest: `sha256:902c62f92e9d2be22cfabd3b833fd0a3c31ee38f2999ff2927a2f36de3f5a8da`
- changed: `false`
- command: append one byte to `README.md`, rebuild with `cargo build --release`, run `verifier/target/release/pap --print-identity`
EOF
echo done