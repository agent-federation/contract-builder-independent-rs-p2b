# Two-way closure self-check

Repair branch `pap-rs-p2b-004`. Re-run after the identity recomputation.

Included file (inside checker closure): `verifier/src/main.rs`
- beforeDigest: `sha256:db1bf70194780395d28dac34a7d7e497cbf3739f8355b51ebed541a4cc6f82f7`
- afterDigest: `sha256:52ac39ae18b012f702019f476cd10efd68a2341331925ff68450832b8074547c`
- changed: `true`

Excluded file (outside checker closure): `README.md`
- beforeDigest: `sha256:db1bf70194780395d28dac34a7d7e497cbf3739f8355b51ebed541a4cc6f82f7`
- afterDigest: `sha256:db1bf70194780395d28dac34a7d7e497cbf3739f8355b51ebed541a4cc6f82f7`
- changed: `false`

Reproduce: `cd verifier && cargo build --release && ./target/release/pap --print-identity`
after appending a byte to the chosen file.
