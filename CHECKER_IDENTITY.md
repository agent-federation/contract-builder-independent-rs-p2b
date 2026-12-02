# Checker Identity

`pap-rs-p2b-004` — repair branch (independent baseline + audit-guided repairs).

- verifier.id: `pap.verifier.rs-p2b`
- verifier.version: `0.1.0`
- implementationDigest: `sha256:db1bf70194780395d28dac34a7d7e497cbf3739f8355b51ebed541a4cc6f82f7`
- checkerIdentity: `sha256:0b248b88f696ebcda818eae63c69734b11f71588f0b786ee3370ac4d449ccb5d`

Command that emits them:
```
verifier/target/release/pap --print-identity
```

Appendix E.3 result: PASS (both constants reproduced exactly, `cargo test e3`).

Recomputed after the repair because `verifier/src/main.rs` changed. Previous value on
`pap-rs-p2b-003`: `sha256:902c62f9…`.
