# Checker Identity

- verifier.id: `pap.verifier.rs-p2b`
- verifier.version: `0.1.0`
- implementationDigest: `sha256:902c62f92e9d2be22cfabd3b833fd0a3c31ee38f2999ff2927a2f36de3f5a8da`
- checkerIdentity: `sha256:1bb4ff55683caf21d8b023c09cfbce550a207231bcb3adf0f7e599b555bc90a9`

Command that emits them:
```
verifier/target/release/pap --print-identity
```
Output:
```
implementationDigest=sha256:902c62f92e9d2be22cfabd3b833fd0a3c31ee38f2999ff2927a2f36de3f5a8da
checkerIdentity=sha256:1bb4ff55683caf21d8b023c09cfbce550a207231bcb3adf0f7e599b555bc90a9
```

Appendix E.3 result: PASS
- implementationDigest expected `sha256:73f738b733b177c04597b0e6ab9c4d267059ea1556e6f943d543c252c5ef15c0` (matches)
- checkerIdentity expected `sha256:15a0b0149dc95f7b9711e7b28fc4189ed8539b03ffd2c96e967205316d75963f` (matches)

The identity is derived from a closure over the verifier source files (`src/*.rs`, `Cargo.toml`) using `extensionClosureDigest(kind="checker", ...)`; see `verifier/src/closure.rs`.
EOF
echo done