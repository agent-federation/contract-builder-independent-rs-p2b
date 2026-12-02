# Input bundle integrity

- Bundle manifest: `snapshot/manifest.json`
- SHA-256: `ccd0ffbbcf85ee733a60fb242c061430142cd7f49509b5cb566f636dd09ad0ce`
- Verification: `python3 tools/verify_snapshot.py` → `OK: verified 157 source-origin and 1 bundle-local files` / `OK: manifest checksum verified` / `OK: checksum inventory matches manifest` / `OK: no unsafe paths or symlinks in the manifest inventory`
- Source commit: `d04c21edccbc4da0b185e9e503269d63b9b3f9d3`
- Implementation language: Rust
- Compiler: rustc 1.100.1 (2026-11-25)
- Cargo: 1.100.1
- Host: Linux x86_64
EOF
echo done