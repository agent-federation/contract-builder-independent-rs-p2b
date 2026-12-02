# PAP v0.1 — Independent Verifier (Phase 2b)

## Build
```bash
cargo build
```
Binary: `target/debug/pap`

## Test
```bash
cargo test
```

## Run a case
```bash
cd pap/fixtures/pap-v0.1/F01-unchanged
../../target/debug/pap verify . --trust-policy ../trust-policy/unsigned-valid.json --format json --now 2026-11-02T00:00:00Z
```

## Reports
See `reports/` for all 17 cases.
