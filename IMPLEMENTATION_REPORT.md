# Implementation report

## Implemented and tested
- Phase 2a layer: manifest parsing, JCS, digests, report shape, exit codes.
- Three required checks: digest-integrity, source-quote, relation-consistency.
- Checker identity closure (Appendix E.3 PASS).
- 17 case reports generated in `reports/`.
- Independent tests: 5 (SHA-256, domain digest, JCS, LF normalization, E.3).

## Implemented but not directly tested
- Complex claim cross-field invariants beyond duplicate ids / unknown sources.
- Full verdict precedence (UNTRUSTED/UNSUPPORTED paths only partially exercised).

## Not implemented (outside Phase 2b)
- Tier B signatures, inspect/explain, archives, resource limits, Phase 3.

## Blocked by specification ambiguity
- None; choices recorded.

## Not evaluated
- None for the three checks across the 17 cases; all report evaluated outcomes.
EOF
echo done
