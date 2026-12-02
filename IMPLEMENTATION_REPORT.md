# Implementation Report

## Implemented and tested
- SHA-256 with domain separation (Appendix E §5.2).
- JCS canonicalization (I-JSON subset) with validation.
- Length-prefixed framing.
- Package identity, artifact/source/input/claim digests, normalized input digest.
- Three required checks: digest-integrity, source-quote, relation-consistency.
- Report shape (Appendix C), check records (Appendix D.5).
- Verdict precedence and exit codes.
- Determinism (byte-identical reports).
- 17 case reports generated in reports/.

## Implemented but not directly tested
- Policy freshness and digest.
- Producer claims comparison.

## Not implemented (outside Phase 2b)
- Signature verification, inspect/explain, archives, resource limits.

## Blocked by ambiguity
- See AMBIGUITY_REGISTER.md.

## Tests
- cargo test: 5 unit tests passing.
