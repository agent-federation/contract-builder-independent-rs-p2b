# Ambiguity Register

Choices made where RFC v0.1 text did not determine behavior. See ODR-PAP-009 §3 A1–A7.

## A1 — subjectDigests/scope ordering
Choice: serialize `subjectDigests` object keys in sorted (JCS) order; arrays in manifest order for artifacts/sources/inputs/claims; scope arrays in manifest order. Witness order fixed by RFC.

## A2 — source-quote range failure span emission
Choice: emit no `source-span` witness for a binding whose range is invalid (per RFC §8.5 step 2). Count as evaluated? Scope.evaluated incremented only for emitted spans.

## A3 — relation violation granularity
Choice: one edge may produce multiple violation entries (kind mismatch on both endpoints, missing inverse, etc.), sorted by (code, subject, detail).

## A4 — payload read order / budget
Choice: not applicable (no limit cases in Phase 2b); default limits not exercised.

## A5 — unknown members in check records
Choice: parser rejects unknown members in manifest (strict); for check records we emit only known fields.

## A6 — diagnostics vs limitations mirroring
Choice: emit diagnostics for non-positive statuses but limitations array may be empty; report limitations are not compared in Phase 2b.

## A7 — input witness declared/computed
Choice: `declared` = manifest digest (`pap.input.file.v1` expected); `computed` = recomputed `pap.input.file.v1` digest over normalized bytes. (Matches RFC §8.4.)

## Additional ambiguities found
- extractedDigest domain: set equal to `H("pap.quote.v1", extracted bytes)` (matches reference example in Appendix E.4).
- Policy recognition when no pins: NOT_APPLICABLE.
- Policy decision when policy present and fresh with no signers: ACCEPTED.
- Trust policy freshness: FRESH iff issuedAt <= now <= expiresAt.
