# Repairs — `pap-rs-p2b-004`

**This branch is NOT a blind result.** It is an *independent baseline + audit-guided repair*.
The baseline is `pap-rs-p2b-003` (`a3f21ad`), produced by a blind agent that saw only the
normative bundle. The fixes below were written after comparing that result with the reference
verifier and the two peer implementations, which the blind agent never had. The baseline commit is
not rewritten and remains the record of what the blind run produced.

## Finding → anchor → code → what else I looked at → contaminated?

| # | Finding | RFC anchor | Where | What else I looked at | Contaminated? |
|---|---|---|---|---|---|
| F-B | `source-span.sourceDigest` carried the manifest's declared digest instead of the recomputed one | §7.2 (`sources[].digest` is `rawSourceDigest = H("pap.source.raw.v1", raw bytes)`); Appendix H ("each independently checkable and none producer-supplied") | `verifier/src/main.rs`, source-quote witness | reference verifier on F03 (`73e7f559…`); go and python on F03 (same) | **No** — decidable from the RFC alone. The reference and peers agree with the RFC, they are confirmation, not the basis. |
| F-C | `scope.evaluated` counted a binding whose range was invalid, although no span was emitted | §8.5 step 4 ("a binding whose range fails step 2 emits no span"); §8.2 evidence table ("one `source-span` per evaluated binding") | `verifier/src/main.rs`, source-quote binding loop | reference verifier on F73 (`evaluated: 0`); go and python report `1` (they disagree with the reference here) | **No** — the RFC pairing plus the reference settle it. Note the peers are wrong on this one, so this fix deliberately diverges from them. |
| F-D | A duplicate provenance binding made `integrity.package` FAIL instead of failing the check | Appendix D.1 ("duplicates make the check `FAIL` (`pap.claim.binding-duplicate`)"); Appendix J.3 (the code is a check diagnostic) | `verifier/src/main.rs`, provenance claim validation + source-quote outcome | reference on F74 (`package: PASS`, `source-quote: FAIL`, two `pap.claim.binding-duplicate` entries); go and python agree | **No** — the RFC names the check explicitly. |

None of the three is `contaminated` under this repository's rule: each is justified by an RFC
anchor quoted above, and would be the same fix if the reference and the peers did not exist. The
peer and reference values were used to *confirm* the reading, not to define it.

The one place where confirmation mattered: F-C. go and python both report `evaluated: 1` there, so
a repair driven by "match the peers" would have made this implementation wrong. The fix follows the
RFC and the reference instead, and now disagrees with both peers on that field.

## Changes

1. `fix(p2b): report the computed raw-source digest in the source-span witness` — the witness uses
   `source_computed[idx]`, falling back to the declared value only when no snapshot was readable
   (in which case no span is emitted). Fixes F-B.
2. `fix(p2b): stop counting an out-of-range binding as evaluated` — `evaluated_count` increments
   after the range check, immediately before the span is emitted. Fixes F-C.
3. `fix(p2b): fail the source-quote check, not the package, on duplicate bindings` — duplicate
   detection moved out of `claim_invalid` into a `provenance_duplicate_count`; both rules
   (repeated `id`, repeated `(entityId, sourceId, range)` tuple) are checked; two bindings sharing
   a locator but naming different entities are not duplicates. The check fails and emits one
   `pap.claim.binding-duplicate` per duplicate plus `pap.check.failed`. `claim_invalid` keeps the
   `sourceId`-not-declared rule. Fixes F-D.

## Verification

- **17/17 cases agree with the oracle** (`cases-phase2b.json`) on exit code, verdict,
  `coverage.full` and all three check outcomes.
- **Appendix E.3** still reproduces both constants after the identity recomputation.
- `cargo test` green.
- `--format json` reports remain schema-shaped; `check-record` fields unchanged elsewhere.

## Behaviour checks for the duplicate rule (repair 3)

Built three variants of the F01 package (claim digest recomputed each time) and compared the repaired
verifier with the reference:

| variant | repaired verifier | reference |
|---|---|---|
| same `id`, different `entityId` | `FAIL`, `pap.claim.binding-duplicate` | `FAIL`, `pap.claim.binding-duplicate` |
| different `id`, same `(entityId, sourceId, range)` | `FAIL`, `pap.claim.binding-duplicate` | `FAIL`, `pap.claim.binding-duplicate` |
| different `id`, different `entityId`, same locator | `PASS` | `PASS` |

Both rules fire independently and there is no false positive when two bindings legitimately share a
locator but name different entities.

## Remaining §2.3 differences after the repair

The cross-implementation comparison against go and python now reports **2 required differences**,
both `F73 scope.evaluated`, where **go and python say `1` and the reference says `0`** — i.e. this
implementation is the one that matches the reference. They are not repairable from this repository.

Also note `source-span.sourceDigest` no longer differs: all three now report the recomputed value.
