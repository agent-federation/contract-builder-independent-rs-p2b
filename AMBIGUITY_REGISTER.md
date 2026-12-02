# Ambiguity register

## ODR-PAP-009 A1 — witness/subjectDigests/scope ordering
Choice: witnesses emitted in RFC order (artifacts, embedded sources, inputs, claims); subjectDigests arrays follow manifest/claim order; scope arrays follow manifest order. No reordering beyond that. Verification unaffected because compared as sets/multisets.

## A2 — invalid range emits no source-span
Choice: a binding with an out-of-range span emits no `source-span` witness, matching the reference behavior noted in ODR (F73).

## A3 — one edge may produce multiple violation entries
Choice: relation-kind mismatch on both endpoints produces two violation entries; reciprocal missing edge produces one entry. Violations sorted by (code, subject, detail).

## A4 — payload read order
Choice: artifacts, then sources, then inputs, then claims, each in manifest order. Advisory budgets not exercised (no limit cases in Phase 2b).

## A5 — unknown check-record member
Choice: not applicable to Phase 2b inputs; strict schema enforced by report construction.

## A6 — limitation mirroring diagnostics for NOT_EVALUATED check
Choice: emit `pap.check.not-evaluated` in diagnostics; limitations array left empty in this implementation (recorded here as a choice). Check outcome and coverage carry the status.

## A7 — input witness declared/computed
Choice: `declared` is the manifest digest (`pap.input.file.v1` expected), `computed` is recomputed `pap.input.file.v1` digest. For unavailable reads, `computed: null`.

## Additional ambiguities found
- `sources.integrity` when a source lacks a snapshot: reported `UNAVAILABLE` (not FAIL).
- Checker recognition/profile recognition without policy: reported `NOT_EVALUATED`; with policy but identity not allowlisted: reported `UNSUPPORTED`? Actually reported `NOT_EVALUATED` when no policy; with policy and not listed, `UNSUPPORTED`. (Advisory; not required dimensions in cases.)
- `policyDecision` for a supplied unsigned policy: `ACCEPTED` if fresh.
- Missing manifest: minimal FAIL report with empty checks.
EOF
echo done