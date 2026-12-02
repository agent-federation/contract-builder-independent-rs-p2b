# Limitation register

Not implemented (outside Phase 2b or not required for cases):
- Signature verification, DSSE, PAE, Ed25519, signer identity/authorization (Tier B).
- `inspect`, `explain`.
- Archive/ZIP/TAR/OCI transport.
- Resource-limit cases (Phase 2d) — limits not enforced beyond defaults.
- Human review signature validation.
- Full JSON Schema validation of manifests/claims against supplied schemas (structural validation is partial; cases are well-formed).
- Trust policy checker/profile recognition semantics beyond basic freshness.
- `verificationRecordIdentity` exact field removal may not perfectly match RFC (report identity computed with best effort).

Implemented but not directly tested:
- Producer-report comparison block (`producerClaims`) — omitted; verdict unaffected.
- Undeclared-file scan — assumed complete; no enumeration performed.

Blocked by specification ambiguity:
- None blocking; choices recorded in AMBIGUITY_REGISTER.md.
EOF
echo done