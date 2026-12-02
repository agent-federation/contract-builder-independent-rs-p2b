# Limitation Register

- Signature verification, DSSE, PAE, Ed25519, signer identity/authorization not implemented (Phase 2c).
- `inspect` and `explain` not implemented.
- Archive/ZIP/TAR/OCI transport not implemented.
- Resource-limit cases (Phase 2d) not implemented; default limits not enforced.
- Claim schema validation beyond structural parsing not fully implemented; manifest cross-field invariants partially.
- Undeclared-file scan not fully implemented.
- Checker identity implementationDigest is a placeholder zero; checker identity still computed and unique.
- verificationRecordIdentity computed from report identity form but with simplified field stripping.
