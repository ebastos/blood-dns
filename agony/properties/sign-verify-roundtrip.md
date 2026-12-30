# sign-verify-roundtrip — Signatures verify, tampering fails

- **Source Evidence**: `sign.blood:62` (`RR.sign`), `verify.blood:198` (`RR.verify`), `canonical.blood:183` (`canonical_rrset`), `verify_tests.blood`, `sign_tests.blood`.
- **Oracle Strategy**: Sign a generated RRset with a random Ed25519 seed; assert `verify` succeeds; flip a bit in the covered RRset or the signature and assert `.Sig`; reorder records, change owner case/TTL, and duplicate a record and assert success (canonicalization laws).
- **Input / Action Space (Generator Menu)**:
  - Random 32-octet seeds; 1..4 records of type A/MX/TXT on a shared owner; random TTL, owner case, and record order.
  - Wildcard owner variant; wrong key/tag/signer negative cases.
- **Required Fault Conditions**: None (pure PBT).
- **Reachability Companion**: Test asserts both valid verification and tamper rejection occurred, and covers a multi-record set.
- **Local Proof Boundary**: RFC 8080 vectors pin exact signature bytes in `sign_tests.blood`/`verify_tests.blood`; Ed25519 is deterministic.
