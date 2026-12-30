# ecdsa-fixed-vs-bigint — Fixed-limb ECDSA agrees with reference

- **Source Evidence**: `p256.blood`, `p384.blood`, `ecdsa_bigint_tests.blood`, `p256_tests.blood`, `p384_tests.blood`, `ecdsa.blood`, `docs/PLAN.md` P-256/P-384 sections.
- **Oracle Strategy**: Differential comparison of the hand-written fixed-limb field/scalar arithmetic and whole verification against the independent `std.bigint` implementation (`ecdsa_bigint_tests.blood`), on fixed edge values and seeded random values.
- **Input / Action Space (Generator Menu)**:
  - Edge field/scalar values (0, 1, p-1, n-1, n, 2^255, powers of two, midpoint of n).
  - 40 SplitMix64-generated values per curve; random signatures for whole-verification agreement.
- **Required Fault Conditions**: None (pure PBT).
- **Reachability Companion**: Tests assert both ok and bad-key/bad-signature outcomes are reached; `u1 G + u2 Q` at infinity is covered.
- **Local Proof Boundary**: Existing tests run in `make check`; no new test added in this campaign. `make bench-ecdsa` gates performance separately.
