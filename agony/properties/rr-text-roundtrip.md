# rr-text-roundtrip — Parsed records survive presentation round-trip

- **Source Evidence**: `scan.blood:797` (`new_rr`), RR `to_string` implementations in `scan_*.blood`/`special.blood`/`svcb.blood`/`dnssec.blood`, `scan_tests.blood:119-122` fixed-set round-trip.
- **Oracle Strategy**: For a parsed or constructed `RR`, compare `rr2 = new_rr(rr.to_string())` to `rr` by packed wire bytes (`rr.pack` is not a method on RR, so wrap in a `Msg` with one answer and compare `pack(false)`), and compare `to_string()`.
- **Input / Action Space (Generator Menu)**:
  - All lines of `fuzz_record_texts()` (SOA, NAPTR, RRSIG, NSEC3, HIP, SVCB, AMTRELAY, IPSECKEY, CAA, TXT, LOC, NSEC3PARAM, APL, MX, NS, AAAA, etc.) plus owner-prefixed variants and random TTL/class substitutions.
  - Unknown types via `\#` RFC 3597 syntax; empty RDATA.
- **Required Fault Conditions**: None (pure PBT).
- **Reachability Companion**: Test asserts a minimum number of distinct RR types parsed successfully and that at least one unknown-type record was exercised.
- **Local Proof Boundary**: `TestNewRR` in `interop/newrr_test.go` compares Blood and miekg on random record text, and `scan_tests.blood` round-trips a fixed constructed list; this property extends round-trip to randomized corpus variations.
