# duplicate-dedup-laws — Duplicate relation and dedup are well-behaved

- **Source Evidence**: `util.blood:197-214` (`is_duplicate`), `util.blood:216-259` (`dedup_key`, `dedup`), `docs/API.md` duplicate/dedup section, `interop/dns_test.go` `TestUtilDuplicates`.
- **Oracle Strategy**:
  - `is_duplicate(a,b) == is_duplicate(b,a)`; reflexivity for non-OPT and packable records.
  - `dedup(dedup(xs)) == dedup(xs)`.
  - Reference grouping key: `to_string()` with owner ASCII-lowercased (after backslash escapes kept) and the TTL field removed; compare kept group count, min TTL per key, and set equality under input permutation.
- **Input / Action Space (Generator Menu)**:
  - Records from the RR text corpus with random owner case flips and TTL variations.
  - Repeated records, empty lists, OPT/TSIG/TKEY, SVCB with repeated keys, escaped owners.
- **Required Fault Conditions**: None (pure PBT).
- **Reachability Companion**: Test asserts dedup actually collapses at least one group in the run and that permuted inputs are exercised.
- **Local Proof Boundary**: `TestUtilDuplicates` compares pairwise `IsDuplicate`/`Dedup` with miekg on 1500 random record sets; documented divergence: hex/base64/base32 fields compare as octets in Blood.
