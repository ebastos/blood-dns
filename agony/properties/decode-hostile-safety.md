# decode-hostile-safety — Hostile wire never traps or hangs

- **Source Evidence**: `decode.blood:543` (`unpack`), `names.blood` (`NameCursor`, `MAX_POINTERS`, backward-only pointer rule), `docs/API.md` wire-decoding section.
- **Oracle Strategy**: Differential against miekg v1.1.57 via `interop/main.blood` `present` mode; one-sided accepts checked in narrow cause buckets; Blood-only `fuzz_tests.blood` asserts no trap and pack/unpack stability.
- **Input / Action Space (Generator Menu)**:
  - Random bytes (0..64 octets), random typed records, mutated packed messages (bit flips, inserts, deletes, cuts, count/length edits, planted pointers, splices).
  - Prefixes of valid messages at every length.
- **Required Fault Conditions**: None (pure fuzz/PBT).
- **Reachability Companion**: Existing tests assert both accepted and rejected outcomes occur (`ok > 300 && errs > 300`).
- **Local Proof Boundary**: `make check` runs 6000 wire cases; `make fuzz` runs `DNS_FUZZ_N` (300000 default) with logged `DNS_FUZZ_SEED`. This campaign relies on those existing generators; no new generator added.
