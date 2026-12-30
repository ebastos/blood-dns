# zone-parser-safety — Zone text gives records or typed errors

- **Source Evidence**: `zone.blood:105-115` (`ZoneParser.next`, `next_including`), `scan.blood:797` (`new_rr`), `fuzz_tests.blood:137-206`, `interop/fuzz_test.go` `TestZoneFuzz`, `docs/TESTING.md`.
- **Oracle Strategy**: Differential against miekg's `ZoneParser`/`NewRR` for record wire/text and error text, with narrow buckets for documented divergences (empty owner, empty RDATA, canonical text, bad escape, overlong relative name).
- **Input / Action Space (Generator Menu)**:
  - Random zone token soup; mutated zone lines (word replace/drop/add) after `$TTL`; `$INCLUDE` lines; `new_rr` corpus records.
  - Origins: `example.`, `a.b.`, `""`, `.`, `example`.
- **Required Fault Conditions**: None (pure fuzz/PBT).
- **Reachability Companion**: Existing Blood fuzz asserts both records and errors exceed thresholds (`records > 600 && errs > 600`).
- **Local Proof Boundary**: `make check` runs 3000 zone cases; `make fuzz` runs `DNS_FUZZ_N` with logged seed. Existing coverage, not re-implemented in this campaign.
