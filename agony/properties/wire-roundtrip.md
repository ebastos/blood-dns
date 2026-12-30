# wire-roundtrip — Pack/unpack round-trip and exact Len

- **Source Evidence**: `encode.blood:236-247` (`Msg.pack`, `Msg.len`), `decode.blood:543` (`unpack`), `encode.blood:14-36` (compression suffix map and 14-bit offset guard).
- **Oracle Strategy**: Structural equality `unpack(pack(m,c)) == m`, byte-stability of `unpack(pack(m,c)).pack(c)`, and `m.len(c) == m.pack(c).len()`.
- **Input / Action Space (Generator Menu)**:
  - Random names with escapes/octet labels via `normalize_name`.
  - Records from the presentation corpus in `fuzz_tests.blood` (`fuzz_record_texts`), all sections, optional OPT.
  - Both `compress=true` and `compress=false`; sizes crossing 512 and 16 KiB (pointer offset limit).
- **Required Fault Conditions**: None (pure PBT).
- **Reachability Companion**: Test asserts both compressed and uncompressed packs succeed for the generated message; failures to pack are excluded from the round-trip assertion.
- **Additional Properties Covered**: `large-message-compression` (messages over 16 KiB) and `rcode-roundtrip` (12-bit rcode through header+OPT, `set_edns` preservation).
- **Local Proof Boundary**: In-process Blood only; existing differential coverage lives in `interop/fuzz_test.go` and `interop/dns_test.go` (`TestTruncateAndLen` checks `Len` against `Pack`).
