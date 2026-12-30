---
sut_path: /Users/main/src/blood-dns
commit: 8762e574a740dcc9a3753ec15de94e3b0d3437ff
updated: 2026-12-30
scope: "Repo only (docs/API.md, docs/PLAN.md, docs/TESTING.md, AGENTS.md)"
mode: free-local
---

# Property Catalog

15 canonical properties across 6 subsystems (P0: 6, P1: 8, P2: 1).
Existing verification is strong (differential wire/zone fuzz against miekg);
these properties target algebraic invariants, helper idempotence, and
text/helper round-trips that the differential corpus does not assert.

## Assumptions & Open Questions

- No external ADRs/issue tracker were consulted; repo-only as above.
- The SUT is Blood, so the free engine is Blood's native Tape fuzzer
  (`blood test --fuzz`) and plain deterministic loops; no new dependency is
  installed. `hegel-go` would only reach Blood through the Go oracle
  subprocess and is not used.
- Where a property intentionally mirrors a documented miekg divergence, the
  evidence file cites `docs/API.md`.
- Existing fuzz suites (`fuzz_tests.blood`, `interop/fuzz_test.go`) already
  cover hostile wire/zone input at scale; those properties are catalogued for
  traceability but are not re-implemented from scratch.

## Wire codec

### `wire-roundtrip` — Pack/unpack round-trip and exact Len

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P0 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) + existing `fuzz_tests.blood` / `interop/fuzz_test.go` |
| **Property** | For every message `m` that packs, `unpack(m.pack(c)) == m` for `c` in {true,false}; `m.len(c) == m.pack(c).len()`; repacking an unpacked message is byte-stable. |
| **Independent Oracle** | Structural message equality and inverse `unpack`; packed length counted independently by `pack`. |
| **Fault / Exploration Angle** | Random messages from the RR text corpus, random names (escaped/octet labels), all sections, optional OPT, sizes near 512 and >16 KiB (compression pointer 14-bit limit). |
| **Why It Matters** | Wire corruption or wrong `len` breaks truncation, UDP sizing, and every protocol exchange. |
| **Evidence** | [properties/wire-roundtrip.md](properties/wire-roundtrip.md) |

### `decode-hostile-safety` — Hostile wire never traps or hangs

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P0 / high / existing coverage |
| **Target Engine** | existing `fuzz_tests.blood` + `interop/fuzz_test.go` |
| **Property** | Arbitrary bytes, truncations, bit flips, count/length edits, and planted pointers either unpack to a `Msg` or return a typed `dns.Error`; no trap/hang, and bounded allocation. |
| **Independent Oracle** | Differential against miekg where both accept; typed error kinds for one-sided rejects. |
| **Fault / Exploration Angle** | `make fuzz`, `DNS_FUZZ_SEED`, prefixes of every length, pointer cycles/forward pointers. |
| **Why It Matters** | A parser of untrusted network input must fail safely. |
| **Evidence** | [properties/decode-hostile-safety.md](properties/decode-hostile-safety.md) |

### `truncate-bounded-preserving` — Truncation is bounded, preserving, and monotone

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P0 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) + `TestTruncateAndLen` |
| **Property** | Without TSIG, after `truncate(size)` the message has no more records than before, OPT is preserved and last, TC is set iff records were dropped, and the packed reply fits `max(size,512)` when header+question+OPT fit. Re-truncating the result must not add records (idempotence/monotonicity). |
| **Independent Oracle** | Record counts and section membership before/after; packed byte length; OPT position; miekg differential for single-call behavior. |
| **Fault / Exploration Angle** | Messages with many answer records, a later oversized record, and small authority/additional records; sizes around 512 and exact boundaries; OPT present/absent. |
| **Why It Matters** | UDP replies must fit the advertised payload; a second truncation adding records violates monotonicity and can surprise callers reusing a reply. |
| **Evidence** | [properties/truncate-bounded-preserving.md](properties/truncate-bounded-preserving.md) |

### `large-message-compression` — Messages past the 14-bit pointer limit still round-trip

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P1 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) |
| **Property** | A compressed message over 16 KiB (pointer offsets past 16383) packs, unpacks to the same message, agrees with `len`, repacks byte-stably, and truncates within its bound. |
| **Independent Oracle** | `unpack(pack)` structural equality and `len == pack.len`. |
| **Fault / Exploration Angle** | 800–1100 records sharing suffixes, crossing the 16 KiB offset boundary; both compressed and uncompressed. |
| **Why It Matters** | Compression pointers carry only 14 offset bits; a bad guard writes an invalid pointer on large replies. |
| **Evidence** | [properties/wire-roundtrip.md](properties/wire-roundtrip.md) |

### `len-matches-pack` — Exact length agreement

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P1 / high / researched |
| **Target Engine** | native-pbt (folded into `wire-roundtrip`) |
| **Property** | `m.len(c)` equals the byte length of `m.pack(c)` whenever packing succeeds (including messages over 64 KiB where `len` succeeds and `pack` fails `TooLarge`). |
| **Independent Oracle** | `pack` output length. |
| **Fault / Exploration Angle** | Compressed and uncompressed, names shared across sections, records with long RDATA. |
| **Why It Matters** | `truncate` and callers rely on `len` for sizing decisions. |
| **Evidence** | [properties/wire-roundtrip.md](properties/wire-roundtrip.md) |

## Name & utility helpers

### `name-normalization-laws` — Name helpers obey algebraic laws

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P0 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) + existing `TestUtilNames` |
| **Property** | `normalize_name` is idempotent and preserves labels; `fqdn` is idempotent; `split` offsets agree with repeated `next_label`; `prev_label` recovers the same label starts in reverse; `is_sub_domain(n,n)` holds. |
| **Independent Oracle** | Comparing two independent traversals (`split` vs `next_label`/`prev_label`), and re-normalizing normalized output. |
| **Fault / Exploration Angle** | Escaped dots/backslashes, `\DDD` octets, 63/255-octet boundaries, root, mixed case. |
| **Why It Matters** | Label helpers drive mux matching, zone origin handling, and canonicalization. |
| **Evidence** | [properties/name-normalization-laws.md](properties/name-normalization-laws.md) |

### `duplicate-dedup-laws` — Duplicate relation and dedup are well-behaved

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P1 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) + `TestUtilDuplicates` |
| **Property** | `is_duplicate` is symmetric and reflexive (except OPT and unpackable ALPN); `dedup` is idempotent, order-independent as a set (same kept records modulo first-occurrence owner case), keeps the lowest TTL per duplicate group, and never increases length. |
| **Independent Oracle** | Simple reference grouping by presentation key with owner case folded and TTL removed; pairwise symmetry checks. |
| **Fault / Exploration Angle** | Mixed classes/types, case and TTL variants, escaped owners, repeated SVCB keys, OPT/TSIG/TKEY, empty lists. |
| **Why It Matters** | Deduplication affects RRset normalization and DNSSEC signing inputs. |
| **Evidence** | [properties/duplicate-dedup-laws.md](properties/duplicate-dedup-laws.md) |

## Zone / text parsing

### `rr-text-roundtrip` — Parsed records survive presentation round-trip

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P1 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) + `scan_tests.blood` |
| **Property** | For any RR parsed from presentation text (or constructed), `new_rr(rr.to_string())` yields a record equal on the wire and on `to_string()`. |
| **Independent Oracle** | Re-parse `RR.to_string()` and compare packed wire bytes (and text). |
| **Fault / Exploration Angle** | Every type in the text corpus, binary/escaped strings, empty RDATA, unknown types, SVCB params, long names, zero TTLs. |
| **Why It Matters** | Zone file round-trips must not lose or alter RDATA. |
| **Evidence** | [properties/rr-text-roundtrip.md](properties/rr-text-roundtrip.md) |

### `zone-parser-safety` — Zone text gives records or typed errors

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P1 / high / existing coverage |
| **Target Engine** | existing `fuzz_tests.blood` + `interop/fuzz_test.go` |
| **Property** | Random token soup and mutated zone lines through `ZoneParser`/`new_rr` never trap or hang; each yields a record or typed `ParseError`; `$INCLUDE` remains disabled unless enabled. |
| **Independent Oracle** | Differential against miekg for records/error text; narrow buckets for documented divergences. |
| **Fault / Exploration Angle** | Directives, escapes, parentheses, quotes, `$GENERATE` chains, overlong relative names. |
| **Why It Matters** | Zone files are untrusted configuration input. |
| **Evidence** | [properties/zone-parser-safety.md](properties/zone-parser-safety.md) |

## EDNS helpers

### `edns-helper-laws` — EDNS option helpers are idempotent and round-trip

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P1 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) |
| **Property** | `set_edns_option(o)` is idempotent and leaves exactly one option of `o.code()` equal to `o`; `remove_edns_option(c)` clears all options of code `c`; `set_client_subnet`/`client_subnet`, `set_cookie`/`cookie`, `request_nsid`/`nsid` round-trip; `set_edns_option` on a non-padding option keeps a trailing Padding last. |
| **Independent Oracle** | Message equality before/after repeated operations and option accessor results. |
| **Fault / Exploration Angle** | No OPT initially, OPT with duplicates, multiple padding options, random addresses/netmasks, all option kinds. |
| **Why It Matters** | EDNS option order/duplication affects interop and RFC 7830 padding placement. |
| **Evidence** | [properties/edns-helper-laws.md](properties/edns-helper-laws.md) |

### `rcode-roundtrip` — Full 12-bit rcodes round-trip through header and OPT

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P1 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) |
| **Property** | For any `rcode` 0..4095, `set_rcode(rcode)` then `rcode()` returns it; `set_edns` preserves the extended bits while toggling DO; pack/unpack preserves the full rcode. |
| **Independent Oracle** | Accessor round-trip and wire round-trip. |
| **Fault / Exploration Angle** | Random existing flags and OPT TTLs, rcodes at 15/16 and 255/256 boundaries, with/without initial OPT. |
| **Why It Matters** | Extended rcodes (BADCOOKIE, BADTRUNC, etc.) are split across header and OPT; losing bits changes protocol semantics. |
| **Evidence** | [properties/wire-roundtrip.md](properties/wire-roundtrip.md) |

### `reverse-addr-structure` — PTR owner names reverse octets and nibbles

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P2 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) |
| **Property** | `reverse_addr(.V4(a.b.c.d))` is `d.c.b.a.in-addr.arpa.`; `reverse_addr(.V6(x))` is 32 low-to-high nibble labels followed by `ip6.arpa.`. |
| **Independent Oracle** | Direct label-by-label construction from the address octets. |
| **Fault / Exploration Angle** | Random IPv4/IPv6 addresses. |
| **Why It Matters** | Wrong PTR names break reverse DNS and IPv4-mapped handling. |
| **Evidence** | [properties/name-normalization-laws.md](properties/name-normalization-laws.md) |

## DNSSEC

### `sign-verify-roundtrip` — Signatures verify, tampering fails

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P0 / high / researched |
| **Target Engine** | native-pbt (`property_tests.blood`) + `verify_tests.blood` / `sign_tests.blood` |
| **Property** | A valid Ed25519 signature verifies; flipping any bit in the covered RRset or the signature fails `.Sig`; reordering/case/TTL/duplicate variations of the same RRset still verify. |
| **Independent Oracle** | Round-trip plus mutation rejection; RFC 8080 vectors already pin exact bytes. |
| **Fault / Exploration Angle** | Random seeds, RRset types (A, MX, TXT), wildcard owners, multi-record sets, wrong key/tag/signer. |
| **Why It Matters** | A verifier accepting a modified RRset is an authentication bypass. |
| **Evidence** | [properties/sign-verify-roundtrip.md](properties/sign-verify-roundtrip.md) |

### `ecdsa-fixed-vs-bigint` — Fixed-limb ECDSA agrees with reference

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P0 / high / existing coverage |
| **Target Engine** | existing `p256_tests.blood` / `p384_tests.blood` seeded differential |
| **Property** | P-256 and P-384 field/scalar arithmetic, `u1 G + u2 Q`, and whole verification agree with the independent `std.bigint` implementation on edge and random values. |
| **Independent Oracle** | `ecdsa_bigint_tests.blood` reference implementation. |
| **Fault / Exploration Angle** | Edge field values, random scalars, infinity cases, hash >= n, malformed signatures. |
| **Why It Matters** | Hand-optimized field arithmetic is the highest-risk crypto code in the repo. |
| **Evidence** | [properties/ecdsa-fixed-vs-bigint.md](properties/ecdsa-fixed-vs-bigint.md) |

## Client config

### `resolv-conf-bounds` — Config parser stays bounded and never traps

| Field | Value |
|---|---|
| **Type** | Safety |
| **Priority / Confidence / Status** | P1 / high / existing coverage |
| **Target Engine** | existing `interop/clientconfig_test.go` + native-pbt (`property_tests.blood`) |
| **Property** | Arbitrary UTF-8 config text yields a `ClientConfig` or `std.Malformed`; `ndots <= 15`, `timeout >= 1`, `attempts >= 1`; lines of 65536 octets stop parsing; `name_list` respects FQDN and `ndots` ordering. |
| **Independent Oracle** | Bounds and ordering rules from `docs/API.md` / miekg differential. |
| **Fault / Exploration Angle** | Unicode whitespace, invalid UTF-8, huge numbers, CRLF, 64 KiB boundary. |
| **Why It Matters** | resolv.conf is external input and controls resolver behavior. |
| **Evidence** | [properties/resolv-conf-bounds.md](properties/resolv-conf-bounds.md) |
