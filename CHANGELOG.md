# Changelog

## 0.6.1 (2027-01-02)

Hardening, algorithmic indexing, secret-hygiene, and modular architecture
release across the 0.6.0 authoritative engine, RFC cache, DNSSEC signer,
wire codecs, HPKE/ODoH, and crypto tiers. Capability lists and
dependencies are unchanged.

- **Indexed `AuthoritativeZone` & targeted NSEC/NSEC3 denial proofs
  (`pkg/dns/zone/{store,denial_index,xfr_ddns}.blood`)**: maintain a pure,
  canonically sorted owner, delegation-cut, `DNAME`, `NSEC`, and decoded
  raw-hash `NSEC3` index ($O(\log N)$ binary search for owners, ENTs,
  cuts, and `DNAME`s; single-hash `NSEC3` lookup capped by
  `max_nsec3_iterations`; $O(N \log N)$ load deduplication and IXFR diff),
  and emit only the minimal deduplicated RFC 4035 `NSEC` (`<= 2` RRsets)
  or RFC 5155 `NSEC3` (`<= 3` RRsets) proofs on `DO=1` `NXDOMAIN`, host /
  ENT / Opt-Out / wildcard / CNAME-wildcard `NODATA`, wildcard expansion,
  and unsigned referrals instead of dumping the zone's entire denial chain.
- **Bounded `RfcCache` & HashDoS-hardened tables
  (`pkg/dns/resolver/{rfc_cache,policy}.blood`, `pkg/dns/util.blood`,
  `pkg/dns/{serial,wire/truncate_rrset,dnssec/validate,zone/catalog_notify}.blood`,
  `pkg/dns/wire/edns_ext.blood`)**: switch all five `RfcCache` tables to
  NUL-framed binary keys, add `RfcCache.len` and `RfcCache.evict_expired`,
  and enforce `RfcCacheConfig.max_entries` with expired-first and
  soonest-expiring eviction; migrate `CookieJar` and bounded
  `OpportunisticProbeTable` (`new`, `with_key`, `max_entries = 4096`) onto
  `std.SecureMap` keyed by raw IP octets; replace all remaining unseeded
  `std.Map` + `"|"` string keys on untrusted wire and zone records with
  deterministic `group_rrset_indices`.
- **HPKE/ODoH secret hygiene & unified `SigningKey`
  (`pkg/dns/crypto/{hpke_odoh,sign_math,rsa}.blood`,
  `pkg/dns/dnssec/{signing_key,zone_signer,zonemd,tsig,anchors}.blood`,
  `pkg/doh/{doh,doh_server,odoh}.blood`)**: replace `@derive(Show)` on
  `HpkeContext` and `OdohClientQueryContext` with redacted `std.Show`
  implementations, add `.wipe()` methods, and zeroize transient secrets on
  all `defer` and error paths; introduce unified `SigningKey` (`Ed25519`,
  `Ecdsa`, `Rsa`) with `sign_zone_with` and `sign_zone_with_ksk_key`,
  direct 64-bit limb `BigInt` conversions, and shared `rsa_build_em`;
  stream `ZONEMD` SHA-384/SHA-512 digests in one lazy sort pass; relocate
  RFC 8945 truncated HMAC-TSIG into `tsig.blood`; and tighten
  `root-anchors.xml` attribute boundary parsing.
- **Wire strictness, `PrivateRegistry` isolation & <750-line module splits
  (`pkg/dns/private.blood`, `pkg/dns/wire/{names,json,dso,doq,doc_coap,dnr,mdns_dnssd}.blood`,
  `pkg/dns/rr/{svcb,ext_rr}.blood`, `pkg/dns/crypto/{ed25519_table,rsa2048}.blood`,
  `pkg/dot/{dot,dot_pool}.blood`, `tools/dig/`)**: enforce uncompressed
  wire names (`read_name_uncompressed`) across DSO Subscribe, EDNS
  CHAIN/Report-Channel, `DSYNC`, and DNR ADN; encode/decode DNR
  `SvcParams` directly via `put_svc_params`/`parse_svc_params` with
  65,535-byte `.TooLarge` bounds; decode `Svcb` endpoints in one pass;
  keep short private RR mnemonics (`<= 16` octets) out of `long_names`;
  size `OPT` records via `RR.len` without temporary encoders; unify
  `exchange_dot` onto `DotClientConn` deadline helpers; promote
  `RR.soa_serial`; deduplicate `bdig` rcode and DO helpers; prune 24 stale
  `urubu-baseline.json` entries; and split crypto, wire, and resolver
  modules so every 0.6.x file stays under 750 lines.

## 0.6.0 (2027-01-02)

Full RFC feature-completeness release across DNSSEC validation and
ECDSA/RSA/zone signing, authoritative zone serving (DDNS, IXFR journal,
catalog zones), iterative recursive resolution and modern RFC caching,
IDNA2008, DNS-in-JSON, DSO, DoT connection pooling, DoH server, HPKE +
Oblivious DoH, live UDP DNS over CoAP, zero-FFI DoQ stream/0-RTT
transport, and `bdig` CLI extensions. Zero third-party dependencies,
zero FFI, and capability tiers are unchanged.

- **Core wire, registries, IDNA, JSON & DSO (`pkg/dns/serial.blood`,
  `idna.blood`, `wire/iana.blood`, `wire/truncate_rrset.blood`,
  `wire/edns_ext.blood`, `wire/json_dso.blood`, `rr/ext_rr.blood`)**:
  RFC 1982 serial arithmetic, RFC 2181 TTL clamping (`<= 2^31 - 1`) and
  RRset TTL normalization, RFC 9619 `QDCOUNT > 1` -> `FORMERR`, draft-0x20
  mixed-case helpers, RRset-atomic `Msg.truncate_rrset`, complete January
  2027 IANA type/EDE/EDNS/SVCB/algorithm helpers, RFC 7873/9018 DNS
  Cookies & `CookieJar` (verified on all 4 RFC 9018 Appendix A vectors),
  EDNS `ZONEVERSION`/`CHAIN`/`edns-key-tag`/`Report-Channel`/`MQTYPE`/padding,
  typed codecs for `ISDN`/`DHCID`/`DSYNC`/`HHIT`/`BRID`/`RESINFO`, CAA
  RFC 8657 `accounturi`/`validationmethods`, RFC 8482 minimal `ANY`,
  IDNA2008 / UTS #46 / Punycode (`idna_to_ascii`, `idna_to_unicode`),
  RFC 8427 DNS-in-JSON, and RFC 8490/8765 DNS Stateful Operations (DSO).
- **DNSSEC validation, trust anchors, ZONEMD & ECDSA/RSA/zone signing
  (`pkg/dns/dnssec/{zonemd,anchors,zone_signer,ecdsa_sign,validate}.blood`,
  `pkg/dns/resolver/validate_chain.blood`)**: RFC 6840 §5.1 canonical
  form, RFC 8976 `ZONEMD` (Appendix A.1 verified), built-in IANA Root
  KSK-2017 (`20326`) & KSK-2024 (`38696`), `root-anchors.xml` loader
  (RFC 9718), RFC 5011 automated rollover with JSON persistence, RFC 7646
  NTAs, RFC 8509 Root Key Sentinel, RFC 7583 rollover schedules, full
  NSEC/NSEC3/Opt-Out/RFC 9824 compact-denial/RFC 9276 iteration-cap
  validator (`validate_zone_response`, `validate_chain_with_transport`),
  offline/online zone signing (`sign_zone`, `sign_zone_with_ksk`,
  `sign_zone_ecdsa`), pure-Blood RFC 6979 deterministic ECDSA P-256/P-384
  RRSIG & SIG(0) signing (`EcdsaSigningKey`, Appendix A.2.5 verified),
  pure-Blood RSA-SHA256/SHA512 RRSIG signing (`RsaSigningKey`), and
  RFC 4868/8945 truncated HMAC TSIG (`TsigProvider.HmacRfc8945`).
- **Authoritative zone engine, DDNS, IXFR & catalog zones
  (`pkg/dns/zone/{emit,store,xfr_ddns,catalog_notify}.blood`)**:
  deterministic zone emitter (`format_zone`), `AuthoritativeZone` with
  RFC 2181 load checks, exact RFC 4592 wildcard + ENT lookup, RFC 6672
  DNAME synthesis, RFC 9471 mandatory glue `TC=1`, RFC 2136 atomic DDNS,
  RFC 3007 auto-resigning (`apply_signed_update`), RFC 9664 Update Leases,
  IXFR journal ring & client/server delta engine (`apply_ixfr_response`),
  RFC 1996 NOTIFY verification, and RFC 9432 catalog zones v2.
- **Iterative recursive resolver & modern RFC cache
  (`pkg/dns/resolver/{rfc_cache,special_names,recursor}.blood`,
  `pkg/net/transport.blood`)**: `RfcCache` (RFC 2308 negative caching,
  RFC 8020 `NXDOMAIN` cut, RFC 9520 `1..=300s` failure caching, RFC 8767
  serve-stale, RFC 8198 aggressive NSEC synthesis, policy-gated ECS),
  RFC 6761/6303/7686/8375/2317 special-use and reverse zones, and
  `Recursor` + `SystemNameserverTransport` (13 dual-stack IANA root
  hints, RFC 9609 priming, RFC 8806 local root, RFC 9156 QNAME
  minimization, RFC 9471 bailiwick glue, lame-server tracking, DNS64,
  DDR, RFC 9539 probe damping, and RFC 6724/8305 Happy Eyeballs).
- **Modern encrypted transports (`pkg/dot/dot_pool.blood`,
  `pkg/doh/{doh_server,odoh}.blood`, `pkg/dns/crypto/hpke_odoh.blood`,
  `pkg/dns/wire/modern_transports.blood`, `pkg/net/modern_net.blood`)**:
  persistent pipelined TLS 1.3 `DotClientConn` and RFC 8310
  Strict/Opportunistic profiles; RFC 8484 DoH URI templates, HTTP
  `Cache-Control` freshness, and server handler; pure-Blood RFC 9180
  HPKE (`X25519 + HKDF-SHA256 + AES-128-GCM`, Appendix A.1.1 verified)
  and RFC 9230 Oblivious DoH (`exchange_odoh`, `fetch_odoh_configs`,
  `OdohTransport`, `handle_odoh_target_http`); live UDP RFC 9953 DNS over
  CoAP (`exchange_doc_udp`, `serve_doc_udp_once`, `DocUdpTransport`);
  zero-FFI RFC 9250 DoQ stream & 0-RTT `EDE 26` retry engine
  (`DoqQuicStream`, `exchange_doq`, `DoqStreamTransport`,
  `serve_doq_bi_stream`); and RFC 9463 DNR + RFC 6762/6763 mDNS/DNS-SD
  codecs.
- **`bdig` CLI & verification (`tools/dig/`, `pkg/dns/rfc_property_tests.blood`,
  `docs/RFCs/`)**: add `+trace`, `+validate` (`dnssec_status=...`),
  `+odoh=...`, `+idna`, `+json`, and full January 2027 IANA RR type
  support to `bdig`; add a sixth `std.Tape` property suite
  (`rfc_property_tests.blood`) and the 7-document RFC architecture &
  145-row master checklist under `docs/RFCs/`.

## 0.5.2 (2027-01-02)

Bug-fix release driven by new `std.Tape` property-based test suites,
plus Hickory DNS v0.26.4 columns in `docs/BENCHMARKS.md`. The public DNS
API, capability lists and dependencies are unchanged.

- **TCP pipeline handoff (`pkg/net/pipeline.blood`,
  `pkg/net/pipeline_tests.blood`)**: drain complete frames already
  buffered in `Conn.rx` across `Pipeline.new` handoff inside
  `Pipeline.next` and before EOF checks in `Pipeline.read`, instead of
  blocking in `recv_upto` until deadline or returning `UnexpectedEof`.
- **Private registry replace (`pkg/dns/private.blood`,
  `pkg/dns/private_tests.blood`)**: under `.Replace`, remove the old
  entry from both `entries` and the name index before inserting a
  renamed mnemonic so an index rebuild cannot resurrect the stale name;
  also replace the `contains` + `get_view` double lookup with a single
  `get_view` probe.
- **Property-based tests (`Makefile`, `docs/TESTING.md`)**: add four
  `std.Tape` property test suites and run all five under
  `make property-fuzz`: standalone wire codecs, `RR.len` and
  `PacketWriter` rollback (`pkg/dns/wire/wire_property_tests.blood`);
  RSA-2048 Karatsuba/Hensel, Ed25519 `safegcd` and `TsigStream`
  (`pkg/dns/crypto/crypto_property_tests.blood`); `PrivateRegistry` and
  DANE (`pkg/dns/private_property_tests.blood`); and `Conn` TCP framing
  and `Pipeline` (`pkg/net/net_property_tests.blood`).
- **Benchmarks (`docs/BENCHMARKS.md`)**: add Hickory DNS v0.26.4
  comparison columns alongside the 280 paired Blood/miekg baseline
  measurements.

## 0.5.1 (2027-01-02)

Pure-Blood performance release across wire decoding, RSA-2048
verification, constant-time Ed25519 signing, and TCP framing, plus a
full feature and benchmark comparison against Rust's Hickory DNS v0.26.4.
The public DNS API, capability lists and dependencies are unchanged.

- **Wire decoding & domain names (`pkg/dns/wire/names.blood`, `decode.blood`)**:
  decode plain domain names up to 32 bytes in a stack buffer using a
  256-byte plain-label lookup table and `std.bytes.to_str_ascii` (inline
  SSO strings, zero heap allocations); pre-validate wire length and
  pointer bounds in `@cold read_name_medium` before allocating so
  overlong and malformed names fail with zero heap traffic
  (`reject/overlong_name` `232 → 14 ns`, `unpack_domain_plain`
  `24 → 9 ns`, `core/unpack` `671 → 357 ns`). Pre-allocate decoded
  record sections bounded by `(remaining bytes) / 11`, fast-path `A`
  and `AAAA` in `parse_rr`, and avoid cloning `question` in `unpack`.
- **RSA-2048 verification (`pkg/dns/crypto/rsa.blood`)**: replace
  32-limb schoolbook multiplication, squaring and Montgomery REDC with
  3-level Karatsuba (`32 → 16 → 8 → 4`, reusing `p256_mul_wide` and
  `p256_sqr_wide`) and a 2-step 16-limb Hensel-lifted block Montgomery
  reduction (`verify_rsa_2048` `13.8 → 9.5 µs`).
- **Constant-time Ed25519 signing (`pkg/dns/crypto/ed25519.blood`,
  `pkg/dns/dnssec/sign.blood`, `canonical.blood`, `sig0.blood`,
  `verify.blood`)**: add a portable constant-time 4-limb radix-$2^{64}$
  $\mathbb{F}_{2^{255}-19}$ signer using a branchless 5-bit signed comb
  (`26 × 16` affine Niels points), Wuille half-integer `zeta` 10×62
  Bernstein-Yang `safegcd` inversion, cached expanded key material in
  `PrivateKey` (wiped via `std.crypto.Secret`), and single-buffer
  canonical RRset serialization (`sign_ed25519` `9.3 → 5.0 µs`). Add
  unit tests in `pkg/dns/crypto/ed25519_tests.blood`.
- **TCP transport & zone transfers (`pkg/net/conn.blood`,
  `pipeline.blood`)**: open `Conn`'s `Poller` lazily on first wait,
  frame TCP writes with zero-copy `send_vectored2`, reuse a
  cursor-indexed TCP read buffer (`rx` / `rx_pos`) so `read_msg` and
  `read_stream_msg` unpack directly by slice view without per-message
  copies (draining any unread bytes into `Pipeline.new`), and skip
  `Clock.wall()` on unsigned stream messages (`100k` signed TLS AXFR
  `11.86 → 8.48 ms`, `100k` TCP AXFR `6.58 → 6.31 ms` and `83 → 41 ms`
  client CPU).
- **Benchmarks & comparison (`docs/BENCHMARKS.md`,
  `docs/HICKORY_COMPARISON.md`)**: refresh the 280-row `miekg/dns`
  baseline for `v0.5.1` and add a feature audit and comparative
  benchmark report against Rust Hickory DNS v0.26.4 (`aws-lc-rs` and
  `ring`), where 100% pure portable Blood leads across all 43
  microbenchmarks, all 24 DoT server metrics, and all 12 AXFR workloads.
- **Maintainability (`urubu-baseline.json`)**: refresh the Urubu
  baseline for the new fixed-width crypto kernels and hot-path codecs.

## 0.5.0 (2027-01-01)

Standalone wire codecs, opt-in private records, DANE certificate
associations, DoT server adapters, encrypted zone transfers, Blood 0.0.30
support, and a full comparative benchmark baseline against miekg/dns.

- Build with Blood 0.0.30 (`#76630ce8`) and refresh the five locked Blood
  dependencies (`html`, `http`, `schedule`, `tls`, `tls.io`). Non-Windows
  arm64 toolchains now require Clang 18+ or Apple Clang 17+.
- Encode and decode standalone names and resource records. New APIs
  include `PacketWriter` for shared compression and rollback, `RRHeader`
  for decoding RDATA at an offset, record lengths, header text and
  generic RFC 3597 conversion. Compression now handles offset zero.
- Compute `RR.len` and uncompressed `Msg.len` directly without
  allocating or constructing an `Encoder`: a leaf SWAR name-length fast
  path and bitmask-checked SVCB/HTTPS sizer validate identically to
  `RR.pack(false)` at ~4.5 ns vs miekg's ~8.2 ns. Removing the per-write
  sizing flag from `Encoder` and fast-pathing already-sorted SVCB
  parameters also speeds up record and message packing.
- Index private registry names in an open-addressed slot table: lookup
  folds case while hashing, keeps mnemonics of up to six octets in the
  slot word itself, and holds long names by a 47-bit tag before the
  equality pass, so `code_for_name` stays near 3 ns from 1 to 255
  registrations instead of growing to 1.6 µs. Replace-in-place stays
  allocation-free and stale names never survive a remove or replace.
- Add OPT version and Z accessors, DNS timestamp parsing, message size,
  record type, LOC, CERT, ZONEMD and EDE constants, and certificate,
  algorithm and digest name lookups.
- Register bounded private RR codecs explicitly for wire decoding,
  zone parsing and presentation. No global registration is required.
- Build TLSA and SMIMEA owner names in `dns`. Create and compare
  certificate associations in `dns.dot`. Matching is not trust validation.
- Serve bounded DoT sessions with optional ALPN metadata. Transfer AXFR
  and IXFR over authenticated TLS using shared transfer state. The
  dedicated transfer server requires a caller-enforced peer-IP ACL and
  verified TSIG. See [SECURITY.md](SECURITY.md) for the caller's role.
- Publish the 280-row comparative benchmark baseline (`docs/BENCHMARKS.md`,
  `make bench-report`) covering core codecs, wire codecs, private
  records, DANE, rejected inputs, DoT servers and AXFR/IXFR transfers,
  plus the opt-in private name-lookup gate (`make bench-private-name`).
- Workspace change: `dns.dot` now depends on `dns.net`. Capability lists,
  external dependencies and the v1.1.57 Go reference are unchanged.
  RSA and ECDSA signing are still unsupported.

## 0.4.1 (2026-12-31)

This patch updates the toolchain and adds direct TCP bulk-query benchmarks.
The public DNS API is unchanged.

- Build with Blood 0.0.28 and refresh the five locked Blood dependencies.
  On a fresh checkout, run `blood pkg fetch` before `blood load .`.
- Simplify deadline checks in `Pipeline.next` and result allocation in
  `Pipeline.exchange_all`. Test queries beyond the supplied deadline list.
- Add `exchange_1`, `exchange_8` and `exchange_128` to `make bench-pipeline`.
  These simulated TCP workloads check reply order and pipeline draining.
- Separate check-file parsing from execution in `dig` and reuse its parse
  error formatter.
- Add `make urubu` and a Linux CI gate for new or worsened maintainability
  findings and selected metadata changes. Urubu is not a runtime dependency.

## 0.4.0 — 2026-12-31

The capability split, the resolver core, and the encrypted transports.

- The workspace is four packages under `pkg/` that share
  `namespace dns`, so the `dns.*` API is unchanged while consumers
  grant only what they use: the pure `dns` (caps
  `[.Clock, .Fs, .Random, .Scheduler]`, all caller-provided services —
  codec, zone, DNSSEC, crypto, `ClientConfig` and the new resolver
  core; it opens no socket), `dns.net` (client, server,
  `SystemTransport`), `dns.dot` (RFC 7858, over `tls`/`tls.io`) and
  `dns.doh` (RFC 8484, over `http`). The pure library is a fetched
  package: `blood pkg add github:ebastos/blood-dns@v0.4.0 --path
  pkg/dns --caps Clock,Fs,Random,Scheduler` (verified from a fresh
  consumer against the published tag). For a fresh source checkout or
  the library archive, run `blood pkg fetch` before `blood load .`. The
  other tiers are workspace members, because Blood requires a fetched
  package to declare the namespace its name says. Methods moved to
  their type's package (UPDATE, NOTIFY and AXFR/IXFR builders,
  `ClientConfig.server_addrs`); the shared helpers that crossed tiers
  became public (`response_matches`, `RR.pack`, `unpack_into`,
  `RR.tsig`, `now_seconds`, `tsig_generate_packed`, `tsig_sign_body`,
  `client_compress`).
- Resolver core (pure, `resolver/`): the pluggable `QueryTransport`
  service; `Config` with `Upstream` (UDP/TCP/DoT/DoH), res_send
  failover semantics, EDNS/DO/CD; CNAME chasing with
  cycle and hop limits; an RFC 2308-aware TTL cache on `std.SecureMap`
  keyed by name/type/class/DO/CD; RFC 2782 SRV discovery with the
  weighted selection a pure function of explicit draws; typed lookups;
  concurrent batches deduplicated by canonical name and type.
- `dns.net`: `SystemTransport` and `exchange_system`/`exchange_plain`.
- TCP pipelining: complete replies read before their deadlines survive
  later sends, cancellation and shutdown. Blocked writes now respect
  earlier queries' deadlines. Larger windows use a paged wire-ID index,
  swap removal and a cached deadline. `make bench-pipeline` measures
  ten simulated TCP workloads, including 1,024 outstanding queries.
- `dns.dot`: `exchange_dot` (TLS 1.3, SNI, ALPN "dot", RFC 7858
  framing, certificate path checked against the caller's trust store)
  and `DotTransport` with failover across DoT upstreams. Tested against
  a real loopback TLS 1.3 server under a pinned P-256 test PKI, and in
  the Go interop suite against a Go `crypto/tls` server, beside
  miekg's own DoT client.
- `dns.doh`: `exchange_doh` (POST and GET, RFC 8484 section 4.1 ID
  zeroing/restoration, status and media type checks) and `DohTransport`
  with failover across endpoints; `doh_get_url`/`doh_decode_dns_param`
  for DoH servers. Tested over `http.Client.Stub`.
- `bdig`: `+dot[=server-name]` and `+doh[=endpoint]`, `transport=DOT`
  and `transport=DOH` check expectations, and live DoT/DoH lines in
  `tools/dig/checks.txt` (Cloudflare and Google, verified against the
  public CAs).
- Tests: 38 new (scripted transports, virtual-clock cache, SRV draws,
  real loopback TLS, DoH stubs, SystemTransport failover, DoT interop,
  the bdig flag parser), plus two Tape properties (cache TTL laws, SRV
  ordering laws) whose fuzzing pinned the cache's [0, T) expiry
  boundary.
- Documentation: README (the tiers and `blood pkg add`), AGENTS.md, the
  API reference and its new Resolver and transports API map,
  TESTING.md, PLAN.md and the design note
  `docs/plans/2026-12-30-capability-tiers-and-transports.md`.

## 0.3.0 — 2026-12-30

- `tools/dig`: `bdig`, a dig-like query CLI built on the client, with a
  `--check` mode that runs expectation lines against live resolvers.
  Supports `@server`, A/AAAA/DNSKEY and any type mnemonic or `TYPE<n>`,
  `+tcp`, `+dnssec`, `+norecurse`, `+cd`, `+cookie`, `+nsid`, `+short`
  and dig-style section control. The parser and expectation matcher are
  pure and unit-tested; `make check` builds it to `bin/dig`.
- `make integration`: runs `tools/dig/checks.txt` against 1.1.1.1 and
  8.8.8.8 (not part of `make check`: needs outbound network).
- Documentation updated across README, AGENTS.md, docs/API.md,
  docs/TESTING.md, docs/PLAN.md and the dig design doc.

## 0.2.0 — 2026-12-30

Repository reorganization, no API changes.

- The `dns` package is grouped into topical directories: `wire/`, `zone/`,
  `client/`, `serve/`, `dnssec/`, `crypto/` and `rr/`, with `dns.blood` and
  `util.blood` at the root. Every file still declares `namespace dns`; the
  public API is unchanged.
- Tests sit beside their sources in each directory.
- The release tarball and `TestApiMap` now cover every source directory.
- Verification scratch artifacts (`agony/`) are no longer tracked.

## 0.1.0 — 2026-12-30

First public release. A DNS library, stub client and server for the Blood
language, following [miekg/dns](https://github.com/miekg/dns) v1.1.57
where practical, with no dependencies beyond Blood's standard library.

- Wire format: `Msg` pack/unpack with compression, all common RR types,
  EDNS0 options, SVCB/HTTPS parameters, TSIG, SIG(0) and DNSKEY/RRSIG/NSEC/NSEC3.
- Zone files: `ZoneParser` (`$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`),
  `new_rr`, canonical text and RFC 3597 generic records.
- Client: UDP and TCP `Conn`/`Client`, deadlines and cancellation, TCP
  pipelining, TSIG and SIG(0), `resolv.conf` stub resolver (`ClientConfig`),
  `lookup` and `lookup_host`.
- Server: long-running poll-loop `Server`, `ServeMux`, `ResponseWriter`
  handlers, worker pool, TCP answer streaming, TSIG, NOTIFY.
- Transfers and updates: AXFR/IXFR client and server, dynamic UPDATE
  builders.
- DNSSEC: RRSIG verification for Ed25519, ECDSA P-256/P-384 and RSA;
  Ed25519 signing and key generation; NSEC/NSEC3 hashing and matching;
  fixed-width P-256 and P-384 verifiers.
- Verification: Blood unit tests, a Go interop suite against miekg/dns
  v1.1.57 (round-trips, fuzz-style comparisons, API-map enforcement),
  benchmarks, and the `lookup` example.
