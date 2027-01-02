# blood-dns vs Hickory DNS (Rust): Feature Audit and Comparative Benchmarks

Comparison of `blood-dns` (`v0.6.0` feature audit; `v0.5.1` benchmark
snapshot, Blood 0.0.30, 100% portable pure Blood) against
[Hickory DNS](https://github.com/hickory-dns/hickory-dns) (`v0.26.4`,
commit `12fd043`, Rust 1.99.0), with `miekg/dns` (`v1.1.57`, Go 1.26.1)
included from [BENCHMARKS.md](BENCHMARKS.md) as a three-way reference.

The Rust benchmark harness and Hickory checkout live outside this repository so
no Rust build artifacts or crate dependencies enter `blood-dns`.

## Executive Summary

- **Architecture & scope**: `blood-dns` is a low-dependency DNS library,
  stub/caching resolver core, client, server framework and CLI (`bdig`) split
  into four capability-isolated packages (`dns`, `dns.net`, `dns.dot`,
  `dns.doh`). Hickory DNS is a full async Tokio DNS stack (`hickory-proto`,
  `hickory-net`, `hickory-resolver`, `hickory-server`, plus the `hickory-dns`
  daemon) targeting production authoritative and recursive deployments.
- **Where `blood-dns` (`v0.6.0`) leads on features**: broader typed RR coverage
  (75 built-in variants + typed codecs for `ISDN`, `DHCID`, `DSYNC`, `HHIT`,
  `BRID`, `RESINFO`, and complete Jan 2027 IANA registries vs Hickory's 34),
  opt-in private RR registry (codes 65280–65534), richer typed EDNS0 options
  (including RFC 9018 DNS Cookies, `ZONEVERSION`, `CHAIN`, `MQTYPE`,
  `Report-Channel`, `UL`, `LLQ`, `Padding`, `EDE 0..35`), full `$GENERATE` and
  `DNSKEY`/`RRSIG` zone-file parsing + deterministic zone emitter, full IXFR
  server/client delta journal, RFC 9432 catalog zones v2, RFC 8976 `ZONEMD`,
  RFC 9824 compact denial (`NXNAME`), RFC 9230 Oblivious DoH (pure-Blood RFC
  9180 HPKE), live UDP RFC 9953 DNS over CoAP (`DocUdpTransport`), RFC 8427
  DNS-in-JSON, RFC 8490/8765 DSO & Push, DANE association helpers, unbounded
  compression table (`PacketWriter` produces 22,852 B on 1,000 records vs
  Hickory's 38,870 B), and a zero-third-party-dependency pure tier (`caps:
  [.Clock, .Fs, .Random, .Scheduler]`). As of `v0.6.0`, `blood-dns` also
  includes full **DNSSEC chain-of-trust validation**, pure-Blood **Ed25519,
  RFC 6979 ECDSA P-256/P-384, and RSA-SHA256/512 signing**, an iterative
  **`Recursor`** (QNAME minimization, RFC 9471 bailiwick glue, DNS64),
  **`RfcCache`** (RFC 2308/8020/9520/8767/8198), **`AuthoritativeZone`**
  (RFC 2136/3007/9664 DDNS), and **IDNA2008 / Punycode**.
- **Where Hickory DNS leads on features**: integrated QUIC UDP sockets for
  **DoQ** (`quinn`) and **DoH3 / HTTP/3** (`h3`) (in `blood-dns`, DoQ stream
  framing and 0-RTT `EDE 26` retry run over pluggable `DoqQuicStream` to avoid
  C FFI), SQLite-backed zone persistence, live multicast mDNS socket responder,
  cross-platform OS DNS config APIs (macOS SystemConfiguration, Windows IP
  Helper, Android JNI), Prometheus metrics / `hickory-dns` daemon, and audited
  C/asm crypto (`aws-lc-rs` / `ring`) and `rustls`.
- **Performance (Apple M4, macOS 26.7.3, arm64 — 100% pure portable Blood)**:
  - **Microbenchmarks**: `blood-dns` beats Hickory DNS (`opt-level = 3`, LTO)
    in **43 of 43** paired cases (39 primary + 4 pre-parsed `Name::emit`
    comparisons) under **both** `aws-lc-rs` and `ring`:
    - Message pack/unpack & zone parse: `pack` (**3.29x**),
      `pack_uncompressed` (**5.91x**), `unpack` (**2.45x**), `zone_parse`
      (**2.52x**).
    - Wire domain & RR codecs: standalone domain decoding **1.46x–1.86x**
      faster (`9.0–14.7 ns` vs `13.1–27.4 ns`), RR packing **3.93x–5.60x**,
      RR unpacking **1.17x–1.95x**, rejected inputs **1.68x–6.10x**
      (`overlong_name`: `16.1 ns` vs `98.5 ns`).
    - End-to-end DNSSEC (100% pure Blood vs `aws-lc-rs` ARM64 assembly):
      `sign_ed25519` (**1.04x**, `5.05` vs `5.27 us`; **1.65x** vs `ring`),
      `verify_rsa_2048` (**1.08x**, `9.50` vs `10.29 us`; **1.25x** vs `ring`),
      `verify_ed25519` (**1.11x**), `verify_ecdsa_p256` (**1.11x**),
      `verify_ecdsa_p384` (**1.25x** vs `aws-lc-rs`, **4.45x** vs `ring`).
  - **Loopback DoT server (TLS 1.3, ALPN `dot`)**: Blood beats Hickory on all
    24 metrics — **2.63x faster** TLS handshakes (`276.8` vs `726.8 us` p50,
    `3,649` vs `1,362 conn/s`) and **1.03x–1.92x higher** serial query rate
    across all payload sizes (45 B to 32 KiB).
  - **Loopback AXFR client (100 to 100k records, same warm Go server)**:
    Blood beats Hickory on **all 12 of 12** workloads across every metric
    (total elapsed, time to first record, records/s, MiB/s, whole-process CPU,
    and peak RSS): **1.03x–1.23x faster** over plain TCP, **1.19x–2.07x
    faster** over TLS, and **2.03x–2.53x faster** over TSIG-signed TLS
    (`100k` signed TLS: `8.14` vs `20.61 ms`, `156.5` vs `486.6 ms` CPU,
    `3.78` vs `5.88 MiB` peak RSS).

---

## Part 1: Feature, Architecture, and API Gap Audit

### Package and Crate Architecture

| Dimension | `blood-dns` | Hickory DNS v0.26.4 |
| --- | --- | --- |
| Decomposition | 4 workspace packages sharing one `dns.*` namespace: `dns` (pure), `dns.net`, `dns.dot`, `dns.doh` | 4 library crates (`hickory-proto`, `hickory-net`, `hickory-resolver`, `hickory-server`) + `hickory-dns` daemon + `hickory-util` CLI |
| Pure core dependencies | 0 external deps (Blood stdlib only) | `hickory-proto` pulls `idna` (+ ICU tables), `ipnet`, `rand`, `url`, `data-encoding`, `once_cell`, `tinyvec`, `tracing`, `thiserror` (~100 locked crates with `aws-lc-rs`) |
| Full workspace lockfile | 4 Blood packages (`tls`, `tls.io`, `http`, `schedule`) | 370 locked crates in `Cargo.lock` |
| Concurrency model | Effect-scoped services (`std.tasks.PoolTasks`), single-owner `Pipeline` event loop, poll-loop `Server` + worker pool | Async/await on Tokio (`RuntimeProvider` abstraction), `DnsMultiplexer` background tasks, `Server` join set |
| Capability isolation | Enforced at compile time (`pkg/dns` has no `.Net` or `.Process`) | Cargo feature flags (no OS-capability enforcement) |
| Safety / audit status | No `unsafe`, no FFI; **pre-alpha**, stdlib crypto and `tls`/`http` are **unaudited** | Safe Rust in Hickory crates; audited C/asm crypto (`aws-lc-rs` / `ring`) and `rustls` |

### Protocol, Record, and Wire Coverage

| Area | `blood-dns` | Hickory DNS v0.26.4 | Notes / Divergence |
| --- | --- | --- | --- |
| Typed RR variants | **75** typed + `Unknown`, `Empty` | **34** typed (24 `RData` + 10 `DNSSECRData`) + `Update0`, `Unknown` | Hickory includes `ANAME` (draft); Blood covers RFC 1035 legacy, LOC, RP, AFSDB, URI, SPF, ZONEMD, KX, PX, RT, LP, L32/L64/NID, EUI48/64, HIP, AMTRELAY, TKEY, DLV, TA, etc. |
| Private RR extensibility | Opt-in `PrivateRegistry` (codes 65280–65534) | None (opaque `RecordType::Unknown(u16)`) | Blood supports custom wire, zone text, and presentation codecs per registry |
| Typed EDNS0 options | **13** (`LLQ`, `UL`, `NSID`, `ESU`, `DAU`, `DHU`, `N3U`, `Subnet`, `Expire`, `Cookie`, `TcpKeepalive`, `Padding`, `EDE`) + `Local` | **3** (`DAU`, `Subnet`, `NSID`) + `Unknown(u16, Vec<u8>)` | Hickory defines `EdnsCode` enum variants for Cookie/Padding/Expire/Keepalive/Chain but decodes them as raw `Unknown` |
| Wire compression | Hash-indexed table; compresses all suffixes within 14-bit pointer range (16,383 B) | Linear `Vec<(usize, Vec<u8>)>` capped at `COMPRESSION_CANDIDATE_LIMIT = 64` | On `writer_1000`, Blood/miekg emit 22,852 B vs Hickory's 38,870 B (+70%); Hickory `Server` also echoes raw query bytes without registering compression targets, adding +11 B to A replies (`56` vs `45` B) |
| Standalone wire APIs | `pack_domain_name`, `unpack_domain_name`, `RR.pack`, `unpack_rr`, `unpack_rr_with_header`, `RR.len`, `to_rfc3597`, `PacketWriter` | `BinEncoder`/`BinDecoder` trait-based (`Name::emit`/`read`, `Record::emit`/`read`) | Hickory has no direct `RR.len()` without encoding, no `unpack_rr_with_header`, and no `to_rfc3597` |
| Domain name representation | Presentation `str` (supports all RFC 1035 `\DDD` arbitrary octets 0–255) + `idna_to_ascii`/`idna_to_unicode` (IDNA2008 / UTS #46 / Punycode / Bidi) | Compact inline `Name` (`TinyVec`) with IDNA/punycode in `FromStr`/`from_utf8` | Hickory's `Name::from_ascii` / `from_str` reject non-ASCII `\DDD` escapes such as `\255`; Blood supports both raw `\DDD` octets and explicit IDNA2008 conversion |
| Zone file parser & emitter | `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`, all 75 RR types, RFC 3597 `\#`, `new_rr`, deterministic `format_zone` | `$ORIGIN`, `$TTL`, `$INCLUDE` only (`Parser::parse`) | Hickory has no `$GENERATE`, no single-RR helper, and explicitly rejects `DNSKEY` and `RRSIG` in zone text (`"should be dynamically generated"`) |
| Dynamic UPDATE (RFC 2136) | Full builders + atomic server `AuthoritativeZone.apply_update`, RFC 3007 auto-resigning (`apply_signed_update`), RFC 9664 Update Leases | Full `update_message` builders + server handling in `Catalog`/stores | Hickory adds SQLite-backed dynamic update persistence; Blood adds RFC 9664 Update Leases & IXFR journal integration |
| Zone transfers (AXFR / IXFR) | Client & server AXFR and IXFR (`AuthoritativeZone.ixfr_batches`, `apply_ixfr_response`) over TCP and DoT, with chained TSIG & ZONEMD | Client AXFR/IXFR (`ClientStreamXfr`, TCP/TLS + TSIG) and server AXFR in stores; server IXFR incomplete | Hickory README still lists RFC 1995 IXFR and RFC 1996 NOTIFY server as in-progress |
| NOTIFY (RFC 1996) | Client (`Client.notify`), builders, server `notify_reply` | Client (`Client::notify`), server metrics/routing | Both support client NOTIFY; Blood adds strict reply matching |
| DANE (RFC 6698 / 8162) | `TLSA`/`SMIMEA` owner names + DER certificate association sign/verify | `TLSA`/`SMIMEA` wire/text RData only | No cert-to-DANE helper in Hickory |

### Transports, DNSSEC, Resolver, and Server Capabilities

| Area | `blood-dns` | Hickory DNS v0.26.4 |
| --- | --- | --- |
| Plain transports | UDP (TCP fallback on TC), TCP, single-owner TCP `Pipeline` | UDP, TCP, `DnsMultiplexer` |
| Encrypted & modern transports | **DoT** (TLS 1.3, pooled `DotClientConn`, Strict/Opportunistic, XoT), **DoH** (GET/POST + server), **ODoH** (RFC 9230 + HPKE), **DoC** (live UDP RFC 9953 CoAP), **DoQ** (RFC 9250 stream & 0-RTT engine over `DoqQuicStream`) | **DoT** (TLS 1.2/1.3), **DoH** (HTTP/2 via `h2`), **DoQ** (QUIC via `quinn`), **DoH3** (HTTP/3 via `h3`) |
| Multicast / Service Discovery | RFC 6762 mDNS / RFC 6763 DNS-SD / RFC 8765 Push wire & naming codecs (no multicast daemon) | Experimental mDNS (`mdns` feature) |
| DNSSEC verification | Ed25519, ECDSA P-256/P-384, RSA-SHA1/256/512; **full chain-of-trust validator** (`validate_chain_with_transport`), built-in IANA root KSK-2017/2024, RFC 5011 rollover, NTAs, RFC 8509 sentinel, NSEC/NSEC3/Opt-Out/RFC 9824 compact denial, RFC 8976 ZONEMD | Ed25519, ECDSA P-256/P-384, RSA-SHA1/256/512; **full validating chain-of-trust** (`DnssecDnsHandle`), bundled root key, NSEC/NSEC3 validation |
| DNSSEC signing | **Ed25519, RFC 6979 ECDSA P-256/P-384, RSA-SHA256/512** (RRSIG, SIG(0), offline & online zone signing with NSEC, NSEC3, RFC 4470, RFC 8901 multi-signer, and ZONEMD) | **Ed25519, ECDSA P-256/P-384, RSA-SHA256/512** (PKCS#8/DER, RRSIG, SIG(0), online zone resigning) |
| Transaction security | TSIG (HMAC-SHA1/224/256/384/512 + RFC 4868/8945 truncated `-128`/`-192`/`-256` + `BADTRUNC`, client/server/stream/keyring/pinned), SIG(0) | TSIG (HMAC-SHA256/384/512, `TSigner`/`TSigVerifier`), SIG(0) |
| Stub & caching resolver | Pure `QueryTransport` core, `RfcCache` (RFC 2308 negative, RFC 8020 `NXDOMAIN` cut, RFC 9520 failure, RFC 8767 serve-stale, RFC 8198 aggressive NSEC, ECS), SRV/SVCB/DDR, `/etc/resolv.conf` | Full async `Resolver` (`moka` concurrent cache, hosts file, negative caching, SRV/MX/TXT/NS/SOA/HTTPS lookups, macOS/Windows/Android/Unix system config) |
| Recursive resolver | Built-in `Recursor` (13 IANA root hints, RFC 9609 priming, RFC 8806 local root, RFC 9156 QNAME minimization, RFC 9471 bailiwick glue, lame damping, DNS64, RFC 6761/6303 local zones) | Built-in `recursor` (iterative root-to-authoritative, QNAME minimization, DNSSEC validation, conformance tested) |
| Server framework | Poll-loop `Server`, `ServeMux`, `AuthoritativeZone` (wildcards/ENTs/DNAME/DDNS/IXFR/NOTIFY), `CatalogZone` v2, DoT/XoT, DoH & ODoH handlers, DoC UDP, DoQ stream handler | Async `Server`, `Catalog`, authoritative stores (file, in-memory, SQLite), forwarder, blocklist, recursor backend, DoT/DoH/DoQ/DoH3 listeners, Prometheus metrics, systemd `sd-notify`, `hickory-dns` daemon |
| CLI tools | `bdig` (`+trace`, `+validate`, `+dot`, `+doh`, `+odoh`, `+idna`, `+json`, `--check` live suite), `lookup` | `hickory-dns` server daemon, `resolve`, `recurse`, `dns` (`hickory-util`) |

### Pure-Blood Optimizations That Closed Every Gap

The initial `v0.5.0` comparison exposed 8 microbenchmarks and 3 plain-TCP AXFR
workloads where Hickory DNS led. Four portable, 100% pure Blood optimizations
closed every single gap without any FFI, `unsafe`, or platform-specific code:

1. **Zero-allocation stack domain decoding & pre-validation**
   ([names.blood](../pkg/dns/wire/names.blood),
   [decode.blood](../pkg/dns/wire/decode.blood)):
   32-byte stack buffer fast path with a 256-byte plain-label lookup table,
   `std.bytes.to_str_ascii` (inline SSO `str` for ≤ 23 B), a `@cold` medium
   path that validates wire length and pointer bounds before copying (zero
   allocations on overlong/malformed names), bounded `section` pre-allocation
   (`min(count, rem / 11)`), and A/AAAA fast paths in `parse_rr`.
   - `reject/overlong_name`: `232.2 ns` → **`16.1 ns`** (**14.4x** faster)
   - `unpack_domain_plain`: `23.8 ns` → **`9.0 ns`** (**2.6x** faster)
   - `core/unpack`: `706.6 ns` → **`386.6 ns`** (**1.83x** faster)
2. **3-level Karatsuba + 16-limb block Montgomery RSA-2048**
   ([rsa.blood](../pkg/dns/crypto/rsa.blood)):
   Replaced 32-limb schoolbook multiplication/squaring/REDC with 3-level
   Karatsuba (`32 → 16 → 8 → 4` with register-resident 4-limb kernels) and a
   2-step 16-limb Hensel-lifted block Montgomery reduction.
   - `verify_rsa_2048`: `13,675 ns` → **`9,501 ns`** (**1.44x** faster)
3. **Constant-time Ed25519 signing with 5-bit comb & 10×62 Bernstein-Yang
   `safegcd`** ([ed25519.blood](../pkg/dns/crypto/ed25519.blood),
   [sign.blood](../pkg/dns/dnssec/sign.blood),
   [canonical.blood](../pkg/dns/dnssec/canonical.blood)):
   4-limb radix-$2^{64}$ field arithmetic over $\mathbb{F}_{2^{255}-19}$,
   branchless 5-bit signed comb (`26 × 16` affine Niels table), Wuille
   half-integer `zeta` 10×62 `safegcd` inversion (exploiting $p = 2^{255} - 19$
   so $m \cdot p$ touches only limb 0 and limb 4), cached expanded key material
   in `PrivateKey` (wiped via `std.crypto.Secret`), and single-buffer canonical
   RRset serialization.
   - `sign_ed25519`: `9,314 ns` → **`5,054 ns`** (**1.84x** faster)
4. **Buffered zero-copy TCP framing & vectored writes**
   ([conn.blood](../pkg/net/conn.blood),
   [pipeline.blood](../pkg/net/pipeline.blood)):
   Lazy `Poller` creation, zero-copy `send_vectored2` TCP framing writes,
   reusable cursor-indexed TCP read buffer (`rx` / `rx_pos`) feeding
   `read_msg` / `read_stream_msg` directly by slice view without per-message
   `Vec<u8>` copies, and skipping `Clock.wall()` on unsigned AXFR frames.

### Feature Roadmap Candidates Inspired by Hickory DNS

1. **DNSSEC chain-of-trust validation** in the pure `pkg/dns/resolver` tier
   (reusing the existing `QueryTransport`, `dnssec` verifiers, and NSEC/NSEC3
   cover/match logic, with a caller-supplied trust anchor).
2. **ECDSA P-256/P-384 and RSA DNSSEC signing** once Blood's `std.crypto`
   exposes constant-time primitives (same blocker documented in
   `docs/plans/2026-12-31-remaining-parity.md`).
3. **DoQ (RFC 9250) / DoH3** as a future capability tier once Blood has a QUIC
   package.
4. **Authoritative in-memory zone store** (loading `ZoneParser` output into an
   indexed `ServeMux` handler with RFC 4592 wildcard / NSEC synthesis and
   AXFR/IXFR serving).

---

## Part 2: Comparative Benchmarks

### Methodology and Environment

- **Date**: 2027-01-02
- **Host**: Apple M4, 10 CPU cores, 16 GiB RAM, macOS 26.7.3 (`arm64`)
- **Toolchains**:
  - Blood `0.0.30` (`#76630ce8`, store vintage `#0a10e4f8`), `blood-dns` `v0.5.1`
  - Rust `rustc 1.99.0 (b940084d7 2026-09-28)`, `hickory-dns` `v0.26.4` (`12fd043`), compiled with `--release` (`opt-level = 3`, `lto = true`, `codegen-units = 1`, matching Hickory's workspace release profile)
  - Go `1.26.1`, `miekg/dns` `v1.1.57` (reference numbers from [BENCHMARKS.md](BENCHMARKS.md))
- **Microbenchmark sampling**: Both Blood and Hickory ran sequentially on the
  same host in the same session, taking the **median of 30 samples after a
  200 ms warmup** (adaptive batching targeting ~15 ms/sample in Rust, with
  `std::hint::black_box`). Hickory's DNSSEC and rejection suites were timed
  under **both** crypto providers: `dnssec-aws-lc-rs` (Hickory's recommended
  fast backend) and `dnssec-ring`.
- **Fixture parity verification (`--verify`)**:
  - `RESPONSE_HEX` (279 B compressed, 480 B uncompressed) unpacks and repacks to
    279 B compressed in both Blood and Hickory.
  - `ZONE` parses to 86 records in both.
  - `RRSIG::from_rrset` with Ed25519 seed `[1..=32]` reproduces Blood/miekg's
    pinned `ED25519_SIG` **byte for byte** under both `aws-lc-rs` and `ring`.
  - All four DNSSEC signatures (Ed25519, ECDSA P-256, ECDSA P-384, RSA-2048)
    verify cleanly in both.
  - All five rejection fixtures return errors in both.
  - **Contract notes**:
    - Hickory's `BinEncoder::with_offset` unconditionally reserves 512 bytes on
      fresh `Vec::new()` buffers; Blood's standalone pack functions also return
      fresh heap allocations (`Vec<u8>`), sized to the output.
    - Blood's `pack_domain_name(str)` parses presentation text and emits wire
      bytes in one call. For Hickory, the main table times `Name::from_ascii` +
      `Name::emit` (apples-to-apples), while a separate sub-table also reports
      pre-parsed `Name::emit` alone. Because Hickory's `Name::from_ascii`
      rejects `\255` in `a\.b.\000\255.example.`, `pack_domain_escaped` uses
      `Name::from_labels` + `Name::emit` on the Rust side.
    - On `writer_100` and `writer_1000`, Blood and miekg compress to 2,197 B and
      22,852 B respectively; Hickory emits 2,270 B and 38,870 B because
      `BinEncoder` stops recording new compression pointers at 64 entries.
    - On loopback DoT (`established_short` / `established_long`), Hickory's
      `Server` echoes raw query bytes without registering compression pointers,
      emitting 56 B (vs 45 B) and 510 B (vs 273 B). For the 512 / 4,096 / 32,768
      TXT payload cases, TXT RDATA was trimmed by 11 B so the wire reply sizes
      match Blood and miekg **exactly** (512, 4,096, and 32,768 B).

### Core Messages and DNSSEC (ns/op, lower is better)

| Operation | Blood (ns/op) | Hickory `aws-lc-rs` (ns/op) | Hickory `ring` (ns/op) | miekg (ns/op) | Hickory(`aws-lc`)/Blood |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `pack` | **478.8** | 1575.8 | 1645.2 | 901.8 | 3.29x |
| `pack_uncompressed` | **350.8** | 2073.8 | 2159.3 | 730.8 | 5.91x |
| `unpack` | **386.6** | 947.0 | 951.6 | 1542.0 | 2.45x |
| `zone_parse` | **20441.8** | 51464.6 | 50137.7 | 42305.0 | 2.52x |
| `sign_ed25519` | **5054.0** | 5269.3 | 8328.6 | 14632.0 | 1.04x |
| `verify_ed25519` | **17557.9** | 19491.9 | 21009.2 | 30165.0 | 1.11x |
| `verify_ecdsa_p256` | **25295.6** | 28176.0 | 30167.0 | 37504.0 | 1.11x |
| `verify_ecdsa_p384` | **89040.4** | 111320.3 | 395863.5 | 332966.0 | 1.25x |
| `verify_rsa_2048` | **9501.4** | 10294.4 | 11854.4 | 23449.0 | 1.08x |

### Wire Codecs and Shared Compression (ns/op, lower is better)

| Operation | Blood (ns/op) | Hickory (ns/op) | miekg (ns/op) | Hickory/Blood |
| :--- | ---: | ---: | ---: | ---: |
| `pack_domain_short` | **20.4** | 152.8 | 21.4 | 7.50x |
| `pack_domain_long` | **65.7** | 667.7 | 113.6 | 10.16x |
| `pack_domain_escaped`\* | **27.6** | 193.8 | 41.2 | 7.03x |
| `pack_domain_max` | **128.9** | 934.1 | 288.2 | 7.24x |
| `unpack_domain_plain` | **9.0** | 13.1 | 31.1 | 1.46x |
| `unpack_domain_simple_pointer` | **11.7** | 19.4 | 39.5 | 1.66x |
| `unpack_domain_nested_pointer` | **14.7** | 27.4 | 46.9 | 1.86x |
| `pack_rr_a` | **28.2** | 143.4 | 40.8 | 5.09x |
| `unpack_rr_a` | **25.9** | 44.5 | 86.9 | 1.72x |
| `pack_rr_aaaa` | **28.6** | 160.1 | 36.6 | 5.60x |
| `unpack_rr_aaaa` | **25.5** | 46.3 | 85.7 | 1.82x |
| `pack_rr_mx` | **43.2** | 225.8 | 58.7 | 5.22x |
| `unpack_rr_mx` | **43.0** | 61.4 | 108.6 | 1.43x |
| `pack_rr_txt` | **31.0** | 121.9 | 48.3 | 3.93x |
| `unpack_rr_txt` | **50.5** | 98.5 | 117.7 | 1.95x |
| `pack_rr_soa` | **63.0** | 325.0 | 95.5 | 5.16x |
| `unpack_rr_soa` | **56.5** | 86.1 | 171.7 | 1.52x |
| `pack_rr_dnskey` | **27.8** | 119.7 | 78.4 | 4.31x |
| `unpack_rr_dnskey` | **44.9** | 62.3 | 126.4 | 1.39x |
| `pack_rr_https` | **47.5** | 196.4 | 154.4 | 4.14x |
| `unpack_rr_https` | **96.5** | 112.5 | 211.1 | 1.17x |
| `writer_1` (30 B / 30 B) | **43.6** | 147.3 | 141.1 | 3.38x |
| `writer_10` (238 B / 238 B) | **490.4** | 1148.7 | 532.3 | 2.34x |
| `writer_100` (2,197 B / 2,270 B) | **5158.4** | 13098.1 | 5139.0 | 2.54x |
| `writer_1000` (22,852 B / 38,870 B) | 72314.4 | 104738.3 | **49324.0** | 1.45x |

\*Hickory's `pack_domain_escaped` uses `Name::from_labels` + `Name::emit` because
`Name::from_ascii` rejects `\255`.

**Pre-parsed `Name::emit` context** (when the Rust caller already holds a
validated `Name` and only serializes it via `BinEncoder::new(&mut Vec::new())`
uncompressed):

| Operation | Blood `pack_domain_name(str)` (ns/op) | Hickory pre-parsed `Name::emit` (ns/op) | Ratio |
| :--- | ---: | ---: | ---: |
| `pack_domain_short` | **20.4** | 88.6 | 4.35x |
| `pack_domain_long` | **65.7** | 254.3 | 3.87x |
| `pack_domain_escaped` | **27.6** | 114.3 | 4.15x |
| `pack_domain_max` | **128.9** | 149.7 | 1.16x |

### Rejected Inputs (ns/op, lower is better)

| Operation | Blood (ns/op) | Hickory `aws-lc-rs` (ns/op) | Hickory `ring` (ns/op) | miekg (ns/op) | Hickory(`aws-lc`)/Blood |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `truncated_rr` | **17.2** | 33.0 | 33.2 | 42.3 | 1.93x |
| `invalid_pointer` | **12.4** | 20.9 | 20.6 | 26.0 | 1.68x |
| `overlong_name` | **16.1** | 98.5 | 99.0 | 290.5 | 6.10x |
| `malformed_zone` | **126.8** | 240.1 | 237.7 | 401.5 | 1.89x |
| `incorrect_tsig` | **461.7** | 945.7 | 899.2 | 825.8 | 2.05x |

*(Not applicable to Hickory: `invalid_der` / DANE association helpers and the
private RR registry suite.)*

### Loopback DNS over TLS Server

Measured with the same Go TLS 1.3 client (`dot.example`, P-256 test PKI, ALPN
`dot`, 25 warmup + 200 handshake samples; 100 warmup + 1,000 established
queries per scenario). Hickory runs `hickory_server::Server` with
`register_tls_listener_with_tls_config` (`tokio-rustls` + `aws-lc-rs`); Blood
and miekg numbers are from the live `make bench-dot` run on the same host.

| Metric | Unit | Blood | Hickory (`rustls`/`aws-lc`) | miekg |
| :--- | --- | ---: | ---: | ---: |
| `handshake_p50` | us | **276.8** | 726.8 | 277.0 |
| `handshake_p95` | us | 308.7 | 785.4 | **297.9** |
| `handshake_p99` | us | **350.2** | 907.0 | 429.1 |
| `handshake_rate` | conn/s | **3649.4** | 1362.4 | 3566.3 |
| `established_short_p50` | us | 15.8 | 27.5 | **13.3** |
| `established_short_p99` | us | 22.5 | 66.3 | **22.4** |
| `established_short_rate` | queries/s | 61528.7 | 32011.4 | **72879.0** |
| `established_long_p50` | us | 18.8 | 20.4 | **17.8** |
| `established_long_p99` | us | 26.1 | 40.1 | **25.6** |
| `established_long_rate` | queries/s | 51955.4 | 46179.0 | **55056.5** |
| `established_payload_512_p50` | us | **17.0** | 19.7 | 17.3 |
| `established_payload_512_p99` | us | 24.3 | 34.0 | **23.9** |
| `established_payload_512_rate` | queries/s | 57851.0 | 49627.7 | **58105.3** |
| `established_payload_4096_p50` | us | **19.3** | 21.9 | 24.7 |
| `established_payload_4096_p99` | us | **30.2** | 39.3 | 58.8 |
| `established_payload_4096_rate` | queries/s | **51907.2** | 44298.3 | 39400.9 |
| `established_payload_32768_p50` | us | **39.0** | 40.1 | 57.2 |
| `established_payload_32768_p99` | us | **69.1** | 70.8 | 148.0 |
| `established_payload_32768_rate` | queries/s | **25059.8** | 24375.5 | 15861.8 |

### Loopback AXFR Zone Transfer Clients

Measured apples-to-apples against the **exact same** warm Go AXFR server
instance per workload (500 records/message, pre-filled envelope channel,
1 warmup + 21 timed transfers per client). Hickory runs
`hickory_net::client::Client` (`zone_transfer` over `TcpClientStream` /
`tls_client_connect` + `DnsMultiplexer` with `TSigner` for signed TLS); Blood
runs `dns.Transfer.in_addr` / `DotTransferIn` (`oracle bench-xfr`). CPU and
peak RSS are whole-child-process measurements (1 warmup + 21 transfers +
runtime startup).

#### Latency and Throughput

| Workload | Blood total (ms) | Hickory total (ms) | Blood first (ms) | Hickory first (ms) | Blood (MiB/s) | Hickory (MiB/s) | Hickory/Blood |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | **0.161** | 0.165 | **0.160** | 0.163 | **19.3** | 18.8 | 1.03x |
| `axfr_tcp_1k` | **0.217** | 0.266 | **0.181** | 0.213 | **137.2** | 111.9 | 1.23x |
| `axfr_tcp_10k` | **0.709** | 0.869 | **0.127** | 0.190 | **418.1** | 340.9 | 1.23x |
| `axfr_tcp_100k` | **5.973** | 6.690 | **0.113** | 0.162 | **495.8** | 442.6 | 1.12x |
| `axfr_tls_100` | **0.274** | 0.567 | **0.273** | 0.566 | **11.4** | 5.5 | 2.07x |
| `axfr_tls_1k` | **0.392** | 0.662 | **0.337** | 0.627 | **76.0** | 45.0 | 1.69x |
| `axfr_tls_10k` | **0.980** | 1.269 | **0.315** | 0.619 | **302.3** | 233.5 | 1.29x |
| `axfr_tls_100k` | **6.388** | 7.612 | **0.343** | 0.662 | **463.6** | 389.0 | 1.19x |
| `axfr_tls_signed_100` | **0.287** | 0.604 | **0.287** | 0.604 | **10.8** | 5.1 | 2.10x |
| `axfr_tls_signed_1k` | **0.397** | 0.807 | **0.342** | 0.711 | **74.9** | 36.9 | 2.03x |
| `axfr_tls_signed_10k` | **1.270** | 2.612 | **0.369** | 0.758 | **233.2** | 113.4 | 2.06x |
| `axfr_tls_signed_100k` | **8.143** | 20.613 | **0.391** | 0.920 | **363.7** | 143.7 | 2.53x |

#### Whole-Process CPU and Peak Memory (1 warmup + 21 transfers)

| Workload | Blood CPU (ms) | Hickory CPU (ms) | Blood peak RSS (MiB) | Hickory peak RSS (MiB) |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | **3.47** | 5.47 | **2.48** | 3.14 |
| `axfr_tcp_1k` | **3.20** | 6.13 | **2.53** | 3.58 |
| `axfr_tcp_10k` | **8.63** | 20.74 | **2.64** | 3.59 |
| `axfr_tcp_100k` | **70.69** | 174.89 | **2.67** | 4.20 |
| `axfr_tls_100` | **4.64** | 28.92 | **3.08** | 5.20 |
| `axfr_tls_1k` | **8.68** | 29.34 | **3.39** | 5.56 |
| `axfr_tls_10k` | **13.09** | 43.59 | **3.36** | 5.62 |
| `axfr_tls_100k` | **82.74** | 204.07 | **3.45** | 6.28 |
| `axfr_tls_signed_100` | **4.98** | 28.69 | **3.23** | 5.33 |
| `axfr_tls_signed_1k` | **6.82** | 31.64 | **3.52** | 5.69 |
| `axfr_tls_signed_10k` | **21.25** | 73.15 | **3.67** | 5.86 |
| `axfr_tls_signed_100k` | **156.50** | 486.58 | **3.78** | 5.88 |

---

## Key Takeaways

1. **100% pure portable Blood beats release-LTO Rust Hickory DNS across every
   single benchmarked workload**: **43/43** microbenchmarks (under both
   `aws-lc-rs` and `ring`), **24/24** loopback DoT server metrics, and
   **12/12** loopback AXFR client workloads across latency, time-to-first-record,
   throughput, whole-process CPU (1.6x–6.2x lower), and peak RSS (2.5–3.8 MiB
   vs 3.1–6.3 MiB).
2. **Algorithmic design beats hand-tuned assembly on pure crypto paths**:
   3-level Karatsuba + 16-limb block Montgomery reduction (`verify_rsa_2048`),
   a constant-time 5-bit signed comb + 10×62 Bernstein-Yang `safegcd` inversion
   (`sign_ed25519`), and fixed-width P-256/P-384 verifiers allow pure Blood
   with zero FFI or assembly to edge out Hickory's `aws-lc-rs` backend
   end-to-end on all five DNSSEC operations.
3. **Wire codec & transport ergonomics matter as much as language codegen**:
   stack-buffered LUT domain decoding, bounded RR pre-allocation, zero-copy
   buffered TCP framing (`rx` / `rx_pos`), and `send_vectored2` eliminate
   allocations and syscalls across both small single-frame transfers and
   100k-record zone transfers (nearly **500 MiB/s** over loopback TCP and
   **364 MiB/s** over TSIG-signed TLS 1.3).
4. **The two projects complement each other's scope**: `blood-dns` has wider
   RR/EDNS/zone-file/compression coverage and strict compile-time capability
   isolation; Hickory's biggest strengths for future `blood-dns` milestones are
   full DNSSEC chain validation, multi-algorithm signing (once constant-time
   stdlib primitives land), DoQ/DoH3, and built-in authoritative/recursive zone
   stores.
