# Testing and verification

How blood-dns is verified: the Blood unit tests, the Go interop suite
against miekg/dns v1.1.57, fuzz-style comparisons, and the benchmarks.
CI runs `make check` and `make fuzz` on Linux and macOS, plus `make urubu`
on Linux. Benchmarks run separately.

## Verification

```sh
make test       # Blood unit tests, no external DNS service
make interop    # build the Blood peer, run Go loopback tests
make check      # both suites, type checking, lint, example and dig build
make urubu      # project baseline and metadata review against HEAD
make integration # live resolver checks (tools/dig/checks.txt, network)
make fuzz       # longer fuzz runs: DNS_FUZZ_N cases, 300000 by default
make property-fuzz # longer Tape runs of all property test suites: PROP_FUZZ_N, 100 by default
make bench      # Blood benchmarks, then miekg's on the same inputs
make bench-report # Validate fixtures, then print the complete paired Markdown report
make bench-pipeline # Simulated TCP pipeline windows, not a performance gate
```

## Urubu maintainability checks

Use Urubu 0.6.1 on PATH after `blood pkg fetch && blood load .`. Run
`blood check` first if the compiler store is stale. The scanner uses the
read-only store and excludes the Blood dependency caches, not project tests.

- `make urubu` fails on new or worsened warnings and errors relative to
  `urubu-baseline.json`. Run `urubu check --read-only-store --format grouped`
  to see existing findings as well.
- `make urubu URUBU_BASE=<commit>` also compares lint exceptions, native
  configuration and conflicting toolchain pins (H021, H022, H024) with that
  revision. CI uses the PR base or the previous push tip. On new refs the
  baseline still runs, but HEAD is compared with itself for metadata.
- Urubu 0.6.1 refuses historical compiler snapshots with `source: .Blood`.
  The metadata review does not compare API signatures or reachability across
  revisions. The current-tree scan still uses the compiler.

Do not regenerate the baseline to clear a failing check. For an intentional
refresh, run `urubu baseline create . --read-only-store -o /tmp/dns-new.json`
with a new output path. Compare the findings with the tracked baseline and
review each addition before replacing it. Keep one finding per line for diffs.

The Go harness needs Go 1.23+ and fetches its pinned dependencies on first
use. It compares uncompressed wire bytes after round-tripping compressed
and uncompressed Go packets through Blood. It also tests both directions
over UDP and TCP, negative answers, mismatches, timeout and truncation.

Fuzz-style tests check that Blood never traps or hangs on input, and
agrees with miekg on what it accepts:

- `TestWireFuzz` feeds random bytes, random typed records and mutated
  packed messages (bit flips, inserted, deleted and cut octets, count and
  length edits, planted pointers, splices) to `unpack` through the
  oracle's `present` mode. Where both accept, the repacks and texts must
  match. A one-sided accept is traced to its record by unpacking
  prefixes and put in a narrow bucket, each checked for its cause:
  - A pointer Blood refuses (`BadPointer` or `ShortPacket`): in the
    question name, the owner, or a compression pointer in the RDATA of a
    type with names there.
  - OPT placement (`InvalidRecord`): with the misplaced OPTs retyped to
    65280, Blood must accept the message and match miekg.
  - An OPT option miekg refuses alone: Blood prints exactly that option
    as `LOCAL OPT: <code>:0x<data>`, and the rest must match miekg's
    message with the option's code made unknown.
  - RDATA cut off where miekg reads zeros (judged before pointers, as
    octets that look like one may be other fields), an AMTRELAY
    discovery gateway, and a CAA tag that is not UTF-8.
  - A fixed edge frame for each pointer and OPT bucket runs every time.
- `TestZoneFuzz` feeds random token soup and mutated zone lines, most
  after a `$TTL`, with `$INCLUDE` lines (includes are off in both) and
  new_rr corpus records of every type mixed in, to `ZoneParser` through
  the `zone-fuzz` mode, and compares every record's wire and text and
  the error text. Each corpus record is also judged as `TestNewRR`
  judges it, and a row that differs on one must be Blood's `new_rr` row
  for it. Buckets: an empty owner; empty RDATA (the same octets up to an
  RDLENGTH of 0); canonical text; a bad name escape, where miekg's
  record or error must come from the token; and a relative name the
  origin, or a `$GENERATE` chain of `$ORIGIN`s, makes over 255 octets,
  where the chain is followed to the step that passes 255 and miekg must
  take the name. Zone text must be valid UTF-8, as Blood takes a `str`.
- Any case outside the buckets fails the test, with the input logged; an
  oracle trap or hang keeps the batch in a temporary file, logs its
  path, and bisects it to one input.
- `make check` runs 6000 wire and 3000 zone cases, under a second each.
  `make fuzz` runs the fuzz tests with `DNS_FUZZ_N` cases (300000 by
  default) for the wire and zone tests, about 12 s in all; `DNS_FUZZ_SEED`
  sets the seed, which is logged. Case i depends on the seed alone, so
  reproducing a failure at case i needs the same seed and `DNS_FUZZ_N`
  of at least i+1.
- fuzz_tests.blood runs the same kinds of input through `unpack` (what
  packs must unpack to the same message and text), `ZoneParser` and
  `new_rr` in Blood alone.
- Six `std.Tape` property test files run under `make check` (seeds 0-7
  each) and `make property-fuzz` (`PROP_FUZZ_N` candidates per property,
  100 by default): `pkg/dns/property_tests.blood` (core laws catalogued in
  `agony/property-catalog.md`: pack/unpack round-trip and exact `len`
  including messages past the 16 KiB compression-pointer limit, truncation
  bounds and double-truncate monotonicity, rcode round-trip, name/label
  laws, `is_duplicate`/`dedup` laws, RR text round-trip, EDNS option
  helper idempotence, Ed25519 sign/verify with tamper rejection,
  resolv.conf bounds, `reverse_addr`, cache TTL clamp/countdown and SRV
  ordering), `pkg/dns/wire/wire_property_tests.blood` (standalone wire
  codecs, `RR.len` and `PacketWriter` rollback),
  `pkg/dns/crypto/crypto_property_tests.blood` (RSA-2048
  Karatsuba/Hensel, Ed25519 `safegcd` and `TsigStream`),
  `pkg/dns/private_property_tests.blood` (`PrivateRegistry` and DANE),
  `pkg/dns/rfc_property_tests.blood` (RFC 1982 serial arithmetic, RFC
  4034/6840 canonical ordering, RFC 2181 TTL clamping and RRset
  uniformity, RFC 9018 DNS Cookies, RFC 3597 zone emit/parse round-trips,
  and RFC 9180/9230 HPKE + ODoH query-bound encryption), and
  `pkg/net/net_property_tests.blood` (`Conn` TCP framing and `Pipeline`).
  Run one property with
  `blood test <file> -k '<name>' --fuzz <n>`.
- RFC completeness unit and vector suites verify every protocol area in
  `docs/RFCs/06-master-checklist.md`: `pkg/dns/serial_tests.blood` and
  `pkg/dns/idna_tests.blood` (RFC 1982, RFC 2181, RFC 9619, 0x20, IDNA2008 /
  Punycode / Bidi), `pkg/dns/wire/{iana,truncate_rrset,edns_ext,json,dso,modern_transports}_tests.blood`
  (January 2027 IANA registries, RRset-atomic truncation, RFC 9018 Appendix A
  cookie vectors, RFC 8427 DNS-in-JSON, RFC 8490/8765 DSO & Push, RFC 9250 DoQ,
  RFC 9953 DoC, RFC 9463 DNR, RFC 6762/6763 mDNS/DNS-SD),
  `pkg/dns/rr/ext_rr_tests.blood` (ISDN, DHCID, DSYNC, HHIT/BRID, RESINFO,
  OPENPGPKEY, CAA RFC 8657, RFC 8482 ANY, RFC 9460 SVCB),
  `pkg/dns/dnssec/{zonemd,anchors,zone_signer,ecdsa_sign,validate}_tests.blood` and
  `pkg/dns/resolver/validate_chain_tests.blood` (RFC 8976 Appendix A.1 ZONEMD
  vector, RFC 9718/5011/7646/8509/7583 trust anchors, RFC 6979 Appendix A.2.5
  ECDSA P-256/P-384 & RSA-SHA256/512 signing, NSEC/NSEC3/RFC 4470/RFC
  9824 zone signing & chain validation, RFC 8945 truncated TSIG),
  `pkg/dns/zone/{emit,store,xfr_ddns,catalog_notify}_tests.blood` (RFC 3597
  zone emitter, authoritative server engine, AXFR/IXFR deltas, RFC 2136/3007/9664
  DDNS & leases, RFC 1996 NOTIFY, RFC 9432 catalog zones),
  `pkg/dns/resolver/{rfc_cache,special_names,recursor}_tests.blood` (RFC
  2308/8020/9520/8767/7871/8198 cache, RFC 6761/6303/7686/8375/2317 special &
  reverse zones, RFC 1034/9156/9471/9609/8806/6147/6724/8305/9539 iterative
  recursor), `pkg/net/modern_net_tests.blood` (live loopback UDP RFC 9953 DoC
  client/server & `DocUdpTransport`, plus RFC 9250 DoQ stream exchange & 0-RTT
  `EDE 26` automatic 1-RTT retry), `pkg/dot/dot_pool_tests.blood` (`DotClientConn` TLS 1.3 pooling,
  pipelining & RFC 8310 Strict/Opportunistic profiles), and
  `pkg/doh/{doh_server,odoh}_tests.blood` + `pkg/dns/crypto/hpke_odoh_tests.blood`
  (RFC 8484 DoH server & URI templates, RFC 9180 Appendix A.1.1 HPKE vector,
  and RFC 9230 Oblivious DoH).

`TestApiMap` holds the API map to miekg v1.1.57 and the Blood source:
all 1182 exports of `dns` and `dnsutil` must be covered, with a Blood
name or a reason for the omission. To see the current counts, run
`(cd interop && go test -count=1 -v -run '^TestApiMap$' .)`. These
count names, not behavioral parity. For instance, mapping a signing
method does not mean every algorithm is available.

## Standalone codecs and lookup tables

Rebuild the oracle before running focused Go tests. For example:

```sh
blood build oracle.main -o interop/oracle
(cd interop && go test -count=1 -run '^Test(PackDomainName|UnpackDomainName|RRPack.*|UnpackRR.*|PacketWriter.*|Helper.*|EdnsAPI.*|TableApi.*|PrivateAPI.*)$' .)
```

- `TestUnpackDomainName`, `TestUnpackRR` and `TestUnpackRRWithHeader`
  pass offsets into the original packet. They compare the next offset
  as well as the value, and distinguish forward pointers, missing
  headers and partially present fields from ordinary truncation.
- `TestPackDomainName`, `TestRRPack*` and `TestPacketWriter*` compare
  bytes and lengths with Go. The Blood tests cover zero-offset pointers,
  the 14-bit pointer boundary, compression-table growth and rollback.
  Include `make property-fuzz` when changing the compression paths.
- `TestHelper*` compares the header-length predicate, header text and
  RFC 3597 conversion. `TestEdnsAPI*` checks neighboring TTL bits and
  timestamp parsing. `TestTableApi*` checks lookup strings and missing
  entries; `TestApiMap` checks the mapped numeric constants.
- `TestPrivateAPIWire` checks opt-in registration against miekg's global
  handlers, including empty RDATA, replacement, callback failure and
  output limits. Keep the Go registration cases serial and unregister
  test types so other tests see the normal type table.
  `TestPrivateAPIZoneText` and `TestPrivateAPIPresentation` compare
  registry-aware parsing and formatting, including fallback to RFC 3597.
  The Blood tests in `pkg/dns/private_tests.blood` cover the name index
  `code_for_name` reads: prefix and suffix collisions, names through 63
  octets, invalid and non-ASCII bytes, removals and replaces leaving no
  stale names, the full private-use range, tombstone churn across short
  and long names, and the zone parser's snapshot of the registry.

## Resolver core, encrypted transports

The pure resolver core (`pkg/dns/resolver/`) is tested over scripted
`QueryTransport` layers (a layer answering from a table of questions,
in `pkg/dns/resolver/resolve_tests.blood`): the CNAME chase (single, inline and
multi-hop chains, cycles, the hop limit), a non-NOERROR rcode returned
rather than failed (the typed lookups are what fail `Response`), reply
validation (`Mismatch` for a forged ID or another question), EDNS and
CD taken from the `Config`, the typed lookups, the batch resolution
(deduplicated by canonical name and type — a counting layer on a
`std.sync` atomic proves one exchange for three spellings — with
results in input order), and `resolve_cached` on a virtual clock
(`std.sys.Clock.Test`), TTLs counted down to the smallest TTL's expiry.
The cache laws (`pkg/dns/resolver/cache_tests.blood`) cover cacheability
(RFC 2181 section 8 for positive answers, RFC 2308 section 5 for
negative ones, neither for TC or other rcodes or a negative answer
without a SOA), the countdown, the DO/CD/type/class part of the key,
and the bounded eviction; two Tape properties (`pkg/dns/property_tests.blood`,
catalogued in `agony/property-catalog.md`) pin the TTL clamp/countdown
and the SRV ordering laws. `pkg/dns/resolver/srv_tests.blood` pins the RFC 2782
weighted selection as a function of explicit draws.

The transports are tested against real peers:

- `dns.net` (`pkg/net/transport_tests.blood`): `SystemTransport` on the
  loopback with forked server tasks — failover to the next upstream on
  SERVFAIL, the last reply out of rounds, a silent server timing out,
  `Unsupported` for an encrypted upstream, and a `resolve` that chases
  a CNAME end to end.
- `dns.dot` (`pkg/dot/dot_tests.blood`): a real loopback TLS 1.3 server
  (`tls.io`'s server handshake) under a pinned P-256 test PKI — a full
  exchange, a wrong server name failing the certificate check, a bad
  name, a closed port, a listener that never handshakes, and
  `DotTransport` driving a chase.
- `dns.doh` (`pkg/doh/doh_tests.blood`): `http.Client.Stub` routes — the
  POST wire form (`application/dns-message`, the zeroed ID on the
  wire, RFC 8484 section 4.1, restored on the reply), the GET `?dns=`
  parameter decoded back, non-2xx and wrong Content-Type as `Http`, a
  stub timeout as `Timeout`, and `DohTransport` failing over from a
  SERVFAIL endpoint to a NOERROR one while driving `resolve`. (DoH has
  no Go interop peer: `http.Client.Live` verifies against the system
  roots, so a test CA cannot be used.)
- The Go interop suite (`interop/dot_test.go`): a Go `crypto/tls` 1.3
  server wrapping miekg/dns, queried by the oracle's `dot` mode
  (`exchange_dot` with the served CA as its trust store) and by
  miekg's own `tcp-tls` client — the same rcode and answers, the
  query's ID back — with a wrong server name failing both.
- `interop/dot_server_test.go` exercises the opposite direction: a Go
  TLS client drives the Blood listener. Check multiple framed requests,
  query limits, optional ALPN, incomplete frames, deadlines and recovery
  after a failed handshake.
- `interop/dane_api_test.go` compares owner names and certificate
  associations with miekg. Cases cover both selectors and all three
  matching types, mismatched certificates and data, malformed DER,
  the stricter TLS certificate profile and hex case. These tests do not
  establish chain or usage policy.
- `interop/xfr_dot_test.go` runs the same scripted TLS peer against
  Blood and miekg for 200 AXFR and 120 IXFR cases. Include incremental,
  full and up-to-date results, authentication failures, timeouts,
  missing ALPN, TSIG chains and message/record limits.
  `interop/dot_out_test.go` reverses the roles. `pkg/dot/dot_tests.blood`
  verifies the signed REFUSED reply for an unauthorized key and the
  response chain. All sockets are loopback; these cases need no public DNS.

## Live resolver checks (`bdig`)

`tools/dig` is a dig-like CLI built on the client, with a `--check` mode
that turns queries into a repeatable integration suite. `make check`
builds `bin/dig`; `make integration` runs
`bin/dig --check tools/dig/checks.txt` against 1.1.1.1 and 8.8.8.8. It
is not part of `make check` because it needs outbound network.

A check line is `[@server] [flags...] [type] name [expectations...]`,
with blank lines and `#` comments skipped. Expectations are parsed and
validated before any network I/O (an unknown key or bad value exits 2),
then matched against the reply:

| expectation | checks |
| --- | --- |
| `rcode=NAME` | `msg.rcode()` against the mnemonic |
| `answers>=N`, `authority>=N`, `additional>=N` | section lengths |
| `has=TYPE` | a record of that type in answer, authority or additional |
| `has_do=0\|1` | the OPT record's DO bit |
| `ad`, `ra`, `aa`, `tc`, `rd` `=0\|1` | header flag bits |
| `transport=UDP\|TCP` | how the reply came (after TCP fallback) |
| `cookie=0\|1`, `nsid=0\|1` | the reply carries that EDNS option |
| `elapsed_ms<=N` (or `=`, `>=`) | round-trip time from `elapsed_ns` |

Each line prints `ok` or `FAIL` with expected versus actual (for example
`rcode=NXDOMAIN (got NOERROR)`), network errors fail only their line and
the run continues, and the summary exits non-zero if any line failed.

The checks deliberately assert only stable behavior: no specific IPs,
TTLs or exact record counts, which change on live resolvers. Observed
and pinned in `checks.txt`: both resolvers answer A/AAAA and NXDOMAIN
for `.invalid`, return DNSKEY with DO echoed for `example.com`, echo
RD=0 for `+norecurse` (while still setting RA), answer over forced TCP,
return NSID for `+nsid`, and accept an EDNS cookie query (neither echoes
a cookie for `example.com`, so the check asserts the OPT exchange, not
`cookie=1`).

The parser and matcher are pure and unit-tested in
`tools/dig/dig_tests.blood` on synthetic messages; `checks.txt` is the
live half. The CLI and check mode are described in `README.md`.

## Benchmarks

### Comparative baseline

Run `make bench-report` (alias: `make bench-all`) from the repository
root. It builds the oracle, checks Blood's benchmark fixtures and Go's
`TestBench*` tests, then runs each family in sequence. Redirect stdout
to a new Markdown file to keep a snapshot. Record the revision, hardware,
OS and compiler versions alongside it. Use an idle machine and avoid
parallel builds or tests during measurement.

For a focused rerun, use `make bench-wire`, `make bench-private`,
`make bench-dane`, `make bench-reject`, `make bench-dot` or
`make bench-xfr`. These print tab-separated `BASELINE` rows: family,
workload, unit, Blood, miekg. The single-family targets do not run the
full fixture preflight. The loopback tests require `DNS_BASELINE=1`,
which the runner sets; normal interop tests skip those measurements.

The microbenchmarks use the Blood median of 30 samples after a 200 ms
warmup, and the median of three Go runs with `-benchtime=200ms`. Go
reads fixtures from the Blood sources or recreates deterministic inputs
checked by both suites. Pairing ignores case and underscores. The runner
rejects missing counterparts, ambiguous names and incomplete samples.
Network rows have their own units and statistics, not the microbenchmark
sampling policy. No baseline target uses a performance threshold.

See [the recorded baseline](BENCHMARKS.md) for the fixture sizes,
measurement boundaries and results. The existing pipeline, ECDSA and
private-name targets are separate and are not run by `make bench-report`.

### TCP pipeline

`make bench-pipeline` runs `blood bench bench-pipeline --warmup-ms 1500 --samples 60`.
Each iteration opens a fresh simulated TCP connection and runs one window
through the real `dns.Pipeline`. The median includes connection setup and
teardown, client packing, simulated I/O, peer reads and writes, and outcome
checks. The listener, queries and prepacked NOERROR replies are prepared
outside the timed loop. The rate is window size × 1,000,000,000 / median ns.
These are host CPU workloads, not live network capacity or latency.

- `single_1/8/32/128/1024`: send the full window, then deliver and collect
  one reply at a time in send order.
- `spread_1024`: like `single_1024`, but distribute IDs over all 256 high
  bytes to include the cost of allocating the entire wire-ID index.
- `reverse_128`: same as `single_128`, but deliver in reverse ticket order.
- `batch_128`: queue all replies before collecting the first event.
- `exchange_1/8/128`: prequeue the simulated peer's replies and call
  `Pipeline.exchange_all` without per-query deadlines. Check the result
  count, reply IDs in query order and that the pipeline drained. Unlike
  `batch_128`, this includes bulk result allocation but no peer reads.
- `expire_128`: advance virtual time to a shared deadline with no replies.
  Here the rate counts timeouts, not successful answers.
- `pressure_128`: force each write after the first to block once, read
  the preceding reply and retry. Includes strict simulation tape checks.

For comparisons alternate three runs per revision on the same machine
with identical benchmark sources. Compare the median of each workload's
three window times. This suite is separate from the pure-library benchmarks.

### Pure library

`make bench` runs the core file (`blood bench bench/bench.blood`), then miekg
v1.1.57 on the same inputs (interop/bench_test.go reads them from the
Blood source; bench_tests.blood and `TestBenchInputs`, both run by
`make check`, check that they parse and verify in each and that both
sign to the same Ed25519 signature). `make bench` gates nothing;
`make bench-ecdsa` (bench/ecdsa_gate.sh, not part of `make check`) fails
unless ECDSA P-256 and P-384 verify each take at most 0.90 of miekg's
time, on the medians of three runs of each in turn. `make
bench-private-name` (bench/private_name.sh, also not part of `make
check`, `bench-all` or `bench-report`) interleaves `PRIVATE_NAME_ROUNDS`
(default 5) rounds of the private name-lookup benchmarks against miekg
and fails unless every ratio is at most 0.85. The inputs: a
279-octet response (a CNAME, four A, three NS, four glue records and an
OPT), an 86-record zone, and an RRSIG over three A records. `RR.sign`
signs Ed25519 only (matching miekg), while Blood's extra `SigningKey`,
`EcdsaSigningKey`, and `RsaSigningKey` APIs also sign ECDSA P-256/P-384
and RSA-SHA256/SHA-512; verification covers Ed25519, ECDSA and RSA.

For current measurements use [the baseline tables](BENCHMARKS.md).
The older Blood 0.0.27 measurements used a different warmup and run
order, so they are not a like-for-like regression comparison.
