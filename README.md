# blood-dns

A DNS library, stub client and server for the
[Blood](https://github.com/anomalyco/blood) language. The API follows
[miekg/dns](https://github.com/miekg/dns) v1.1.57 where practical, so it
is familiar to anyone who has used the de-facto Go DNS library — but it
is native Blood: only the standard library and Blood's own packages, no
external DNS tools, no Go, no FFI, no `unsafe`.

It exists because Blood had no DNS library. Porting miekg/dns gives it
one with a battle-tested API, and lets every piece be verified against
the original: the interop suite round-trips messages and zone files
through both byte for byte, exchanges queries through both over the
network, and fuzz-style tests compare what each accepts.

**Status: pre-alpha.** Blood itself is pre-1.0 and its standard-library
crypto is unaudited; see [SECURITY.md](SECURITY.md). Not for production.

## One API, four capability tiers

The whole library is one `dns.*` namespace — the client and server read
exactly like the codec — split into four workspace packages so a
consumer grants only what it uses:

| Package | Directory | Caps | What it holds |
| --- | --- | --- | --- |
| `dns` | `pkg/dns` | `[.Clock, .Fs, .Random, .Scheduler]` | the pure library: wire codec, names, presentation, zone parser, RR types, DNSSEC (verify, sign, TSIG, SIG(0)), crypto, `ClientConfig` (resolv.conf), and the resolver core — the `QueryTransport` service, `Config`, the RFC 2308-aware TTL cache, RFC 2782 SRV discovery, CNAME chasing and batch resolution. It opens no socket, runs no process: the clock, a random source, a file reader (zone `$INCLUDE`, resolv.conf) and a task pool (`resolve_many`) are caller-provided services, injectable in tests (`Clock.Test`, `MemFs`, a sim random) |
| `dns.net` | `pkg/net` | `[.Clock, .Fs, .Net, .Random, .Scheduler]` | `Conn`, `Client`, TCP pipelining, the stub resolver, the server (`Server`, `ServeMux`, transfers, NOTIFY, UPDATE) and `SystemTransport` |
| `dns.dot` | `pkg/dot` | `[.Clock, .Fs, .Net, .Random, .Scheduler]` | DNS over TLS 1.3 client and server adapters (RFC 7858), and DANE certificate associations over Blood's `tls`/`tls.io` |
| `dns.doh` | `pkg/doh` | `[.Clock, .Fs, .Net, .Process, .Random, .Scheduler]` | DNS over HTTPS (RFC 8484) over Blood's `http` |

Blood resolves symbols across packages by dependency, not by namespace,
so `dns.Client` from `dns.net` and `dns.pack` from `dns` are one API to
a consumer that depends on both.

The pure library is a fetched package — the whole codec, zone parser,
DNSSEC and resolver core with no network capability:

```sh
blood pkg add github:ebastos/blood-dns@v0.5.2 --path pkg/dns --caps Clock,Fs,Random,Scheduler
```

```blood
// package.blood
deps: [
    Dep { name: "dns", source: .Git { url: "https://github.com/ebastos/blood-dns", tag: "v0.5.2", path: "pkg/dns" }, caps: [.Clock, .Fs, .Random, .Scheduler] }
]
```

Its caps are all caller-provided services — a test can
`provide { std.sys.Clock.Test, std.sys.MemFs }` and inject them. (A
fetched package's manifest must allow every service its functions ask
for, which is the whole list above; nothing there is a socket, a
process or a printer.)

The other tiers are consumed as workspace members, not fetched
packages: Blood requires a *fetched* package to declare the namespace
its name says (`dns.net` declaring `namespace dns` is refused), and the
tiers share `namespace dns` so the API reads as one library. Take them
by cloning this repo into your workspace:

```blood
// your workspace.blood, blood-dns checked out beside your app
Workspace { members: ["app", "blood-dns/pkg/*"] }

// app/package.blood
deps: [
    Dep { name: "dns", caps: [.Clock, .Fs, .Random, .Scheduler] }
    Dep { name: "dns.net", caps: [.Clock, .Fs, .Net, .Random, .Scheduler] }
    Dep { name: "dns.dot", caps: [.Clock, .Fs, .Net, .Random, .Scheduler] }
    Dep { name: "dns.doh", caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
]
```

(the release tarball carries `workspace.blood`, `package.lock` and
`pkg/` for exactly this). `dns.dot` depends on `dns.net` for the shared
zone-transfer state; this adds no capabilities to either package.
`dns.dot` and `dns.doh` additionally take Blood's `tls`, `tls.io` (and,
for DoH, `http`/`schedule`) as direct deps; those packages are pre-alpha
and unaudited, which is why the encrypted transports are a separate tier
instead of everyone paying for them.


## What it does

- **Wire format** — `Msg` pack/unpack with name compression, all common
  RR types, EDNS0, SVCB/HTTPS, TSIG, SIG(0), DNSKEY/RRSIG/NSEC/NSEC3.
- **Zone files** — `ZoneParser` (`$ORIGIN`, `$TTL`, `$INCLUDE`,
  `$GENERATE`), `new_rr`, canonical text and RFC 3597 generic records.
- **Client** — UDP and TCP `Conn`/`Client`, deadlines and cancellation,
  TCP pipelining (a Blood extra), TSIG and SIG(0), a `resolv.conf` stub
  resolver, `lookup` and `lookup_host`.
- **Server** — a long-running poll-loop `Server`, `ServeMux`,
  `ResponseWriter` handlers, a worker pool, TCP answer streaming and TSIG.
- **Transfers** — AXFR/IXFR client and server, NOTIFY, dynamic UPDATE
  builders.
- **DNSSEC** — RRSIG verification (Ed25519, ECDSA P-256/P-384, RSA),
  Ed25519 signing and key generation, NSEC/NSEC3 hashing and matching;
  fixed-width P-256/P-384 verifiers that beat Go's `crypto/ecdsa`.
- **Resolver core** (a Blood extra, pure) — the pluggable
  `QueryTransport` service, RFC 7818 CNAME chasing, the RFC 2308-aware
  TTL cache, RFC 2782 SRV discovery with weighted selection, typed
  lookups and deduplicated concurrent batches, over plain DNS
  (`SystemTransport`), DNS over TLS (`DotTransport`) or DNS over HTTPS
  (`DohTransport`) — or your own transport.

The full reference, including every divergence from miekg/dns, is in
[docs/API.md](docs/API.md).

## Try a query

With Blood 0.0.30 and a native Clang toolchain, `bdig` is a dig-like
CLI built on the client (the design is in
[docs/plans/](docs/plans/)):

```sh
mkdir -p bin
blood build dig.main -o bin/dig
bin/dig @1.1.1.1 example.org A
bin/dig @8.8.8.8 +dnssec +short example.org DNSKEY
```

The encrypted transports work from the CLI too, verified against the
public CAs:

```sh
bin/dig @1.1.1.1 +dot=cloudflare-dns.com example.org A   # DNS over TLS, port 853
bin/dig +doh +short example.org A                         # DoH, cloudflare-dns.com
```

`@server` defaults to port 53; with no `@server` the first nameserver in
`/etc/resolv.conf` is used. Flags: `+tcp`, `+dnssec`, `+norecurse`,
`+cd`, `+cookie`, `+nsid`, `+dot[=server-name]`, `+doh[=endpoint]`,
`+short`, and `+all`/`+noall` with `+question`, `+answer`,
`+authority`, `+additional`, `+stats` (and their `+no...` forms). It
exits 0 on any reply, 1 on a network error and 2 on usage.

The same binary runs scripted checks against live resolvers:

```sh
bin/dig --check tools/dig/checks.txt
```

Each line is `[@server] [flags...] [type] name [expectations...]`, with
expectations such as `rcode=NOERROR`, `answers>=1`, `has=A`, `has_do=1`,
`ra=0`, `transport=TCP` (or `DOT`, `DOH`), `nsid=1`, `elapsed_ms<=1000`;
see [docs/TESTING.md](docs/TESTING.md). `make integration` runs the
file against 1.1.1.1 and 8.8.8.8 over UDP, TCP, TLS and HTTPS.

The `lookup` example is a smaller A-only client:

```sh
blood build lookup.main -o bin/lookup
bin/lookup 1.1.1.1:53 example.org
```

## Standalone wire APIs

Use `dns.unpack_domain_name`, `dns.unpack_rr` or `dns.unpack_rr_with_header`
with the original packet and a byte offset. For `unpack_rr_with_header`,
also supply an `RRHeader` and start at the RDATA, not the record owner.
Each helper returns the decoded value and the next offset.
Passing the complete packet keeps earlier compression targets available.
Use `dns.is_msg` only to check for a 12-byte header, not to validate input.

For standalone bytes, use `dns.pack_domain_name` and `rr.pack(false)`.
For multiple names and records, `dns.PacketWriter` owns the output and
shares compression state. A failed append leaves both unchanged.
Private RR codecs are opt-in via `dns.PrivateRegistry`; normal decoding
still preserves unknown RDATA as opaque octets. See the
[API reference](docs/API.md) for limits and differences from Go.

## Use from another Blood application

Fetch the pure library with `blood pkg add` as above; the tiers are
workspace members, so put this checkout (or its release tarball) beside
your app and list the tiers you use in your workspace, as above. The
directories: `pkg/dns/` holds `dns.blood`, `util.blood`,
`clientconfig.blood` and `wire/`, `zone/`, `rr/`, `dnssec/`, `crypto/`,
`resolver/`; `pkg/net/`, `pkg/dot/` and `pkg/doh/` hold the tiers.

A query, with the resolver core over the system's servers:

```blood
// app/package.blood: Dep { name: "dns", caps: [.Clock, .Fs, .Random, .Scheduler] }
//                    Dep { name: "dns.net", caps: [.Clock, .Fs, .Net, .Random, .Scheduler] }

provide { std.sys.Host } {
    let cfg = dns.Config.from_system()   // resolv.conf, else 127.0.0.1:53
    provide { dns.SystemTransport(cfg) } {
        let reply = dns.resolve_with_transport("example.org",dns.A,cfg)?
        for ip in reply.addresses() { std.sys.Stdio.write_out("$ip\n")? }
    }
}
```

DNS over TLS (RFC 7858), with Blood's unaudited TLS engine:

```blood
// + Dep { name: "dns.dot", caps: [.Clock, .Fs, .Net, .Random, .Scheduler] }
// + Dep { name: "tls", source: .Blood, caps: [.Fs] }
// + Dep { name: "tls.io", source: .Blood, caps: [.Fs, .Net] }

provide { std.sys.Host, tls.Unaudited } {
    let addr = std.sys.SocketAddr.parse_ip("1.1.1.1",853)?
    let cfg = dns.Config.with_dot(addr,"cloudflare-dns.com")
    let roots = tls.TrustStore.system()?
    provide { dns.DotTransport(cfg,roots) } {
        let reply = dns.resolve_with_transport("example.org",dns.A,cfg)?
    }
}
```

For serving, `dns.accept_dot_connection` accepts one connection on a
caller-owned listener and `dns.serve_dot_connection` takes an already
accepted socket. The caller supplies the TLS server context and owns
the accept loop. The `_with_meta` variants expose negotiated ALPN.
These adapters are not a TLS mode for `dns.Server`.

For encrypted AXFR and IXFR, `dns.transfer_dot` uses a fresh TLS 1.3
connection and requires a DNS authentication name, trusted roots and
negotiated ALPN `dot`. Consume the returned `DotTransferIn` with
`next()` and close it even after a failed transfer. The client never
falls back to plaintext. A signed request requires a signed stream.

For one inbound transfer request, `dns.serve_dot_xfr_connection` takes
an accepted socket after the caller checks the peer's IP address. It
requires negotiated ALPN `dot` and verifies the request's TSIG before
calling the handler. The handler must authorize the verified key for
the requested zone. See [the security notes](SECURITY.md) before use.

The pure tier builds TLSA and SMIMEA owner names. The `dns.dot` tier
creates and checks certificate associations from DER. These checks do
not validate a certificate chain or establish DNSSEC trust.

DNS over HTTPS (RFC 8484):

```blood
// + Dep { name: "dns.doh", caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
// + Dep { name: "http", source: .Blood, caps: [...] }, schedule, tls, tls.io

provide { std.sys.Host, std.tasks.PoolTasks, tls.Unaudited, http.DnsLookup, http.Client.Live } {
    let cfg = dns.Config.with_doh("https://cloudflare-dns.com/dns-query",.Post)
    provide { dns.DohTransport(cfg) } {
        let reply = dns.resolve_with_transport("example.org",dns.A,cfg)?
    }
}
```

A server, dispatching by zone:

```blood
enum Zone { Org, Net }
let mux: dns.ServeMux<Zone> = dns.ServeMux.new()
mux.handle("example.org.",.Org)
mux.handle("example.net.",.Net)
let _ = dns.serve_udp_once(fd,{ q => mux.serve(q,{ z, m => match z {
    .Org => org_answer(m,org_state)
    .Net => net_answer(m,net_state)
} }) })?
```

## Documentation

- [docs/API.md](docs/API.md) — full API reference and the miekg/dns API map
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — 280-row comparative baseline against miekg/dns v1.1.57
- [docs/HICKORY_COMPARISON.md](docs/HICKORY_COMPARISON.md) — feature audit and comparative benchmarks against Rust Hickory DNS v0.26.4
- [docs/TESTING.md](docs/TESTING.md) — how the library is verified, and the benchmarks
- [docs/PLAN.md](docs/PLAN.md) — design and implementation notes
- [AGENTS.md](AGENTS.md) — guidance for coding agents working in this repo
- [CHANGELOG.md](CHANGELOG.md) — releases
- [docs/plans/](docs/plans/) — design notes of each feature, including the
  capability split and the transports

## Verification

```sh
blood pkg fetch  # Fetch locked dependencies on a fresh checkout
blood load .     # Bind the workspace to the Blood store
make test        # Blood unit tests, no external DNS service
make interop     # build the Blood peer, run Go loopback tests
make check       # both suites, type checking, lint, lookup and dig builds
make integration # live checks against 1.1.1.1 and 8.8.8.8 over UDP,
                 # TCP, DNS over TLS and DNS over HTTPS (network)
make fuzz        # longer fuzz runs: DNS_FUZZ_N cases, 300000 by default
make bench       # Blood benchmarks, then miekg's on the same inputs
make bench-pipeline # TCP pipeline workloads on a simulated network
```

`make check` is the gate: Blood unit tests, the Go interop suite against
miekg/dns v1.1.57 (round-trips, client and server behavior over UDP and
TCP, DNS over TLS in both directions, fuzz-style comparisons, and
the API map held to the source), type checking, lint and the example
and dig builds. The Go harness needs Go 1.23+. `make integration` is not
part of `make check` because it needs outbound network; what each suite
covers is described in [docs/TESTING.md](docs/TESTING.md).

## Benchmarks

Run `make bench-report` to check the fixtures and print a Markdown
comparison against miekg/dns v1.1.57. The [complete baseline](docs/BENCHMARKS.md)
contains all 280 paired measurements, including tail latencies, transfer
rates, CPU time and peak RSS. A three-way feature audit and benchmark
comparison against Rust's Hickory DNS v0.26.4 (`aws-lc-rs` and `ring`)
is in [docs/HICKORY_COMPARISON.md](docs/HICKORY_COMPARISON.md), where
100% pure portable Blood leads across all 43 microbenchmarks, all 24
loopback DoT server metrics, and all 12 AXFR client workloads. These
are observations, not performance targets. No benchmark in this report
gates a build.

The snapshot below was collected on 2027-01-02 (`v0.5.1`) on an Apple
M4, macOS 26.7.3 arm64, with Blood 0.0.30 (`#76630ce8`) and Go 1.26.1.
Microbenchmarks use the median of 30 Blood samples and three Go runs.
Network measurements use loopback, not a public DNS server.

### Messages, records, DNSSEC and certificates

| Operation | Unit | Blood | miekg |
| :--- | --- | ---: | ---: |
| Pack compressed response | ns | 465.2 | 923.9 |
| Pack uncompressed response | ns | 365.2 | 758.1 |
| Unpack response | ns | 357.0 | 1,572 |
| Parse 86-record zone | µs | 20.13 | 42.12 |
| Sign RRSIG (Ed25519) | µs | 5.04 | 14.64 |
| Verify RRSIG (RSA-2048) | µs | 9.50 | 23.41 |
| Verify RRSIG (Ed25519) | µs | 17.61 | 30.01 |
| Verify RRSIG (ECDSA P-256) | µs | 25.31 | 37.56 |
| Verify RRSIG (ECDSA P-384) | µs | 89.37 | 332.6 |
| Decode plain domain name | ns | 8.97 | 31.19 |
| Decode name through two pointers | ns | 15.43 | 46.55 |
| Unpack SOA with header supplied | ns | 48.79 | 134.3 |
| Get HTTPS record length | ns | 4.48 | 7.84 |
| Write 100 compressed records | µs | 5.24 | 5.32 |
| Write 1,000 compressed records | µs | 72.14 | 50.66 |
| Lookup by code, 255 private types | ns | 3.72 | 4.74 |
| Lookup by name, 255 private types | ns | 3.12 | 4.86 |
| Format private record, 4 KiB | µs | 1.45 | 0.42 |
| Parse 10,000 private records | ms | 2.34 | 5.52 |
| Create TLSA association, SPKI SHA-256 | ns | 653.5 | 1,823 |
| Verify matching TLSA, SPKI SHA-256 | ns | 654.7 | 1,824 |
| Reject overlong wire name | ns | 13.97 | 276.2 |
| Reject truncated record | ns | 15.73 | 42.30 |
| Reject wrong TSIG key | ns | 484.9 | 823.5 |

- **Wire operations:** Plain domain decoding uses a 32-byte stack buffer
  with a 256-byte plain-label lookup table and inline SSO strings (8.97 ns
  plain, 15.43 ns through two pointers), while `@cold read_name_medium`
  pre-validates length and pointers before allocating (rejecting overlong
  names in 13.97 ns with zero heap traffic). Bounded section
  pre-allocation and A/AAAA fast paths bring full response unpacking to
  357 ns vs Go's 1,572 ns. Blood's `RR.len` validates and sizes records
  directly with zero heap allocations (4.48 ns vs miekg's 7.84 ns). The
  compressed writers stay ahead through 100 records and separate at
  1,000, where Blood grows its output while Go starts with a sized
  buffer.
- **DNSSEC crypto:** All verifiers and Ed25519 signing are 100% pure
  Blood with no FFI or assembly — 3-level Karatsuba + 16-limb block
  Montgomery for RSA-2048 (9.50 µs vs Go's 23.41 µs), constant-time
  5-bit signed comb + 10×62 Bernstein-Yang `safegcd` inversion for
  Ed25519 signing (5.04 µs vs Go's 14.64 µs), and fixed-width P-256 /
  P-384 verifiers.
- **Private types:** Blood's numeric lookup stays near 3.7 ns and its
  name lookup stays near 3.1–3.8 ns at every cardinality. The registry
  folds case while hashing and keeps a mnemonic of up to six octets in
  its slot word, so a short-name hit never touches the entry; Go reads
  an uppercase key from a global map. Registration stays ahead
  (20.2 ns vs 31.0 ns): replacing a codec under its own mnemonic rewrites
  the value in place.
- **DANE and errors:** Both sides parse DER for each association. Matching
  and mismatching a given association took similar times. The six failure
  cases measure rejection of fixed inputs, not worst-case behavior.

### TLS and zone transfers

| Operation | Unit | Blood | miekg |
| :--- | --- | ---: | ---: |
| TLS 1.3 handshake, p50 | µs | 307.75 | 285.54 |
| Established DoT, 45-byte reply, p50 | µs | 15.92 | 13.54 |
| Established DoT, 512-byte reply, p50 | µs | 17.58 | 17.13 |
| Established DoT, 32 KiB reply, p50 | µs | 37.96 | 60.42 |
| Established DoT, 32 KiB reply, p99 | µs | 65.21 | 144.29 |
| AXFR client, 100k A records, TCP | ms | 6.312 | 11.869 |
| Same transfer, TLS | ms | 6.847 | 12.298 |
| Same transfer, TLS with TSIG | ms | 8.479 | 23.228 |
| Signed TLS AXFR, first nonempty envelope | ms | 0.435 | 0.717 |
| Signed TLS AXFR, client process CPU | ms | 88.817 | 1,126.509 |
| Signed TLS AXFR, client process peak RSS | MiB | 3.766 | 22.328 |
| Signed TLS IXFR, 1,000 changes | ms | 0.571 | 0.825 |
| Signed TLS AXFR server, one small transfer, mean | ms | 0.471 | 0.404 |
| Signed TLS AXFR server, four-client batch, mean | ms | 1.376 | 0.574 |

- **DoT:** Small established replies had slightly lower medians on miekg,
  while 4 KiB throughput and 32 KiB replies favored Blood. Handshakes
  exclude TCP connect and are measured separately from established
  exchanges.
- **Transfer clients:** Times are medians of 11 complete transfers,
  including dial and any TLS handshake. Buffered zero-copy TCP framing
  and `send_vectored2` cut 100k TCP client CPU to 41.2 ms (15.84 million
  records/s) and 100k signed TLS AXFR to 8.48 ms (11.79 million
  records/s on Blood vs 4.31 million on miekg). CPU and RSS cover a
  whole client process including startup, one warmup and all 11
  transfers, not a single request.
- **Transfer servers:** The small signed transfer uses three envelopes.
  Blood's harness accepts connections serially and Go's runs concurrent
  handlers. The four-client row measures how those setups drain a queue,
  not the maximum concurrency of either library.

For individual workloads use `make bench-wire`, `make bench-private`,
`make bench-dane`, `make bench-reject`, `make bench-dot` or `make bench-xfr`.
The original `make bench` still runs the nine core comparisons. See
[testing instructions](docs/TESTING.md#comparative-baseline) for details.

## Scope

This is not a full port of miekg/dns, and not a recursive resolver. It
does not implement recursive resolution, DNSSEC chain validation, or
RSA or ECDSA signing. `Client.Net =
"tcp-tls"` stays unported — a TLS stream is not a socket, so DoT is the
`QueryTransport` (`DotTransport`) instead, which `bdig +dot` uses.

## License

MIT — see [LICENSE](LICENSE). blood-dns follows the API and behavior of
[miekg/dns](https://github.com/miekg/dns) (BSD 3-Clause); see
[NOTICE](NOTICE) for upstream attribution. The `dns.dot` and `dns.doh`
tiers depend on Blood's own `tls`/`tls.io`/`http` packages, which carry
their own unaudited-crypto warnings.
