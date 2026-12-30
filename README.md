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
| `dns` | `.` | `[.Clock, .Fs, .Random]` | the pure library: wire codec, names, presentation, zone parser, RR types, DNSSEC (verify, sign, TSIG, SIG(0)), crypto, `ClientConfig` (resolv.conf), and the resolver core — the `QueryTransport` service, `Config`, the RFC 2308-aware TTL cache, RFC 2782 SRV discovery, CNAME chasing and batch resolution. It opens no socket, runs no process, spawns nothing: the clock, a random source and a file reader (zone `$INCLUDE`, resolv.conf) are caller-provided services, injectable in tests (`Clock.Test`, `MemFs`, a sim random) |
| `dns.net` | `net/` | `[.Net, .Clock, .Fs, .Random]` | `Conn`, `Client`, TCP pipelining, the stub resolver, the server (`Server`, `ServeMux`, transfers, NOTIFY, UPDATE) and `SystemTransport` |
| `dns.dot` | `dot/` | `[.Clock, .Fs, .Net, .Random]` | DNS over TLS 1.3 (RFC 7858) over Blood's `tls`/`tls.io` |
| `dns.doh` | `doh/` | `[.Clock, .Fs, .Net, .Process, .Random, .Scheduler]` | DNS over HTTPS (RFC 8484) over Blood's `http` |

Blood resolves symbols across packages by dependency, not by namespace,
so `dns.Client` from `dns.net` and `dns.pack` from `dns` are one API to
a consumer that depends on both. Add the tiers you need:

```sh
blood pkg add github:ebastos/blood-dns@v0.4.0            # the pure library
blood pkg add github:ebastos/blood-dns@v0.4.0 --path net # + client and server
blood pkg add github:ebastos/blood-dns@v0.4.0 --path dot # + DNS over TLS
blood pkg add github:ebastos/blood-dns@v0.4.0 --path doh # + DNS over HTTPS
```

and list them as deps (the caps of the tier, nothing more):

```blood
// package.blood
deps: [
    Dep { name: "dns", caps: [.Clock, .Fs, .Random] }
    Dep { name: "dns.net", caps: [.Clock, .Fs, .Net, .Random] }
]
```

The pure tier's caps are all caller-provided services — a test can
`provide { std.sys.Clock.Test, std.sys.MemFs }` and inject them.

`dns.dot` and `dns.doh` also take `tls`, `tls.io` (and, for DoH,
`http`/`schedule`) as direct deps; Blood's crypto/TLS packages are
pre-alpha and unaudited, which is why the encrypted transports are
separate tiers instead of everyone paying for them.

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

With Blood 0.0.27 and a native Clang toolchain, `bdig` is a dig-like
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

## Use from another Blood application

Prefer `blood pkg add` above (a Git tag; every tier fetches alone). For
local development, put the library and your app in one Blood workspace:
copy the tier directories you need (`dns.blood`, `util.blood`,
`clientconfig.blood` and `wire/`, `zone/`, `rr/`, `dnssec/`, `crypto/`,
`resolver/` for the pure one, plus `net/`, `dot/`, `doh/` as you use
them) into a member, or depend on this checkout by path.

A query, with the resolver core over the system's servers:

```blood
// app/package.blood: Dep { name: "dns", caps: [.Clock, .Fs, .Random] }
//                    Dep { name: "dns.net", caps: [.Clock, .Net, .Random] }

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
// + Dep { name: "dns.dot", caps: [.Clock, .Fs, .Net, .Random] }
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
- [docs/TESTING.md](docs/TESTING.md) — how the library is verified, and the benchmarks
- [docs/PLAN.md](docs/PLAN.md) — design and implementation notes
- [AGENTS.md](AGENTS.md) — guidance for coding agents working in this repo
- [CHANGELOG.md](CHANGELOG.md) — releases
- [docs/plans/](docs/plans/) — design notes of each feature, including the
  capability split and the transports

## Verification

```sh
make test        # Blood unit tests, no external DNS service
make interop     # build the Blood peer, run Go loopback tests
make check       # both suites, type checking, lint, lookup and dig builds
make integration # live checks against 1.1.1.1 and 8.8.8.8 over UDP,
                 # TCP, DNS over TLS and DNS over HTTPS (network)
make fuzz        # longer fuzz runs: DNS_FUZZ_N cases, 300000 by default
make bench       # Blood benchmarks, then miekg's on the same inputs
```

`make check` is the gate: Blood unit tests, the Go interop suite against
miekg/dns v1.1.57 (round-trips, client and server behavior over UDP and
TCP, DNS over TLS against a Go TLS server, fuzz-style comparisons, and
the API map held to the source), type checking, lint and the example
and dig builds. The Go harness needs Go 1.23+. `make integration` is not
part of `make check` because it needs outbound network; what each suite
covers is described in [docs/TESTING.md](docs/TESTING.md).

## Benchmarks

Medians of three interleaved runs on an Apple M4 (macOS, arm64), blood 0.0.27
(`-O3`, `--warmup-ms 1500`) and Go 1.26.1. Blood's column is the median,
miekg's `ns/op`; individual runs can still vary if macOS schedules a short run
onto an efficiency core.

| Operation             | Blood (ns) | miekg (ns), same machine | vs miekg    |
| --------------------- | ---------: | -----------------------: | ----------: |
| pack, compressed      |        468 |                      920 | 49% faster  |
| pack, uncompressed    |        380 |                      745 | 49% faster  |
| unpack                |        842 |                     1585 | 47% faster  |
| zone parse, 86 RRs    |       19300 |                    42700 | 55% faster  |
| sign, Ed25519         |       9350 |                     15000 | 38% faster  |
| verify, Ed25519       |      18100 |                    31200 | 42% faster  |
| verify, ECDSA P-256   |      26000 |                    38600 | 33% faster  |
| verify, ECDSA P-384   |      91400 |                   341600 | 73% faster  |
| verify, RSA 2048      |      15000 |                    24400 | 39% faster  |

## Scope

This is not a full port of miekg/dns, and not a recursive resolver. It
does not implement recursive resolution, DNSSEC chain validation, RSA
or ECDSA signing, or zone transfer over TLS (RFC 9103). `Client.Net =
"tcp-tls"` stays unported — a TLS stream is not a socket, so DoT is the
`QueryTransport` (`DotTransport`) instead, which `bdig +dot` uses.

## License

MIT — see [LICENSE](LICENSE). blood-dns follows the API and behavior of
[miekg/dns](https://github.com/miekg/dns) (BSD 3-Clause); see
[NOTICE](NOTICE) for upstream attribution. The `dns.dot` and `dns.doh`
tiers depend on Blood's own `tls`/`tls.io`/`http` packages, which carry
their own unaudited-crypto warnings.
