# blood-dns

A DNS message library, stub client and server for the
[Blood](https://github.com/anomalyco/blood) language. The API follows
[miekg/dns](https://github.com/miekg/dns) v1.1.57 where practical, so it
is familiar to anyone who has used the de-facto Go DNS library — but it
is native Blood: only the standard library, no `dig`, no Go, no FFI.

It exists because Blood had no DNS library. Porting miekg/dns gives it
one with a battle-tested API, and lets every piece be verified against
the original: the interop suite round-trips messages and zone files
through both byte for byte, and fuzz-style tests compare what each
accepts.

**Status: pre-alpha.** Blood itself is pre-1.0 and its standard-library
crypto is unaudited; see [SECURITY.md](SECURITY.md). Not for production.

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

The full reference, including every divergence from miekg/dns, is in
[docs/API.md](docs/API.md).

## Try a query

With Blood 0.0.27 and a native Clang toolchain:

```sh
mkdir -p bin
blood build lookup.main -o bin/lookup
bin/lookup 1.1.1.1:53 example.org
```

Replace the endpoint with your resolver's address. For IPv6 include brackets
around the IP, e.g. `[::1]:53`. The example prints A addresses to stdout and
the response code, transport and elapsed nanoseconds to stderr. It exits 1
for a negative or empty answer.

## Use from another Blood application

For local development, put the library and your app in the same Blood
workspace. Copy the library's `package.blood`, source files (`dns.blood`,
`util.blood` and the `wire/`, `zone/`, `client/`, `serve/`, `dnssec/`,
`crypto/`, `rr/` directories) into a member named `dns/`. Do not copy the
repository's workspace manifest, examples, or interop test program into
that member. (Each release also ships a `dns-<version>.tar.gz` with
exactly those files.)

```blood
// workspace.blood at the common parent
Workspace { members: ["dns", "app"] }
```

```blood
// app/package.blood
Package {
    name: "app"
    entry: "app.main"
    deps: [Dep { name: "dns", caps: [.Net, .Clock, .Random] }]
}
```

```blood
namespace app

pub fn main() fails { std.sys.IoError, std.Malformed, dns.Error } {
    provide { std.sys.Host } {
        let resolver = std.sys.SocketAddr.parse("1.1.1.1:53")?
        let client = dns.Client { timeout_ms: 3000 }
        let result = client.lookup(resolver,"example.org",dns.A)?
        let reply = result.message
        if reply.rcode() == dns.NOERROR {
            for ip in reply.addresses() { std.sys.Stdio.write_out("$ip\n")? }
        }
    }
}
```

## Documentation

- [docs/API.md](docs/API.md) — full API reference and the miekg/dns API map
- [docs/TESTING.md](docs/TESTING.md) — how the library is verified, and the benchmarks
- [docs/PLAN.md](docs/PLAN.md) — design and implementation notes
- [AGENTS.md](AGENTS.md) — guidance for coding agents working in this repo
- [CHANGELOG.md](CHANGELOG.md) — releases

## Verification

```sh
make test       # Blood unit tests, no external DNS service
make interop    # build the Blood peer, run Go loopback tests
make check      # both suites, type checking, lint, example build
make fuzz       # longer fuzz runs: DNS_FUZZ_N cases, 300000 by default
make bench      # Blood benchmarks, then miekg's on the same inputs
```

`make check` is the gate: Blood unit tests, the Go interop suite against
miekg/dns v1.1.57 (round-trips, client and server behavior, fuzz-style
comparisons, and the API map held to the source), type checking, lint and
the example build. The Go harness needs Go 1.23+. What each suite covers
is described in [docs/TESTING.md](docs/TESTING.md).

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
| zone parse, 86 RRs    |      19300 |                    42700 | 55% faster  |
| sign, Ed25519         |       9350 |                    15000 | 38% faster  |
| verify, Ed25519       |      18100 |                    31200 | 42% faster  |
| verify, ECDSA P-256   |      26000 |                    38600 | 33% faster  |
| verify, ECDSA P-384   |      91400 |                   341600 | 73% faster  |
| verify, RSA 2048      |      15000 |                    24400 | 39% faster  |

## Scope

This is not a full port of miekg/dns. It does not implement recursive
resolution, caching, RSA or ECDSA signing, chain validation, DoT or DoH.
Use a trusted resolver; plain DNS is not authenticated.

## License

MIT — see [LICENSE](LICENSE). blood-dns follows the API and behavior of
[miekg/dns](https://github.com/miekg/dns) (BSD 3-Clause); see
[NOTICE](NOTICE) for upstream attribution.
