# Capability tiers, pluggable transports, DoT, DoH, cache and SRV — 0.4.0

Design for the 0.4.0 release. Goals, in priority order:

1. **Split the package along capability lines without renaming anything.**
   The whole API stays `dns.X`; the workspace becomes four packages that
   all declare `namespace dns`, so a consumer that depends on two of them
   sees one merged `dns` namespace (Blood resolves cross-package symbols
   through `Dep`s; the namespace and the package name are independent).
2. **Add the resolver features the library lacked** relative to its scope:
   a pluggable `Transport` service, DNS over TLS (RFC 7858), DNS over
   HTTPS (RFC 8484), an RFC 2308-aware TTL cache, CNAME chasing,
   RFC 2782 SRV discovery, and concurrent batch resolution.
3. **Keep the miekg/dns API contract.** Nothing that exists today is
   renamed or moved to another name; the new API is Blood extras, mapped
   in `docs/API.md` like every other extra.

## Package layout

| Package | Directory | Caps | Contents |
| --- | --- | --- | --- |
| `dns` | `pkg/dns/` | `[.Clock, .Fs, .Random, .Scheduler]` | wire codec, names, presentation, zone parser, RR types, DNSSEC (verify, sign, TSIG, SIG(0)), crypto, `ClientConfig`, and the new pure resolver core: `Transport` service, `Config`, cache, SRV helpers, resolve-over-transport |
| `dns.net` | `pkg/net/` | `[.Clock, .Fs, .Net, .Random, .Scheduler]` | `Conn`, `Client`, `Pipeline`, `client.resolve`/`lookup_host`, the server (`Server`, `ServeMux`, transfers, NOTIFY, UPDATE) and `SystemTransport` |
| `dns.dot` | `pkg/dot/` | `[.Clock, .Fs, .Net, .Random, .Scheduler]` | DNS over TLS 1.3 (RFC 7858) over `tls`/`tls.io` |
| `dns.doh` | `pkg/doh/` | `[.Clock, .Fs, .Net, .Process, .Random, .Scheduler]` | DNS over HTTPS (RFC 8484) over `http` |

Rules that make this work, verified against blood 0.0.27:

- Every file keeps `namespace dns`; a member's files are excluded from a
  member they are nested under, so `net/`, `dot/`, `doh/` are their own
  packages inside the root member's tree.
- In the workspace, a package's `caps` bound only what it provides, so
  caller-provided `needs` (a clock, a random source, a file reader)
  worked under `caps: []`. A **fetched** package is stricter: its
  manifest must allow every `needs` its definitions declare, so the
  root tier's caps are `[.Clock, .Fs, .Random, .Scheduler]` — all four still
  caller-provided services (no socket, no process, nothing spawned;
  zone `$INCLUDE` and resolv.conf read through the caller's `Fs`,
  TSIG/DNSSEC time through its `Clock`, query IDs and key generation
  through its `Random`). Verified by fetching the committed revision
  from a clone into a consumer package and building it.
- `dns.net`/`dns.dot`/`dns.doh` depend on `dns` (and, for `dns.dot`,
  nothing else in the workspace — it does not need the client).

Publishing, as the compiler actually enforces it (verified by fetching
a committed revision from a clone into a consumer package): a fetched
package's manifest must allow every `needs` its definitions declare, its
workspace dependencies must be subdirectories of the repository, and it
may only declare the namespace its name says. So the tiers live under
`pkg/`, the pure tier declares `[.Clock, .Fs, .Random, .Scheduler]`
(all caller-provided services) and is fetched with `blood pkg add
github:ebastos/blood-dns@vX.Y.Z --path pkg/dns`; the other tiers are
workspace members (`Workspace { members: ["app", "blood-dns/pkg/*"] }`),
because `dns.net` declaring `namespace dns` is refused when fetched —
the price of one API namespace. A consumer that wants the network
tiers clones or vendors the tarball into its workspace.

Dependencies on Blood's own packages (`tls`, `tls.io`, `http`) are new
for 0.4.0 and live only in `dns.dot` and `dns.doh`. They are pre-alpha
and unaudited (as `std.crypto` is); the README and `SECURITY.md` say so.
`SECURITY.md` already carries the equivalent warning.

## New API (all Blood extras, `namespace dns`)

### `resolver/transport.blood` (pure)

- `shareable service Transport { fn exchange(query: Msg) -> Msg fails { TransportError } }`
  — the seam every resolver helper goes through. `SystemTransport`
  (dns.net), `DotTransport` (dns.dot) and `DohTransport` (dns.doh)
  implement it; tests provide scripted layers.
- `TransportError`: `Wire(Error)`, `Io(std.sys.IoError)`, `Timeout`,
  `Mismatch`, `NoServers`, `Unsupported { protocol: str }` (a
  `SystemTransport` meeting a `.Dot`/`.Doh` upstream), `Tls { detail }`,
  `Http { status: u16, detail }`, `BadServerName { name }`,
  `Response { name, rcode }`, `CnameLoop { name, hops }`, `Canceled`;
  with `to_string()`.
- `Upstream`: `.Udp { addr }`, `.Tcp { addr }`, `.Dot { addr,
  server_name }`, `.Doh { endpoint, method }`; `DohMethod` `.Post`/`.Get`.
- `Config`: `servers` (default `[]` — no silent fallback servers; a
  resolver that wants system discovery uses `Config.from_system`),
  `timeout_ms` (default `DNS_TIMEOUT_MS`), `attempts` (2, resolv.conf
  semantics), `tcp_fallback`, `edns: Option<u16>` (default
  `.Some(1232)`, `None` for no OPT), `dnssec_ok`, `max_cname_hops` (8),
  `search`, `ndots`. Constructors `default`, `with_udp`, `with_tcp`,
  `with_dot`, `with_doh`, `from_client_config` (pure) and — in dns.net,
  where `ClientConfig` already lives — `Config.from_system`
  (`needs { std.sys.Fs }`; resolv.conf, else `127.0.0.1:53` as glibc
  and Go do, never a silent third-party default).
- `response_matches(request, response) -> bool` — the ID/QR/opcode/
  question check `Client.exchange` applies, now public and shared with
  it (client.blood's private copy is deleted).

### `resolver/resolve.blood` (pure)

- `resolve_with_transport(name, qtype, config) -> Msg needs { Transport,
  std.sys.Random }` — random ID, EDNS per config, response validated
  (`response_matches`), then RFC 2304-style CNAME chasing: stops at the
  first reply with an answer of the wanted type (or any answer for
  CNAME/ANY), follows the chain one owner at a time up to
  `max_cname_hops`, detects cycles by canonical (lower-case) name
  equality, and merges the answers of every hop into one message. A
  non-NOERROR rcode ends the chase and is returned as the result's
  rcode; callers decide what NXDOMAIN means.
- `resolve_cached(cache, name, qtype, config)` — `resolve_with_transport`
  behind `Cache` (`needs { Transport, std.sys.Clock, std.sys.Random }`).
- `lookup_a/aaaa/txt/mx/srv_with_transport` — typed views over
  `resolve_with_transport`; a non-NOERROR rcode fails
  `TransportError.Response`, NODATA returns empty.
- `resolve_many_with_transport(queries, config) -> Vec<Result<Msg,
  TransportError>> needs { Transport, std.sys.Random, std.tasks.Tasks }`
  — `std.tasks.par_map`, and the batch is deduplicated first: identical
  `(name, qtype)` pairs share one exchange.

### `resolver/cache.blood` (pure)

`Cache` on `std.SecureMap` (SipHash, seeded by `std.sys.Random` —
HashDoS-safe for untrusted names, unlike `std.Map` and the `cache`
package, which say so in their own docs). Key: canonical (lower-case)
name, qtype, qclass, DO and CD — a DNSSEC reply is not served to a
plain query. Entry: message, stored-at, expires-at.

`compute_cache_ttl` follows RFC 2181 §8 and RFC 2308 §5: TC replies and
rcodes other than NOERROR/NXDOMAIN are not cacheable; NOERROR with
answers caches the minimum answer TTL; NODATA and NXDOMAIN cache
`min(SOA minimum, SOA TTL)`; the result is clamped to
`[min_ttl_secs, max_ttl_secs]`, and — unlike a floor of 5 s — a
minimum of 0 does not cache zero-TTL records at all. `get` decrements
record TTLs by elapsed seconds and drops expired entries; `put` evicts
expired entries, then the soonest-expiring, to honor `max_entries`.
`Cache.new(config) needs { std.sys.Random }`.

### `resolver/srv.blood` (pure)

`SrvTarget`, `srv_query_name(service, proto, domain)` (underscores
added, RFC 2782 §`_<service>._<proto>`), `extract_srv_targets` (root
targets mean "service not available" and are dropped),
`sort_srv_by_priority`, and `select_srv_order(targets, draws)` — the
RFC 2782 weighted pick as a pure function of explicit draws (one `u64`
per step), so tests pin the distribution without a mock random source.
`lookup_srv_with_transport` feeds it `std.sys.Random`.

### `net/transport.blood` (dns.net)

`pub layer SystemTransport(client: Client, config: Config): Transport`
— one exchange runs the res_send loop our `client.resolve` runs, minus
the search list (that is `resolve_with_transport`'s job with
`search`/`ndots`): every upstream in order, `attempts` rounds, next
server on SERVFAIL/REFUSED/NOTIMP or an I/O failure, first other reply
wins, `tcp_fallback` honored per upstream. A `.Dot`/`.Doh` upstream
fails `Unsupported` naming the package that implements it. Search-list
resolution stays on `Client.resolve`/`Config.search` (both apply
`name_list` semantics: the name as-is first if it has `ndots` dots,
else last).

### `dot/dot.blood` (dns.dot)

`exchange_dot(addr, server_name, roots, query, timeout_ms) -> Msg` —
TLS 1.3 through `tls.io` (`tls.Unaudited` engine provided by the
caller), SNI, ALPN `dot`, certificate chain verified against `roots`
(caller builds `tls.TrustStore.system()` or `from_pem`), 2-byte length
framing per RFC 7858, deadlines from `std.sys.Clock`, response checked
with `response_matches`. `DotTransport(config, roots): Transport`
handles the `.Dot` upstreams of `config` in order (failover across DoT
servers). `std.os.BorrowedFd` non-blocking readiness via `std.sys.Poll`.

### `doh/doh.blood` (dns.doh)

`DohTransport(config): Transport needs { http.Client }` — the `.Doh`
upstreams of `config` in order. POST (`application/dns-message`) or GET
(`?dns=base64url-nopad`); the outgoing ID is zeroed for HTTP cache
friendliness (RFC 8484 §4.1) and restored on the reply; non-2xx fails
`Http { status }`; a `Content-Type` that is not `application/dns-message`
(after parameters) fails `Http`; the body is unpacked and checked with
`response_matches`. `doh_get_url(endpoint, wire)` and
`doh_decode_dns_param(param)` are public for DoH servers.

## Testing

- Pure resolver: scripted `Transport` layers (the pattern the client
  tests already use for replies) — CNAME chains, cycles, hop limits,
  rcode passthrough, batch dedup, SRV ordering laws, cache TTL laws on
  `std.sys.Clock.Test`.
- dns.net: `SystemTransport` on `std.sim` (first server SERVFAILs, the
  second answers; attempts exhausted; spoofed/mismatched datagrams
  skipped; TC fallback already covered by `Client.exchange` tests).
- dns.dot: a real loopback TLS 1.3 server (`tls.TlsServer` +
  `tls.io.Handshake.server`) answering one query; a self-signed PEM
  fixture; wrong-SNI rejection; truncated-message handling.
- dns.doh: `http.Client.Stub` routes — POST/GET wire, ID zero/restore,
  wrong content-type, non-2xx, GET URL round-trip.
- Go interop (`interop/dot_test.go`): a Go `crypto/tls` server wrapping
  a miekg/dns handler; the oracle's `dot` mode exchanges through
  `exchange_dot` with the server's PEM as a `TrustStore`; the same
  query through miekg's own DoT client must agree. DoH is covered by
  the Stub tests (miekg has no DoH client to oracle against).
- `make integration` grows live checks: `bdig +dot` against
  1.1.1.1:853 and `+doh` against cloudflare-dns.com (both public CAs,
  real roots).
- Property tests: cache TTL laws (clamp/expire/decrement), SRV
  ordering laws (priority groups, weight-0 uniformity), CNAME chase
  termination; added to `property_tests.blood` and the agony catalog.

## bdig

`+dot[=server-name]` (DoT to `@server`, default port 853, SNI the name
or the address) and `+doh[=endpoint]` (RFC 8484 to the endpoint, or
`cloudflare-dns.com/dns-query` by default) run the same query path
through `DotTransport`/`DohTransport`, so `transport=DoT/DoH` joins the
check-line expectations. `tools/dig` gains the `dns.dot`/`dns.doh` deps.

## Non-goals

- No mixed-protocol failover inside one `SystemTransport` layer: a
  config's upstreams are handled by the layer of their protocol;
  `DotTransport`/`DohTransport` fail over within their own protocol.
  (Mixing protocols in one list is a follow-up if a need appears.)
- No recursive resolution, no DNSSEC chain validation, no zone transfer
  over DoT (RFC 9103). `Conn` stays plain-socket; a TLS stream is not
  an `std.os.Fd`, so `Client.Net = "tcp-tls"` stays unported — DoT is
  the `Transport` instead.
- The official `cache` package is not used: it is unseeded (its own
  docs warn against untrusted keys) and DNS needs record-derived TTLs
  and negative caching semantics.

## Migration

None for consumers inside the workspace: `dns.X` names are unchanged;
packages that use the client or server add the `dns.net` member to
their `deps`. `docs/API.md`, `AGENTS.md`, `README.md`, the release
tarball list and `TestApiMap`'s source dirs are updated in the same
change.
