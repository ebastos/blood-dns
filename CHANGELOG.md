# Changelog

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
