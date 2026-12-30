# `bdig` — a dig-like CLI and live-resolver check runner

Design for a small `dig`-shaped tool built on the `client/` stack, with a
layered second life as an integration-test runner against real resolvers
(1.1.1.1, 8.8.8.8). Validated 2026-12-30.

## Why

The library is verified against miekg/dns offline, but nothing exercises
it against the public DNS. A dig-like CLI makes that a one-liner, and an
assertion mode on the same binary turns the queries into a repeatable
integration suite.

## What the library already provides

Survey done before designing; the tool is mostly glue on top of:

- `Client.exchange(addr, msg)` — UDP with TCP fallback on TC, timeouts,
  `tcp_fallback`; `Client.exchange_once` for miekg parity (no fallback).
- Query building: `Msg.query`, `Msg.set_question`, `Msg.set_edns(size,
  dnssec_ok)`, raw `flags: u16` with `QR/AA/RA/AD/CD` constants in
  `wire/codes.blood`.
- Output: `Msg.to_string()` is dig-like (header, question, OPT
  pseudo-section, records) and verified against miekg on random
  messages; `RR.to_string()` for `+short` lines.
- Argument parsing: `string_to_type/class/rcode/opcode`.
- EDNS probing: `set_cookie`, `request_nsid`, client-subnet, EDE.
- Also available when wanted: `Transfer.in_addr` (AXFR/IXFR),
  `ClientConfig` (resolv.conf), `Client.resolve`, `Pipeline`.

Not cheaply supported, out of scope for v1: `+trace`, `+nssearch`.

## Layer 1 — the CLI

New package `tools/dig/` (`package.blood`, `main.blood`), built by
`make check` into `bin/dig`.

```
bdig [options] [@server] name [type]
```

- `@server` — address or address:port, default port 53; omitted = read
  `/etc/resolv.conf` via `ClientConfig`.
- `name [type]` — type via `string_to_type`, default `A`.
- Flags mapped to library pieces:
  - `+tcp` → `transport = .Tcp`, no fallback
  - `+dnssec` → `Msg.set_edns(1232, dnssec_ok: true)`
  - `+norecurse` → clear RD; `+cd` → set CD
  - `+cookie` / `+nsid` → `set_cookie` / `request_nsid`
  - `+short` → answers only, `RR.to_string()`
  - `+noall +answer|+authority|+additional|+stats` — section control
- Default output: dig's format from `Msg.to_string()`, plus a small
  header line and a stats footer (`;; Query time: X ms; SERVER: ...`)
  from `Exchange.elapsed_ns` if not already printed.

Exit 0 on any reply, 1 on network/timeout error, 2 on usage error —
like dig.

## Layer 2 — the check runner

`bdig --check <file>` runs expectation lines, one query per line:

```
@1.1.1.1 A example.com         rcode=NOERROR answers>=1 has=A
@1.1.1.1 AAAA example.com      rcode=NOERROR has=AAAA
@1.1.1.1 A nonexistent.invalid rcode=NXDOMAIN
@1.1.1.1 DNSKEY example.com +dnssec rcode=NOERROR has=DNSKEY has_do=1
@8.8.8.8  +norecurse A example.com ra=0
@8.8.8.8  +tcp A example.com   transport=TCP
@1.1.1.1  +cookie A example.com cookie=1
```

Line grammar: `[# comment] | [@server] [flags...] [type] name
[expectations...]`. Each expectation maps to one library accessor:

| keyword | accessor |
| --- | --- |
| `rcode=X` | `msg.rcode()` via `string_to_rcode` |
| `answers>=N`, `authority>=N`, `additional>=N` | section lengths |
| `has=T` | scan `RR.data` for type `T` |
| `has_do=B`, `ad=B`, `ra=B`, `aa=B`, `tc=B` | OPT TTL DO bit / `flags` bits |
| `transport=UDP|TCP` | `Exchange.transport` |
| `cookie=B`, `nsid=B` | `msg.cookie()`, `msg.nsid()` |
| `elapsed_ms<=N` | `Exchange.elapsed_ns` (loose bound) |

Output: `ok`/`FAIL` per line with expected-vs-actual diff
(`rcode=NXDOMAIN (got NOERROR)`), summary, non-zero exit on any FAIL.
An unknown expectation keyword is a hard parse error — a typo can never
silently pass.

Deliberately not asserted: specific IPs, TTLs, exact record counts —
those churn on live resolvers and would flake.

## Repo wiring

- `make check` builds `bin/dig` (no API-map rows: the tool exports
  nothing; `docs/API.md` notes it as a Blood extra built on the client).
- `make integration` — builds, then runs
  `bin/dig --check tools/dig/checks.txt`. Not part of `make check`:
  needs outbound network; CI runs it as a separate optional job.
- Unit tests for the pure parts (check-line parser, expectation matcher
  on synthetic `Msg` values) in `tools/dig/dig_tests.blood`.
- `checks.txt` is both the integration suite and the demo: every
  expectation keyword exercised against real resolvers.
- Future hook: an `interop/` Go test can run the same queries through
  miekg's client and compare, like the existing interop buckets.

## Error handling

- Bad args / bad check-line syntax → usage, exit 2, before any I/O.
- Network errors mid-run: manual mode exits 1 with a
  `;; connection timed out`-style line; check mode marks that line
  `FAIL (network error: ...)` and continues.
- Hostile replies are handled by the codec (typed `dns.Error`, bounded
  allocation); no extra hardening.

## As built

- `tools/dig/` has `parse.blood` (CLI and check-line parsing, expectation
  validation and matching — pure, unit-tested in `dig_tests.blood`),
  `main.blood` (message building, output formatting, the `--check`
  runner) and `checks.txt` (17 live checks).
- `has=TYPE` scans answer, authority and additional, so `has=OPT` works
  for EDNS presence. The header line is printed only with the question
  section, so `+noall +answer` prints just the answer section, as dig
  does.
- `+short` prints answer records only; the default path reuses
  `Msg.to_string()` and appends a `Query time` / `SERVER` footer.
- Real-resolver behavior shaped `checks.txt`: 1.1.1.1 and 8.8.8.8 set
  RA even when RD is clear (the check asserts `rd=0`), neither echoes an
  EDNS cookie for `example.com` (the check asserts the OPT exchange
  instead of `cookie=1`), and both return NSID (`nsid=1`).
- `make check` builds `bin/dig`; `make integration` runs the checks and
  stays out of `make check` because it needs outbound network.
