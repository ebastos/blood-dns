# SUT Analysis — blood-dns

- **Repo**: `/Users/main/src/blood-dns`
- **Commit**: `8762e574a740dcc9a3753ec15de94e3b0d3437ff`
- **Updated**: 2026-12-30
- **Language**: Blood 0.0.27 (native, std-only); Go 1.23+ only in `interop/` as a
  differential oracle against `github.com/miekg/dns` v1.1.57.
- **Archetype**: pure library / wire parser / protocol codec.

## 1. System Boundaries & Architecture

`blood-dns` is a single Blood package (`namespace dns`) plus a Go interop test
suite. There is no daemon, database, filesystem store, or external service in
the library itself.

| Area | Files | Role |
|---|---|---|
| Wire codec | `decode.blood`, `encode.blood`, `names.blood`, `special.blood`, `scan_*.blood` | DNS message pack/unpack, name compression, RR RDATA codecs |
| Text / zone parsing | `scan.blood`, `zone.blood`, `wire/codes.blood` | `new_rr`, `ZoneParser`, `$ORIGIN`/`$TTL`/`$INCLUDE`/`$GENERATE` |
| Utilities | `util.blood`, `canonical.blood`, `misc.blood` | name helpers, `is_duplicate`/`dedup`, canonical form, key tag/DS |
| EDNS | `edns.blood`, `svcb.blood` | typed EDNS0 options, helper methods, SVCB/HTTPS params |
| DNSSEC | `dnssec.blood`, `sign.blood`, `verify.blood`, `ecdsa.blood`, `p256.blood`, `p384.blood`, `rsa.blood`, `nsec.blood` | RRSIG sign/verify, key gen, NSEC/NSEC3 |
| Transaction security | `tsig.blood`, `tsig_stream.blood`, `sig0.blood`, `hmac.blood` | TSIG/SIG(0) signing, verification, streams, keyrings |
| Client | `client.blood`, `conn.blood`, `clientconfig.blood`, `resolve.blood`, `pipeline.blood`, `notify.blood` | UDP/TCP stub client, resolv.conf parser, pipelining |
| Server | `serve.blood`, `server.blood`, `writer.blood`, `mux.blood` | one-shot and poll-loop server, worker pool, `ServeMux` |
| Transfers | `transfer.blood`, `update.blood` | AXFR/IXFR client/server, dynamic UPDATE builders |
| Examples / bench | `examples/lookup/`, `bench/`, `interop/` | CLI example, benchmarks, Go differential harness |

The external contract is `docs/API.md`; `TestApiMap` enforces coverage of all
1182 miekg/dns v1.1.57 exports.

## 2. State & Durability Model

The library is mostly pure values. Durable/mutable state exists only in:

- `Msg` and `RR` values: owned `Vec` sections and names/RDATA.
- `ZoneParser`: cursor, origin, default TTL, owner/class/TTL inheritance,
  `$INCLUDE` stack.
- `Encoder`: compression suffix map and output buffer (internal to `pack`).
- `Conn`, `Client`, `Pipeline`: sockets, deadlines, in-flight query table,
  retired IDs, TSIG provider state.
- `Server`: poll loop owning sockets, worker pool, per-connection queues,
  handler-failure counters, shutdown state.
- `TsigStream` / `Transfer`: running MAC chain and message/record counters.

No persistence to disk (other than reading zone/resolv.conf files when the
caller uses `ZoneFiles`/`Fs`), no database, no leases.

## 3. Concurrency & Ordering Risks

- `Server` worker pool: handler runs in a worker while the loop owns sockets;
  TCP answers stream through a bounded channel; UDP backlog is bounded at 256.
  Ordering: replies matched by connection/request; pipeline matches replies by
  ID/QR/opcode/question.
- `Pipeline`: single-owner event loop; IDs chosen around outstanding/retired;
  waiters failed on close/error; per-query deadlines.
- `Transfer.Out`: producer channel; failure closes channel so producer sends
  fail rather than block.
- `std.sys.Clock.Test`/`MemFs`/`Stdio.Capture` provide deterministic test
  doubles.

## 4. Historical Bug Signals

Recent commits (from `git log`):

- `cadfbfd` fixed extended rcodes through OPT.
- `a422549` added `Msg.len` and miekg-compatible `Msg.truncate`.
- `c58007f` / `91a9163` replaced `std.bigint` ECDSA with fixed-limb
  P-256/P-384 verifiers (performance regression risk documented in
  `docs/PLAN.md`).
- `d4090d8` / `1fdcff9` Linux/CI fixes.
- `10259ad` adjusted shutdown-test timing ranges for loaded runners.

Known deliberate divergences from miekg are recorded in `docs/API.md`:
strict backward-only compression pointers, stricter name escape validation,
zeroed-field RDATA rejection, OPT placement rejection, `TsigProvider` keyring
strictness, `trim_domain_name` empty-origin guard, `to_ds(5)` refusal,
`is_duplicate` octet comparison for hex/base64/base32 fields.

## 5. Minimal Local Test Topology

- `blood test` — in-process Blood unit tests (no network).
- `blood test property_tests.blood --fuzz N` — native Tape fuzzing with
  shrinking, VM engine.
- `make interop` — builds `interop/oracle` from Blood and runs Go tests
  against miekg/dns v1.1.57 (loopback UDP/TCP only).
- `make check` — full gate.
- No external network, containers, or privileged operations are required.
- Chaos / Bombadil / Rewind VM are not applicable (pure library, no UI, host is
  `darwin/arm64` without `/dev/kvm`).
