# blood-dns

DNS message library, stub client and server for the Blood language
(toolchain: Blood 0.0.27, Clang 16+). The API follows miekg/dns v1.1.57
where practical, and the interop suite verifies every part against the
original.

## Commands

- Bind a fresh checkout to the Blood store (once per clone): `blood load .`
- Fast loop: `blood test` (or `blood test path_tests.blood`)
- Full gate (what CI runs): `make check` — `blood test`, the Go interop
  suite, `blood check`, `blood lint`, `lookup` and `dig` builds
- Interop only: `make interop` (builds the Go oracle, runs `go test` in `interop/`)
- Live resolver checks (needs network, not in `make check`): `make integration`
  (`bin/dig --check tools/dig/checks.txt` against 1.1.1.1 and 8.8.8.8)
- Longer fuzz: `make fuzz` (`DNS_FUZZ_N`, `DNS_FUZZ_SEED`)
- Benchmarks: `make bench`; `make bench-ecdsa` gates P-256/P-384 verify
  at ≤ 0.90 of miekg's time

## Layout

- `dns.blood` and `util.blood` at the root — the `dns` package's core types
  and shared helpers; one directory per area:
  `wire/` (codecs, names, presentation, code tables), `zone/` (zone file
  parsing), `client/`, `serve/`, `dnssec/`, `crypto/` (field arithmetic and
  HMAC) and `rr/` (further typed records). Each file declares
  `namespace dns`; `*_tests.blood` sit beside their sources.
- `wire/codes.blood` — type, class, opcode and rcode code tables
- `util.blood` — label helpers, `is_duplicate`, `dedup`, `id`
- `interop/` — Go tests against miekg/dns v1.1.57; `interop/main.blood`
  builds the Go-callable oracle
- `bench/` — Blood benchmarks; `examples/lookup/` — the `lookup` example CLI
- `tools/dig/` — `bdig`, a dig-like CLI and `--check` runner for live
  resolvers (`parse.blood`, `main.blood`, unit tests in `dig_tests.blood`,
  checks in `checks.txt`)
- `docs/API.md` — API reference and the miekg/dns API map (enforced by
  `TestApiMap`); `docs/TESTING.md` — suite details; `docs/PLAN.md` —
  design notes and history

## Decisions

| Question | → Do this | → Not this |
| --- | --- | --- |
| Behavior differs from miekg/dns? | Keep it only where Blood is stricter or safer; document it in `docs/API.md` and pin it with an interop bucket test that checks the cause | Diverging silently, or copying miekg's panic/trap on hostile input |
| Porting a miekg export? | Add its row to the matching "API map" table in `docs/API.md` and the declaration in the package | Leaving it unmapped — `TestApiMap` fails |
| Adding a Blood-only extra (e.g. `Pipeline`, `Client.lookup`)? | Say it is a Blood extra in `docs/API.md` | Giving it a miekg-shaped name |
| Need a helper? | Check `std` and packages first: `blood map --sig 'std.*<kw>*'`, `blood pkg search <kw>` | Hand-rolling it |
| Parsing untrusted wire or zone data? | Return a typed `dns.Error`; bound allocation; add fuzz-style cases | `[i]` indexing or `unwrap` on input |

## Workflows

### Changing behavior, or porting a miekg behavior

1. Change the library file for the area (`zone/scan.blood`,
   `wire/decode.blood`, `serve/serve.blood`, …). If the behavior diverges
   from miekg, update
   `docs/API.md` in the same change.
2. Add or extend a Blood unit test beside it (`<area>_tests.blood`).
3. Add or extend the interop test in `interop/` that judges the same input
   against miekg v1.1.57. Where one side accepts and the other does not,
   put it in a narrow bucket that checks the cause (see `docs/TESTING.md`).
4. Run `make check` (it rebuilds the oracle through `make interop`).

### Adding a new exported API

1. Declare it `pub` in the file of its area.
2. If it corresponds to a miekg v1.1.57 export, add or update the row in
   the matching "API map" table in `docs/API.md`.
3. If it is Blood-only, mark it as a Blood extra in `docs/API.md`.
4. Run `make check` — `TestApiMap` reads declarations from the `.blood`
   files and the tables from `docs/API.md`.

## Code template

A handler dispatch with an enum of zones (from `docs/API.md`; exercised by
`mux_tests.blood`):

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

## Gotchas

- **`make check` is the gate; `blood test` alone is not.** Type checking,
  lint, the Go interop suite and `TestApiMap` run only under `make check`.
- **`make integration` needs outbound network and is not in `make check`.**
  Keep its expectations loose (no specific IPs, TTLs or record counts):
  live resolvers change. `tools/dig/checks.txt` pins only stable behavior;
  e.g. both 1.1.1.1 and 8.8.8.8 set RA even with RD=0 and do not echo an
  EDNS cookie for `example.com`, while both answer NSID.
- **The API map is enforced from two sides.** `TestApiMap` reads the
  `docs/API.md` tables and the `.blood` declarations; renaming an export or
  dropping a table row fails the suite. Change both together.
- **A fresh clone needs `blood load .`** before the store-backed compiler
  can build it.
- **`interop/go.mod` stays at Go 1.23; CI pins Go 1.26.** The module's
  `go 1.23` directive keeps the GODEBUG default `rsa1024min=0` under
  Go 1.24+ toolchains, so crypto/rsa accepts RSA keys under 1024 bits as
  miekg and Blood do. Recent Go 1.23.x patch releases reject them and
  fail the RSA interop cases.
- **Linux arm64 builds** need `BLOOD_CPU=generic` (drops dotprod).
- **`crypto/p256.blood`/`crypto/p384.blood` field operations stay whole in one
  function.** The compiler stops copying helpers of helpers in large
  shards; `make bench-ecdsa` catches the regression.
- **Comments that cite `docs/API.md`** point at a divergence the interop
  suite pins; change the doc and the test together.

## Do / don't

- **Do not** copy a miekg behavior that panics or traps on hostile input.
  **Do** return a typed error and add the case to `*_tests.blood` and the
  interop bucket.
- **Do not** add dependencies outside Blood's standard library, or call
  FFI/std.os print helpers.
  **Do** use `std.sys.Stdio.write_out`/`eprintln` inside
  `provide { std.sys.Host }`.
- **Do not** duplicate wire type, class, opcode or rcode tables.
  **Do** use the constants in `wire/codes.blood` and `util.blood` helpers.
- **Do not** rename or remove a `pub` export without checking
  `docs/API.md`.
  **Do** run `make check` after any API change.

## References

- `docs/API.md` — read when changing API surface or behavior, or when
  unsure whether a divergence from miekg is already documented.
- `docs/TESTING.md` — read when adding tests, debugging a fuzz failure, or
  changing benchmarks.
- `docs/PLAN.md` — design notes and implementation history; read before
  large changes.
- Offline Blood guides: `blood guide style|naming|packages|effects|testing`,
  `blood map --sig`, `blood show --docs`.
