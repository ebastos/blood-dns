# Testing and verification

How blood-dns is verified: the Blood unit tests, the Go interop suite
against miekg/dns v1.1.57, fuzz-style comparisons, and the benchmarks.
The commands live in the Makefile; `make check` is the gate CI enforces,
and `make fuzz` and `make bench` are the longer, ungated runs.

## Verification

```sh
make test       # Blood unit tests, no external DNS service
make interop    # build the Blood peer, run Go loopback tests
make check      # both suites, type checking, lint, example build
make fuzz       # longer fuzz runs: DNS_FUZZ_N cases, 300000 by default
make bench      # Blood benchmarks, then miekg's on the same inputs
```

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

`TestApiMap` holds the API map to miekg v1.1.57 and the Blood source:
all 1182 exports of `dns` and `dnsutil` are covered, 1064 with a Blood
name and 118 not ported, blocked or not applicable, each with a reason
(see the Message API map for its rules).

## Benchmarks

`make bench` runs bench/bench.blood (`blood bench bench`), then miekg
v1.1.57 on the same inputs (interop/bench_test.go reads them from the
Blood source; bench_tests.blood and `TestBenchInputs`, both run by
`make check`, check that they parse and verify in each and that both
sign to the same Ed25519 signature). `make bench` gates nothing;
`make bench-ecdsa` (bench/ecdsa_gate.sh, not part of `make check`) fails
unless ECDSA P-256 and P-384 verify each take at most 0.90 of miekg's
time, on the medians of three runs of each in turn. The inputs: a
279-octet response (a CNAME, four A, three NS, four glue records and an
OPT), an 86-record zone, and an RRSIG over three A records. Blood signs
Ed25519 only, and verifies Ed25519, ECDSA and RSA.

One run on an Apple M4 (macOS, arm64), blood 0.0.26 (`-O3`) and Go
1.26.1. Blood's column is the median, miekg's `ns/op`; runs vary by
10 to 50 percent, and compressed pack by more (the ECDSA rows are from
blood 0.0.27, after p256.blood and p384.blood; they were 530000 and
1215000):

| Operation             | Blood (ns) | miekg (ns), same machine |
| --------------------- | ---------: | -----------------------: |
| pack, compressed      | 1900-2900  |                      920 |
| pack, uncompressed    |        780 |                      740 |
| unpack                |        890 |                     1550 |
| zone parse, 86 RRs    |      60000 |                    42000 |
| sign, Ed25519         |       9700 |                    14600 |
| verify, Ed25519       |      18000 |                    30000 |
| verify, ECDSA P-256   |      26000 |                    37500 |
| verify, ECDSA P-384   |      90000 |                   333000 |
| verify, RSA 2048      |      34000 |                    23300 |

