# blood-dns and miekg/dns: comparative baseline

This is a snapshot of the public APIs, not a performance requirement.
It contains 280 paired measurements: 90 microbenchmarks, 24 DNS over
TLS metrics and 166 transfer metrics. Several rows describe the same
workload. Do not average the rows or count them as independent trials.

## Reproduce the run

- Date and release: 2027-01-01, `v0.5.0`.
- Host: Apple M4, 10 CPU cores, 16 GiB, macOS 26.7.3, arm64.
- Toolchains: Blood 0.0.30 (`#76630ce8`, optimized microbenchmarks),
  Go 1.26.1, miekg/dns v1.1.57 as pinned in `interop/go.mod`.
- Command: `make bench-report`. See [the testing guide](TESTING.md#comparative-baseline)
  for individual targets and fixture checks. Run sequentially with no
  other benchmarks active. No public resolver is involved.

Blood microbenchmark times are medians of 30 samples after 200 ms of
warmup. Go times for those cases are medians of three 200 ms target runs.
The runners time loops separately, not alternating calls. There is no
CPU pinning. Load, scheduling, compiler versions and the runtime can
change the results, especially short operations and tail latencies.
The tables retain the runner's precision for reproducibility, not as
an estimate of measurement uncertainty.

## Reading the measurements

### Messages and wire codecs

The core response is 279 bytes compressed. The zone contains 86 records.
Signing and verification use the same three-record A RRset. The
standalone record cases use uncompressed wire data. Domain packing
includes escaped labels and a maximum-length name. Decoding uses a
plain name, one pointer or two successive pointers. The header-supplied
case reads SOA data, the length case uses HTTPS and RFC 3597 conversion
uses MX.

These are native API costs. Blood returns new buffers for standalone
packing; Go reuses caller-owned buffers and an RFC 3597 receiver.
Blood's `RR.len` validates and sizes the record directly without
allocating or building an `Encoder`, while miekg estimates the length.
They are not identical validation contracts.

The writer cases measure a **whole batch**, not one record. Each batch
starts with fresh output and a shared compression table. Blood grows
the packet; Go uses the precomputed compressed length plus 64 bytes of
headroom. A, AAAA, TXT and MX records share owners and suffixes. Both
fixture suites check identical SHA-256 digests and lengths of 30, 238,
2,197 and 22,852 bytes for 1, 10, 100 and 1,000 records.

### Private records

Pack and unpack use a one-answer message with a private type. The
16, 256 and 4,096 suffixes indicate RDATA bytes, including for a single
zone record or presentation. The zone scaling cases instead count
records, with 16-byte payloads and distinct owners. Registration
replaces the same mapping.

Lookup targets the last **registered** type, not a random key. Counts
are private registrations, excluding miekg's built-ins. The 255-code
range (65280 through 65534) is full at the largest size. Blood uses a
caller-owned registry; numeric lookup returns a codec, while name
lookup folds case while hashing into an open-addressed index whose slot
holds the whole key for mnemonics of up to six octets. Go reads global
maps using an already uppercase key. The fixture restores those maps
after use.
The `mix_hit`, `mix_fold` and `mix_miss` rows exercise 255 rotating
heterogeneous mnemonics (3 to 21 octets, uppercase hits, mixed-case
hits and misses) rather than a single repeated target. Presentation
also includes UTF-8 validation in the Blood callback.

### DANE and rejection paths

The name cases use `example.org.`, TCP port 443 and mailbox local part
`alice`. The TLSA cases parse the same 381-byte DER certificate inside
each timed call on both sides. Here `sign` means creating a certificate
association, not making a digital signature. Selector 0 uses the whole
certificate; selector 1 uses SubjectPublicKeyInfo (SPKI). Matching is
exact, SHA-256 or SHA-512. Mismatches flip the last byte. Blood stores
bytes; miekg stores hex. SMIMEA's shared association path is checked
in tests rather than counted again. No certificate chain validation
or DNSSEC trust decision is measured.

The six rejection cases exercise fixed invalid fixtures, not worst-case
input or fuzz throughput. The DER case is a short non-certificate. The
wrong-key TSIG case includes secret decoding; Go restores its mutable
message buffer and Blood wipes its key.

### DNS over TLS servers

The same Go client talks to both servers on loopback using TLS 1.3,
the same test certificate and ALPN `dot`. Timing a fresh handshake
excludes the TCP connect (25 warmups, 200 samples). Established queries
use one connection per scenario (100 warmups, 1,000 measured exchanges).
The timer starts before writing a prepacked frame and stops after reading
the reply. Each reply is validated outside the timer, with representative
wire bytes compared across servers.

Short and long A replies are 45 and 273 DNS bytes. TXT replies are
exactly 512, 4,096 or 32,768 DNS bytes before framing. Percentiles use
nearest rank. Rates divide the number of samples by summed timed
durations. They are serial service rates, not concurrent server capacity.

### Zone transfer clients

Both clients use the same scripted Go servers. Each workload has one
warmup and 11 measured transfers. Time starts before dialing and
includes TLS negotiation when applicable, query transmission and receipt
through the last envelope. First-record time means the first nonempty
envelope, not the first network byte. Record and message counts are
checked against each script. Rates use the median elapsed time.

- AXFR sizes count A records, plus two bounding SOAs. Messages contain
  at most 500 records. The largest transfer therefore has 100,002
  records in 201 messages.
- Incremental IXFR splits the stated changes evenly between deletions
  and additions, plus four SOAs. The full response uses the 1,000-record
  AXFR fixture. Current serial returns one SOA.
- Each shape runs over TCP, TLS and TLS with HMAC-SHA256 TSIG. Records/s
  includes SOAs. MiB/s uses packed DNS headers, questions and answers,
  excluding TSIG, DNS-over-TCP length prefixes and TLS overhead. It is
  not network-interface throughput.

CPU and peak resident memory are **whole child-process measurements**,
one observation per implementation per workload. They include startup,
setup, warmup, 11 transfers and cleanup, but not the parent or server.
CPU is user plus system time, not elapsed time. Peak RSS includes the
runtime and harness (Blood oracle or Go test binary); it is neither
allocation per transfer nor the memory required by the zone alone.
The resource collector requires OS support for child `Maxrss` and
converts macOS bytes or Linux KiB to MiB.

### Zone transfer servers

A common Go client requests a signed AXFR over a new TLS connection.
Each response contains four records in three envelopes. The single-client
row is the mean of 200 transfers after 10 warmups, including TCP dial,
TLS and transfer. The four-client row is mean wall time for a batch of
four simultaneous requests, including launch and validation, measured
over 50 batches after three warmups. Rates count completed transfers.
The Blood test loop accepts serially while Go handles connections
concurrently. The batch measures queue drain for those two harnesses,
not a scaling limit of the Blood library.

## Recorded results

Each entry below comes from the same run. Time and RSS columns report costs;
rate columns report throughput. For example, the 100k signed TLS AXFR took
11.861 ms for Blood and 23.496 ms for miekg, but the first batch arrived in
0.565 and 0.750 ms respectively. The much smaller first-batch times matter
when processing can overlap the rest of the transfer.

### Core messages and DNSSEC

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `pack` | 484.495 | 901.8 |
| `pack_uncompressed` | 324.771 | 730.8 |
| `sign_ed25519` | 9252.438 | 14632 |
| `unpack` | 670.639 | 1542 |
| `verify_ecdsa_p256` | 25306.312 | 37504 |
| `verify_ecdsa_p384` | 89291.016 | 332966 |
| `verify_ed25519` | 17660.359 | 30165 |
| `verify_rsa_2048` | 13842.001 | 23449 |
| `zone_parse` | 19583.82 | 42305 |

### Wire codecs and shared compression

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `pack_domain_escaped` | 26.15 | 41.23 |
| `pack_domain_long` | 62.09 | 113.6 |
| `pack_domain_max` | 127.048 | 288.2 |
| `pack_domain_short` | 19.274 | 21.43 |
| `pack_rr_a` | 27.856 | 40.78 |
| `pack_rr_aaaa` | 28.12 | 36.57 |
| `pack_rr_dnskey` | 27.376 | 78.4 |
| `pack_rr_https` | 45.196 | 154.4 |
| `pack_rr_mx` | 41.134 | 58.69 |
| `pack_rr_soa` | 61.659 | 95.54 |
| `pack_rr_txt` | 31.468 | 48.31 |
| `rr_len` | 4.488 | 8.198 |
| `rr_to_rfc3597` | 74.908 | 112.5 |
| `unpack_domain_nested_pointer` | 34.833 | 46.88 |
| `unpack_domain_plain` | 22.932 | 31.08 |
| `unpack_domain_simple_pointer` | 28.767 | 39.53 |
| `unpack_rr_a` | 42.25 | 86.91 |
| `unpack_rr_aaaa` | 42.485 | 85.65 |
| `unpack_rr_dnskey` | 51.953 | 126.4 |
| `unpack_rr_https` | 112.301 | 211.1 |
| `unpack_rr_mx` | 66.943 | 108.6 |
| `unpack_rr_soa` | 104.485 | 171.7 |
| `unpack_rr_txt` | 65.675 | 117.7 |
| `unpack_rr_with_header` | 81.553 | 137.5 |
| `writer_1` | 41.658 | 141.1 |
| `writer_10` | 502.293 | 532.3 |
| `writer_100` | 5117.757 | 5139 |
| `writer_1000` | 73063.969 | 49324 |

### Private record registry and codecs

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `lookup_1` | 3.78 | 4.82 |
| `lookup_10` | 3.74 | 4.733 |
| `lookup_100` | 3.766 | 4.84 |
| `lookup_255` | 3.728 | 4.739 |
| `lookup_name_1` | 3.48 | 4.996 |
| `lookup_name_10` | 3.633 | 5.016 |
| `lookup_name_100` | 3.477 | 4.99 |
| `lookup_name_255` | 3.482 | 4.906 |
| `mix_fold` | 9.889 | 40.16 |
| `mix_hit` | 10.046 | 7.328 |
| `mix_miss` | 5.798 | 5.221 |
| `pack_16` | 21.517 | 37.31 |
| `pack_256` | 23.652 | 54.92 |
| `pack_4096` | 122.45 | 371.7 |
| `present_16` | 102.354 | 136.4 |
| `present_256` | 216.594 | 148.7 |
| `present_4096` | 1449.28 | 435.2 |
| `register` | 20.392 | 31.82 |
| `unpack_16` | 98.719 | 102.7 |
| `unpack_256` | 113.112 | 120 |
| `unpack_4096` | 227.001 | 427.5 |
| `zone_parse_16` | 426.273 | 646 |
| `zone_parse_256` | 638.321 | 1705 |
| `zone_parse_4096` | 2543.569 | 20214 |
| `zone_scale_100` | 23615.805 | 54290 |
| `zone_scale_1000` | 235017.578 | 549846 |
| `zone_scale_10000` | 2368484.5 | 5545484 |

### DANE associations and names

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `smimea_name` | 53.304 | 99.65 |
| `tlsa_name` | 20.344 | 41.86 |
| `tlsa_sign_full_exact` | 630.32 | 2039 |
| `tlsa_sign_full_sha256` | 789.35 | 1924 |
| `tlsa_sign_full_sha512` | 923.78 | 2119 |
| `tlsa_sign_spki_exact` | 625.521 | 1811 |
| `tlsa_sign_spki_sha256` | 664.457 | 1823 |
| `tlsa_sign_spki_sha512` | 714.111 | 1898 |
| `tlsa_verify_full_exact_match` | 646.764 | 2052 |
| `tlsa_verify_full_exact_mismatch` | 647.631 | 2069 |
| `tlsa_verify_full_sha256_match` | 801.12 | 1933 |
| `tlsa_verify_full_sha256_mismatch` | 804.657 | 1935 |
| `tlsa_verify_full_sha512_match` | 940.905 | 2124 |
| `tlsa_verify_full_sha512_mismatch` | 934.26 | 2122 |
| `tlsa_verify_spki_exact_match` | 649.394 | 1822 |
| `tlsa_verify_spki_exact_mismatch` | 647.397 | 1814 |
| `tlsa_verify_spki_sha256_match` | 679.339 | 1831 |
| `tlsa_verify_spki_sha256_mismatch` | 682.383 | 1938 |
| `tlsa_verify_spki_sha512_match` | 713.432 | 1916 |
| `tlsa_verify_spki_sha512_mismatch` | 712.774 | 1903 |

### Rejected inputs

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `incorrect_tsig` | 532.389 | 825.8 |
| `invalid_der` | 3.028 | 154.4 |
| `invalid_pointer` | 12.862 | 25.96 |
| `malformed_zone` | 126.34 | 401.5 |
| `overlong_name` | 232.009 | 290.5 |
| `truncated_rr` | 21.668 | 42.3 |

### DNS over TLS

| Operation | Unit | Blood | miekg |
| :--- | --- | ---: | ---: |
| `handshake_p50` | us | 273.459 | 286.542 |
| `handshake_p95` | us | 295.125 | 315.583 |
| `handshake_p99` | us | 326.25 | 452.334 |
| `handshake_rate` | conn/s | 3633.267 | 3404.205 |
| `established_short_p50` | us | 15 | 13.625 |
| `established_short_p95` | us | 19.333 | 20.167 |
| `established_short_p99` | us | 22.292 | 23.125 |
| `established_short_rate` | queries/s | 64771.664 | 71237.01 |
| `established_long_p50` | us | 19.958 | 17.375 |
| `established_long_p95` | us | 24.125 | 24.334 |
| `established_long_p99` | us | 28.625 | 65.292 |
| `established_long_rate` | queries/s | 49461.033 | 53894.085 |
| `established_payload_512_p50` | us | 14.959 | 13.125 |
| `established_payload_512_p95` | us | 18.709 | 20.625 |
| `established_payload_512_p99` | us | 24.917 | 23.167 |
| `established_payload_512_rate` | queries/s | 64928.104 | 70822.332 |
| `established_payload_4096_p50` | us | 15.917 | 15.792 |
| `established_payload_4096_p95` | us | 20.708 | 23.458 |
| `established_payload_4096_p99` | us | 45.917 | 47.458 |
| `established_payload_4096_rate` | queries/s | 58341.284 | 56054.082 |
| `established_payload_32768_p50` | us | 35.958 | 61 |
| `established_payload_32768_p95` | us | 42.75 | 106.208 |
| `established_payload_32768_p99` | us | 62.917 | 147.583 |
| `established_payload_32768_rate` | queries/s | 27136.043 | 15275.311 |

### Transfers

#### Client latency

| Workload | Blood total ms | miekg total ms | Blood first ms | miekg first ms |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | 0.167 | 0.139 | 0.166 | 0.139 |
| `axfr_tcp_1k` | 0.216 | 0.251 | 0.19 | 0.204 |
| `axfr_tcp_10k` | 0.87 | 1.911 | 0.187 | 0.287 |
| `axfr_tcp_100k` | 6.582 | 11.311 | 0.174 | 0.265 |
| `ixfr_incremental_tcp_10` | 0.168 | 0.167 | 0.168 | 0.167 |
| `ixfr_incremental_tcp_100` | 0.163 | 0.153 | 0.162 | 0.153 |
| `ixfr_incremental_tcp_1k` | 0.19 | 0.27 | 0.158 | 0.223 |
| `ixfr_full_tcp_1k` | 0.205 | 0.254 | 0.176 | 0.204 |
| `ixfr_current_tcp` | 0.145 | 0.157 | 0.145 | 0.157 |
| `axfr_tls_100` | 0.43 | 0.56 | 0.43 | 0.56 |
| `axfr_tls_1k` | 0.539 | 0.637 | 0.481 | 0.572 |
| `axfr_tls_10k` | 1.223 | 1.693 | 0.513 | 0.565 |
| `axfr_tls_100k` | 6.968 | 12.338 | 0.389 | 0.677 |
| `ixfr_incremental_tls_10` | 0.431 | 0.532 | 0.431 | 0.532 |
| `ixfr_incremental_tls_100` | 0.443 | 0.593 | 0.443 | 0.593 |
| `ixfr_incremental_tls_1k` | 0.558 | 0.719 | 0.49 | 0.659 |
| `ixfr_full_tls_1k` | 0.488 | 0.733 | 0.446 | 0.658 |
| `ixfr_current_tls` | 0.433 | 0.475 | 0.433 | 0.475 |
| `axfr_tls_signed_100` | 0.417 | 0.57 | 0.416 | 0.57 |
| `axfr_tls_signed_1k` | 0.603 | 0.784 | 0.542 | 0.659 |
| `axfr_tls_signed_10k` | 1.591 | 2.887 | 0.516 | 0.704 |
| `axfr_tls_signed_100k` | 11.861 | 23.496 | 0.565 | 0.75 |
| `ixfr_incremental_tls_signed_10` | 0.436 | 0.546 | 0.436 | 0.546 |
| `ixfr_incremental_tls_signed_100` | 0.452 | 0.594 | 0.451 | 0.594 |
| `ixfr_incremental_tls_signed_1k` | 0.595 | 0.819 | 0.533 | 0.712 |
| `ixfr_full_tls_signed_1k` | 0.596 | 0.877 | 0.536 | 0.774 |
| `ixfr_current_tls_signed` | 0.34 | 0.563 | 0.34 | 0.563 |

#### Client throughput

| Workload | Blood records/s | miekg records/s | Blood MiB/s | miekg MiB/s |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | 612461.796 | 733375.035 | 18.651 | 22.333 |
| `axfr_tcp_1k` | 4642456.703 | 3986742.688 | 137.89 | 118.414 |
| `axfr_tcp_10k` | 11500411.632 | 5232539.89 | 340.65 | 154.991 |
| `axfr_tcp_100k` | 15193734.472 | 8841095.277 | 449.924 | 261.807 |
| `ixfr_incremental_tcp_10` | 83437.133 | 83728.051 | 3.405 | 3.416 |
| `ixfr_incremental_tcp_100` | 639834.627 | 678076.61 | 19.884 | 21.073 |
| `ixfr_incremental_tcp_1k` | 5295833.487 | 3719675.751 | 157.647 | 110.728 |
| `ixfr_full_tcp_1k` | 4898749.401 | 3952023.539 | 145.502 | 117.383 |
| `ixfr_current_tcp` | 6898.55 | 6369.427 | 0.599 | 0.553 |
| `axfr_tls_100` | 237231.922 | 182102.209 | 7.224 | 5.545 |
| `axfr_tls_1k` | 1858567.123 | 1572482.498 | 55.203 | 46.706 |
| `axfr_tls_10k` | 8178811.954 | 5909164.759 | 242.262 | 175.033 |
| `axfr_tls_100k` | 14351520.843 | 8105148.912 | 424.984 | 240.014 |
| `ixfr_incremental_tls_10` | 32507.715 | 26305.455 | 1.326 | 1.073 |
| `ixfr_incremental_tls_100` | 234762.98 | 175490.403 | 7.296 | 5.454 |
| `ixfr_incremental_tls_1k` | 1799954.105 | 1396304.244 | 53.581 | 41.565 |
| `ixfr_full_tls_1k` | 2054680.756 | 1366908.536 | 61.028 | 40.6 |
| `ixfr_current_tls` | 2311.471 | 2107.299 | 0.201 | 0.183 |
| `axfr_tls_signed_100` | 244873.266 | 178816.55 | 7.457 | 5.445 |
| `axfr_tls_signed_1k` | 1660658.794 | 1277383.429 | 49.325 | 37.941 |
| `axfr_tls_signed_10k` | 6284637.135 | 3464695.234 | 186.155 | 102.626 |
| `axfr_tls_signed_100k` | 8431013.097 | 4256158.773 | 249.663 | 126.035 |
| `ixfr_incremental_tls_signed_10` | 32106.999 | 25627.32 | 1.31 | 1.046 |
| `ixfr_incremental_tls_signed_100` | 230300.963 | 175010.517 | 7.157 | 5.439 |
| `ixfr_incremental_tls_signed_1k` | 1687275.856 | 1225885.226 | 50.227 | 36.492 |
| `ixfr_full_tls_signed_1k` | 1682150.735 | 1142313.835 | 49.963 | 33.929 |
| `ixfr_current_tls_signed` | 2944.788 | 1776.988 | 0.256 | 0.154 |

#### Client process resources

| Workload | Blood CPU ms | miekg CPU ms | Blood peak MiB | miekg peak MiB |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | 2.883 | 713.599 | 2.484 | 19.234 |
| `axfr_tcp_1k` | 3.046 | 425.829 | 2.609 | 19.406 |
| `axfr_tcp_10k` | 9.239 | 1206.298 | 2.703 | 19.875 |
| `axfr_tcp_100k` | 83.302 | 988.192 | 2.719 | 21.297 |
| `ixfr_incremental_tcp_10` | 2.409 | 1146.601 | 2.391 | 19.25 |
| `ixfr_incremental_tcp_100` | 2.408 | 364.976 | 2.516 | 19.156 |
| `ixfr_incremental_tcp_1k` | 2.88 | 1352.829 | 2.641 | 19.828 |
| `ixfr_full_tcp_1k` | 2.874 | 1056.91 | 2.641 | 20.562 |
| `ixfr_current_tcp` | 2.439 | 668.232 | 2.359 | 19.703 |
| `axfr_tls_100` | 4.479 | 851.257 | 3.125 | 20.812 |
| `axfr_tls_1k` | 4.832 | 929.721 | 3.281 | 20.641 |
| `axfr_tls_10k` | 11.676 | 637.668 | 3.375 | 21.312 |
| `axfr_tls_100k` | 79.425 | 2249.722 | 3.469 | 21.828 |
| `ixfr_incremental_tls_10` | 3.887 | 531.522 | 3.031 | 20.156 |
| `ixfr_incremental_tls_100` | 3.923 | 1597.172 | 3.156 | 20.562 |
| `ixfr_incremental_tls_1k` | 4.887 | 476.012 | 3.312 | 20.203 |
| `ixfr_full_tls_1k` | 4.695 | 1379.989 | 3.312 | 20.484 |
| `ixfr_current_tls` | 3.913 | 926.716 | 3.031 | 21 |
| `axfr_tls_signed_100` | 4.073 | 1125.523 | 3.266 | 20.328 |
| `axfr_tls_signed_1k` | 5.474 | 966.839 | 3.5 | 20.812 |
| `axfr_tls_signed_10k` | 18.095 | 1195.454 | 3.719 | 21.766 |
| `axfr_tls_signed_100k` | 140.51 | 866.755 | 3.547 | 21.578 |
| `ixfr_incremental_tls_signed_10` | 4.101 | 630.187 | 3.109 | 19.875 |
| `ixfr_incremental_tls_signed_100` | 4.427 | 468.802 | 3.266 | 20.188 |
| `ixfr_incremental_tls_signed_1k` | 5.538 | 1184.684 | 3.5 | 20.906 |
| `ixfr_full_tls_signed_1k` | 5.519 | 961.303 | 3.5 | 20.422 |
| `ixfr_current_tls_signed` | 3.807 | 850.362 | 3.078 | 20.469 |

#### Signed AXFR server

| Operation | Unit | Blood | miekg |
| :--- | --- | ---: | ---: |
| `server_dot_axfr_wall` | ms | 0.446 | 0.423 |
| `server_dot_axfr_tps` | transfers/s | 2241.577 | 2362.18 |
| `server_queued4_dot_axfr_batch_wall` | ms | 1.24 | 0.591 |
| `server_queued4_dot_axfr_tps` | transfers/s | 3227.069 | 6772.601 |
