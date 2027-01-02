# blood-dns and miekg/dns: comparative baseline

This is a snapshot of the public APIs, not a performance requirement.
It contains 280 paired measurements: 90 microbenchmarks, 24 DNS over
TLS metrics and 166 transfer metrics. Several rows describe the same
workload. Do not average the rows or count them as independent trials.

## Reproduce the run

- Date and release: 2027-01-02, `v0.5.1`.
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
8.479 ms for Blood and 23.228 ms for miekg, but the first batch arrived in
0.435 and 0.717 ms respectively. The much smaller first-batch times matter
when processing can overlap the rest of the transfer.

### Core messages and DNSSEC

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `pack` | 465.172 | 923.9 |
| `pack_uncompressed` | 365.184 | 758.1 |
| `sign_ed25519` | 5041.098 | 14637 |
| `unpack` | 357.025 | 1572 |
| `verify_ecdsa_p256` | 25311.523 | 37558 |
| `verify_ecdsa_p384` | 89370.773 | 332627 |
| `verify_ed25519` | 17608.072 | 30008 |
| `verify_rsa_2048` | 9503.743 | 23408 |
| `zone_parse` | 20130.863 | 42123 |

### Wire codecs and shared compression

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `pack_domain_escaped` | 26.354 | 40.66 |
| `pack_domain_long` | 62.498 | 114.1 |
| `pack_domain_max` | 127.183 | 288.9 |
| `pack_domain_short` | 18.934 | 20.41 |
| `pack_rr_a` | 27.18 | 42.09 |
| `pack_rr_aaaa` | 27.902 | 37.53 |
| `pack_rr_dnskey` | 27.539 | 65.92 |
| `pack_rr_https` | 45.586 | 151.4 |
| `pack_rr_mx` | 40.876 | 62.62 |
| `pack_rr_soa` | 59.8 | 93.21 |
| `pack_rr_txt` | 31.761 | 49.01 |
| `rr_len` | 4.484 | 7.837 |
| `rr_to_rfc3597` | 59.05 | 107.6 |
| `unpack_domain_nested_pointer` | 15.426 | 46.55 |
| `unpack_domain_plain` | 8.971 | 31.19 |
| `unpack_domain_simple_pointer` | 11.996 | 39.69 |
| `unpack_rr_a` | 24.653 | 87.86 |
| `unpack_rr_aaaa` | 25.647 | 88.08 |
| `unpack_rr_dnskey` | 41.242 | 125.9 |
| `unpack_rr_https` | 94.538 | 208.3 |
| `unpack_rr_mx` | 41.201 | 110.7 |
| `unpack_rr_soa` | 55.291 | 172.1 |
| `unpack_rr_txt` | 50.098 | 120.7 |
| `unpack_rr_with_header` | 48.792 | 134.3 |
| `writer_1` | 44.183 | 139.2 |
| `writer_10` | 488.749 | 531.7 |
| `writer_100` | 5236.715 | 5316 |
| `writer_1000` | 72142.742 | 50658 |

### Private record registry and codecs

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `lookup_1` | 3.742 | 4.738 |
| `lookup_10` | 3.76 | 4.751 |
| `lookup_100` | 3.772 | 4.735 |
| `lookup_255` | 3.723 | 4.737 |
| `lookup_name_1` | 2.997 | 4.851 |
| `lookup_name_10` | 3.846 | 4.858 |
| `lookup_name_100` | 3.247 | 4.978 |
| `lookup_name_255` | 3.119 | 4.864 |
| `mix_fold` | 9.99 | 40.03 |
| `mix_hit` | 9.548 | 6.784 |
| `mix_miss` | 5.534 | 5.484 |
| `pack_16` | 21.189 | 37.47 |
| `pack_256` | 23.094 | 54.19 |
| `pack_4096` | 123.078 | 361.2 |
| `present_16` | 101.792 | 135.3 |
| `present_256` | 209.594 | 149.1 |
| `present_4096` | 1447.261 | 424.5 |
| `register` | 20.177 | 30.95 |
| `unpack_16` | 98.822 | 103 |
| `unpack_256` | 113.094 | 120.2 |
| `unpack_4096` | 219.282 | 420.9 |
| `zone_parse_16` | 418.153 | 613 |
| `zone_parse_256` | 643.954 | 1685 |
| `zone_parse_4096` | 2527.15 | 19739 |
| `zone_scale_100` | 23570.883 | 53924 |
| `zone_scale_1000` | 232863.281 | 546102 |
| `zone_scale_10000` | 2342890.625 | 5521148 |

### DANE associations and names

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `smimea_name` | 52.827 | 100.1 |
| `tlsa_name` | 21.206 | 41.45 |
| `tlsa_sign_full_exact` | 619.029 | 2035 |
| `tlsa_sign_full_sha256` | 773.923 | 1923 |
| `tlsa_sign_full_sha512` | 911.588 | 2119 |
| `tlsa_sign_spki_exact` | 614.492 | 1813 |
| `tlsa_sign_spki_sha256` | 653.465 | 1823 |
| `tlsa_sign_spki_sha512` | 690.107 | 1902 |
| `tlsa_verify_full_exact_match` | 622.164 | 2052 |
| `tlsa_verify_full_exact_mismatch` | 621.157 | 2051 |
| `tlsa_verify_full_sha256_match` | 777.234 | 1927 |
| `tlsa_verify_full_sha256_mismatch` | 776.25 | 1934 |
| `tlsa_verify_full_sha512_match` | 911.433 | 2117 |
| `tlsa_verify_full_sha512_mismatch` | 912.46 | 2116 |
| `tlsa_verify_spki_exact_match` | 622.271 | 1813 |
| `tlsa_verify_spki_exact_mismatch` | 622.225 | 1816 |
| `tlsa_verify_spki_sha256_match` | 654.714 | 1824 |
| `tlsa_verify_spki_sha256_mismatch` | 656.97 | 1830 |
| `tlsa_verify_spki_sha512_match` | 687.965 | 1898 |
| `tlsa_verify_spki_sha512_mismatch` | 689.171 | 1912 |

### Rejected inputs

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `incorrect_tsig` | 484.901 | 823.5 |
| `invalid_der` | 2.986 | 149.4 |
| `invalid_pointer` | 10.963 | 25.9 |
| `malformed_zone` | 130.27 | 405.1 |
| `overlong_name` | 13.965 | 276.2 |
| `truncated_rr` | 15.732 | 42.3 |

### DNS over TLS

| Operation | Unit | Blood | miekg |
| :--- | --- | ---: | ---: |
| `handshake_p50` | us | 307.75 | 285.542 |
| `handshake_p95` | us | 513.75 | 327.625 |
| `handshake_p99` | us | 560.625 | 446.25 |
| `handshake_rate` | conn/s | 2901.386 | 3394.215 |
| `established_short_p50` | us | 15.917 | 13.542 |
| `established_short_p95` | us | 21.125 | 18.875 |
| `established_short_p99` | us | 22.959 | 22.5 |
| `established_short_rate` | queries/s | 60532.274 | 71835.365 |
| `established_long_p50` | us | 19.041 | 17.917 |
| `established_long_p95` | us | 22.791 | 21.958 |
| `established_long_p99` | us | 25.417 | 25.084 |
| `established_long_rate` | queries/s | 52286.455 | 55403.504 |
| `established_payload_512_p50` | us | 17.583 | 17.125 |
| `established_payload_512_p95` | us | 21.958 | 21.208 |
| `established_payload_512_p99` | us | 25.708 | 23.917 |
| `established_payload_512_rate` | queries/s | 56076.292 | 58652.282 |
| `established_payload_4096_p50` | us | 19.25 | 24.292 |
| `established_payload_4096_p95` | us | 23.792 | 29.5 |
| `established_payload_4096_p99` | us | 30.708 | 52.417 |
| `established_payload_4096_rate` | queries/s | 52480.587 | 40028.093 |
| `established_payload_32768_p50` | us | 37.958 | 60.416 |
| `established_payload_32768_p95` | us | 43.75 | 106.875 |
| `established_payload_32768_p99` | us | 65.208 | 144.292 |
| `established_payload_32768_rate` | queries/s | 25856.274 | 15213.649 |

### Transfers

#### Client latency

| Workload | Blood total ms | miekg total ms | Blood first ms | miekg first ms |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | 0.159 | 0.125 | 0.159 | 0.125 |
| `axfr_tcp_1k` | 0.179 | 0.31 | 0.141 | 0.253 |
| `axfr_tcp_10k` | 0.921 | 1.271 | 0.17 | 0.199 |
| `axfr_tcp_100k` | 6.312 | 11.869 | 0.144 | 0.281 |
| `ixfr_incremental_tcp_10` | 0.117 | 0.135 | 0.117 | 0.135 |
| `ixfr_incremental_tcp_100` | 0.142 | 0.184 | 0.141 | 0.184 |
| `ixfr_incremental_tcp_1k` | 0.215 | 0.262 | 0.191 | 0.213 |
| `ixfr_full_tcp_1k` | 0.227 | 0.265 | 0.19 | 0.217 |
| `ixfr_current_tcp` | 0.139 | 0.115 | 0.139 | 0.115 |
| `axfr_tls_100` | 0.438 | 0.604 | 0.438 | 0.604 |
| `axfr_tls_1k` | 0.541 | 0.651 | 0.491 | 0.595 |
| `axfr_tls_10k` | 1.185 | 1.729 | 0.497 | 0.609 |
| `axfr_tls_100k` | 6.847 | 12.298 | 0.385 | 0.71 |
| `ixfr_incremental_tls_10` | 0.428 | 0.48 | 0.428 | 0.48 |
| `ixfr_incremental_tls_100` | 0.437 | 0.517 | 0.436 | 0.517 |
| `ixfr_incremental_tls_1k` | 0.549 | 0.66 | 0.485 | 0.613 |
| `ixfr_full_tls_1k` | 0.546 | 0.607 | 0.491 | 0.559 |
| `ixfr_current_tls` | 0.42 | 0.475 | 0.42 | 0.475 |
| `axfr_tls_signed_100` | 0.39 | 0.593 | 0.39 | 0.593 |
| `axfr_tls_signed_1k` | 0.549 | 0.808 | 0.493 | 0.691 |
| `axfr_tls_signed_10k` | 1.224 | 2.9 | 0.432 | 0.725 |
| `axfr_tls_signed_100k` | 8.479 | 23.228 | 0.435 | 0.717 |
| `ixfr_incremental_tls_signed_10` | 0.433 | 0.528 | 0.433 | 0.528 |
| `ixfr_incremental_tls_signed_100` | 0.448 | 0.566 | 0.448 | 0.566 |
| `ixfr_incremental_tls_signed_1k` | 0.571 | 0.825 | 0.511 | 0.691 |
| `ixfr_full_tls_signed_1k` | 0.57 | 0.815 | 0.514 | 0.715 |
| `ixfr_current_tls_signed` | 0.418 | 0.535 | 0.418 | 0.535 |

#### Client throughput

| Workload | Blood records/s | miekg records/s | Blood MiB/s | miekg MiB/s |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | 641340.023 | 817910.639 | 19.53 | 24.907 |
| `axfr_tcp_1k` | 5587370.98 | 3232258.065 | 165.956 | 96.004 |
| `axfr_tcp_10k` | 10859934.853 | 7871456.487 | 321.678 | 233.158 |
| `axfr_tcp_100k` | 15842423.006 | 8425655.608 | 469.134 | 249.505 |
| `ixfr_incremental_tcp_10` | 119573.294 | 103896.104 | 4.879 | 4.239 |
| `ixfr_incremental_tcp_100` | 733468.743 | 564576.106 | 22.794 | 17.545 |
| `ixfr_incremental_tcp_1k` | 4673397.476 | 3830832.863 | 139.118 | 114.037 |
| `ixfr_full_tcp_1k` | 4423020.897 | 3778750.75 | 131.372 | 112.236 |
| `ixfr_current_tcp` | 7183.495 | 8708.222 | 0.623 | 0.756 |
| `axfr_tls_100` | 232699.266 | 168816.037 | 7.086 | 5.141 |
| `axfr_tls_1k` | 1852409.889 | 1538284.398 | 55.02 | 45.69 |
| `axfr_tls_10k` | 8442878.885 | 5785405.531 | 250.083 | 171.367 |
| `axfr_tls_100k` | 14606118.118 | 8131427.918 | 432.524 | 240.792 |
| `ixfr_incremental_tls_10` | 32732.612 | 29156.523 | 1.336 | 1.19 |
| `ixfr_incremental_tls_100` | 238077.251 | 201111.917 | 7.399 | 6.25 |
| `ixfr_incremental_tls_1k` | 1830309.858 | 1520251.599 | 54.485 | 45.255 |
| `ixfr_full_tls_1k` | 1836567.488 | 1651421.508 | 54.55 | 49.05 |
| `ixfr_current_tls` | 2380.714 | 2106.372 | 0.207 | 0.183 |
| `axfr_tls_signed_100` | 261594.134 | 172139.987 | 7.966 | 5.242 |
| `axfr_tls_signed_1k` | 1824169.702 | 1239907.193 | 54.181 | 36.828 |
| `axfr_tls_signed_10k` | 8174908.051 | 3448816.861 | 242.146 | 102.156 |
| `axfr_tls_signed_100k` | 11793384.044 | 4305165.557 | 349.231 | 127.487 |
| `ixfr_incremental_tls_signed_10` | 32301.53 | 26506.768 | 1.318 | 1.082 |
| `ixfr_incremental_tls_signed_100` | 231991.648 | 183881.057 | 7.21 | 5.714 |
| `ixfr_incremental_tls_signed_1k` | 1759859.772 | 1216540.59 | 52.388 | 36.214 |
| `ixfr_full_tls_signed_1k` | 1759438.104 | 1230140.656 | 52.259 | 36.538 |
| `ixfr_current_tls_signed` | 2392.585 | 1870.18 | 0.208 | 0.162 |

#### Client process resources

| Workload | Blood CPU ms | miekg CPU ms | Blood peak MiB | miekg peak MiB |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | 2.47 | 1283.442 | 2.484 | 19.844 |
| `axfr_tcp_1k` | 2.653 | 1112.421 | 2.547 | 20.016 |
| `axfr_tcp_10k` | 5.974 | 2047.99 | 2.531 | 20.453 |
| `axfr_tcp_100k` | 41.157 | 943.189 | 2.75 | 20.531 |
| `ixfr_incremental_tcp_10` | 2.399 | 399.095 | 2.484 | 19.766 |
| `ixfr_incremental_tcp_100` | 2.298 | 1453.519 | 2.5 | 20.484 |
| `ixfr_incremental_tcp_1k` | 2.652 | 1388.529 | 2.578 | 19.531 |
| `ixfr_full_tcp_1k` | 2.859 | 1455.93 | 2.75 | 19.484 |
| `ixfr_current_tcp` | 2.311 | 632.22 | 2.484 | 19.391 |
| `axfr_tls_100` | 3.942 | 957.445 | 3.062 | 20.547 |
| `axfr_tls_1k` | 4.58 | 1336.816 | 3.25 | 20.875 |
| `axfr_tls_10k` | 9.195 | 998.305 | 3.438 | 20.734 |
| `axfr_tls_100k` | 49.475 | 1799.707 | 3.438 | 21.719 |
| `ixfr_incremental_tls_10` | 3.925 | 1928.235 | 3.062 | 20.828 |
| `ixfr_incremental_tls_100` | 3.938 | 1184.219 | 3.078 | 20.672 |
| `ixfr_incremental_tls_1k` | 4.663 | 2715.136 | 3.375 | 21.219 |
| `ixfr_full_tls_1k` | 4.644 | 1016.216 | 3.281 | 22.047 |
| `ixfr_current_tls` | 3.923 | 796.063 | 3.062 | 20.297 |
| `axfr_tls_signed_100` | 3.972 | 1689.452 | 3.219 | 20.797 |
| `axfr_tls_signed_1k` | 4.979 | 1828.428 | 3.5 | 21.828 |
| `axfr_tls_signed_10k` | 12.631 | 1263.126 | 3.719 | 21.656 |
| `axfr_tls_signed_100k` | 88.817 | 1126.509 | 3.766 | 22.328 |
| `ixfr_incremental_tls_signed_10` | 3.977 | 689.286 | 3.156 | 20.062 |
| `ixfr_incremental_tls_signed_100` | 4.003 | 1589.898 | 3.219 | 21.156 |
| `ixfr_incremental_tls_signed_1k` | 5.002 | 1515.027 | 3.5 | 20.953 |
| `ixfr_full_tls_signed_1k` | 5.111 | 1018.368 | 3.5 | 21.5 |
| `ixfr_current_tls_signed` | 3.951 | 1471.661 | 3.141 | 20 |

#### Signed AXFR server

| Operation | Unit | Blood | miekg |
| :--- | --- | ---: | ---: |
| `server_dot_axfr_wall` | ms | 0.471 | 0.404 |
| `server_dot_axfr_tps` | transfers/s | 2124.812 | 2477.896 |
| `server_queued4_dot_axfr_batch_wall` | ms | 1.376 | 0.574 |
| `server_queued4_dot_axfr_tps` | transfers/s | 2906.188 | 6963.203 |
