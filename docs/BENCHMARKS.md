# blood-dns and miekg/dns: comparative baseline

This is a snapshot of the public APIs, not a performance requirement.
It contains 277 paired measurements: 87 microbenchmarks, 24 DNS over
TLS metrics and 166 transfer metrics. Several rows describe the same
workload. Do not average the rows or count them as independent trials.

## Reproduce the run

- Date and revision: 2026-12-31, `c947d0f` (private-registry rows re-measured
  after the name-index rework; wire and message-pack rows re-measured after
  the sizing encoder).
- Host: Apple M4, 10 CPU cores, 16 GiB, macOS 26.7.3, arm64.
- Toolchains: Blood 0.0.28 (`43475fb3`, optimized microbenchmarks),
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
Blood's `RR.len` validates the record and counts its bytes without
storing them, while miekg estimates the length. They are not identical
validation contracts.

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
Presentation also includes UTF-8 validation in the Blood callback.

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
12.689 ms for Blood and 23.300 ms for miekg, but the first batch arrived in
0.590 and 0.781 ms respectively. The much smaller first-batch times matter
when processing can overlap the rest of the transfer.

### Core messages and DNSSEC

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `pack` | 565.231 | 906.5 |
| `pack_uncompressed` | 355.621 | 735.8 |
| `sign_ed25519` | 9280.109 | 14562 |
| `unpack` | 737.702 | 1575 |
| `verify_ecdsa_p256` | 25339.195 | 37547 |
| `verify_ecdsa_p384` | 88958.984 | 331806 |
| `verify_ed25519` | 17666.18 | 30080 |
| `verify_rsa_2048` | 13572.266 | 23345 |
| `zone_parse` | 19557.617 | 41823 |

### Wire codecs and shared compression

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `pack_domain_escaped` | 28.114 | 40.32 |
| `pack_domain_long` | 63.43 | 112.5 |
| `pack_domain_max` | 128.281 | 287.9 |
| `pack_domain_short` | 19.644 | 20.55 |
| `pack_rr_a` | 35.894 | 40.82 |
| `pack_rr_aaaa` | 35.785 | 36.11 |
| `pack_rr_dnskey` | 34.976 | 69.09 |
| `pack_rr_https` | 68.501 | 154.4 |
| `pack_rr_mx` | 50.692 | 58.09 |
| `pack_rr_soa` | 72.498 | 94.53 |
| `pack_rr_txt` | 38.326 | 48.37 |
| `rr_len` | 47.546 | 9.771 |
| `rr_to_rfc3597` | 86.146 | 112.4 |
| `unpack_domain_nested_pointer` | 38.421 | 47.35 |
| `unpack_domain_plain` | 25.78 | 31.68 |
| `unpack_domain_simple_pointer` | 29.851 | 39.12 |
| `unpack_rr_a` | 46.994 | 87.4 |
| `unpack_rr_aaaa` | 52.78 | 87.39 |
| `unpack_rr_dnskey` | 62.221 | 124.4 |
| `unpack_rr_https` | 126.999 | 207 |
| `unpack_rr_mx` | 72.152 | 110 |
| `unpack_rr_soa` | 114.788 | 173.2 |
| `unpack_rr_txt` | 77.259 | 123.3 |
| `unpack_rr_with_header` | 86.046 | 133.5 |
| `writer_1` | 57.806 | 143.7 |
| `writer_10` | 533.524 | 525.7 |
| `writer_100` | 5338.664 | 5146 |
| `writer_1000` | 75354.656 | 50018 |

### Private record registry and codecs

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `lookup_1` | 3.691 | 4.982 |
| `lookup_10` | 3.682 | 4.78 |
| `lookup_100` | 3.71 | 4.971 |
| `lookup_255` | 3.692 | 4.972 |
| `lookup_name_1` | 3.476 | 4.921 |
| `lookup_name_10` | 3.973 | 4.863 |
| `lookup_name_100` | 3.469 | 5.945 |
| `lookup_name_255` | 3.108 | 4.876 |
| `pack_16` | 31.062 | 37.16 |
| `pack_256` | 35.219 | 54.04 |
| `pack_4096` | 136.23 | 359 |
| `present_16` | 93.561 | 137.5 |
| `present_256` | 219.516 | 148.8 |
| `present_4096` | 1471.624 | 430.4 |
| `register` | 20.372 | 31.93 |
| `unpack_16` | 102.589 | 103.3 |
| `unpack_256` | 114.773 | 121 |
| `unpack_4096` | 220.638 | 430.7 |
| `zone_parse_16` | 403.024 | 610.8 |
| `zone_parse_256` | 645.164 | 1678 |
| `zone_parse_4096` | 2534.037 | 19840 |
| `zone_scale_100` | 25279.459 | 53761 |
| `zone_scale_1000` | 256138.672 | 545602 |
| `zone_scale_10000` | 2556781.25 | 5543183 |

### DANE associations and names

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `smimea_name` | 52.933 | 99.41 |
| `tlsa_name` | 20.14 | 41.1 |
| `tlsa_sign_full_exact` | 612.005 | 2036 |
| `tlsa_sign_full_sha256` | 772.766 | 1925 |
| `tlsa_sign_full_sha512` | 908.056 | 2112 |
| `tlsa_sign_spki_exact` | 609.21 | 1826 |
| `tlsa_sign_spki_sha256` | 649.852 | 1826 |
| `tlsa_sign_spki_sha512` | 687.551 | 1902 |
| `tlsa_verify_full_exact_match` | 618.368 | 2053 |
| `tlsa_verify_full_exact_mismatch` | 618.833 | 2048 |
| `tlsa_verify_full_sha256_match` | 775.523 | 1922 |
| `tlsa_verify_full_sha256_mismatch` | 775.935 | 1925 |
| `tlsa_verify_full_sha512_match` | 908.269 | 2114 |
| `tlsa_verify_full_sha512_mismatch` | 912.17 | 2111 |
| `tlsa_verify_spki_exact_match` | 618.286 | 1813 |
| `tlsa_verify_spki_exact_mismatch` | 617.991 | 1814 |
| `tlsa_verify_spki_sha256_match` | 653.814 | 1823 |
| `tlsa_verify_spki_sha256_mismatch` | 653.577 | 1819 |
| `tlsa_verify_spki_sha512_match` | 685.089 | 1902 |
| `tlsa_verify_spki_sha512_mismatch` | 684.697 | 1902 |

### Rejected inputs

| Operation | Blood (ns/op) | miekg (ns/op) |
| :--- | ---: | ---: |
| `incorrect_tsig` | 554.047 | 819.2 |
| `invalid_der` | 2.981 | 154.7 |
| `invalid_pointer` | 12.407 | 25.88 |
| `malformed_zone` | 131.962 | 400.9 |
| `overlong_name` | 219.107 | 284.7 |
| `truncated_rr` | 21.482 | 42.03 |

### DNS over TLS

| Operation | Unit | Blood | miekg |
| :--- | --- | ---: | ---: |
| `handshake_p50` | us | 293.292 | 309.375 |
| `handshake_p95` | us | 317.917 | 327.334 |
| `handshake_p99` | us | 343.167 | 446.75 |
| `handshake_rate` | conn/s | 3356.81 | 3221.677 |
| `established_short_p50` | us | 14.416 | 13.125 |
| `established_short_p95` | us | 19.042 | 19.125 |
| `established_short_p99` | us | 22 | 21.541 |
| `established_short_rate` | queries/s | 66993.654 | 74738.656 |
| `established_long_p50` | us | 19.083 | 17.416 |
| `established_long_p95` | us | 22.208 | 21.166 |
| `established_long_p99` | us | 24.458 | 23.625 |
| `established_long_rate` | queries/s | 52548.295 | 57509.105 |
| `established_payload_512_p50` | us | 16.917 | 16.875 |
| `established_payload_512_p95` | us | 21.167 | 21.125 |
| `established_payload_512_p99` | us | 22.708 | 23.75 |
| `established_payload_512_rate` | queries/s | 58516.832 | 60038.821 |
| `established_payload_4096_p50` | us | 20.375 | 23.667 |
| `established_payload_4096_p95` | us | 24.042 | 28.75 |
| `established_payload_4096_p99` | us | 26.916 | 53.458 |
| `established_payload_4096_rate` | queries/s | 48875.253 | 41067.133 |
| `established_payload_32768_p50` | us | 37.75 | 59.583 |
| `established_payload_32768_p95` | us | 44.041 | 101.25 |
| `established_payload_32768_p99` | us | 61 | 142.75 |
| `established_payload_32768_rate` | queries/s | 25927.302 | 15490.068 |

### Transfers

#### Client latency

| Workload | Blood total ms | miekg total ms | Blood first ms | miekg first ms |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | 0.179 | 0.195 | 0.179 | 0.195 |
| `axfr_tcp_1k` | 0.208 | 0.248 | 0.176 | 0.198 |
| `axfr_tcp_10k` | 0.808 | 1.281 | 0.152 | 0.195 |
| `axfr_tcp_100k` | 5.957 | 11.421 | 0.137 | 0.234 |
| `ixfr_incremental_tcp_10` | 0.153 | 0.134 | 0.153 | 0.134 |
| `ixfr_incremental_tcp_100` | 0.139 | 0.176 | 0.139 | 0.176 |
| `ixfr_incremental_tcp_1k` | 0.243 | 0.312 | 0.209 | 0.259 |
| `ixfr_full_tcp_1k` | 0.238 | 0.282 | 0.207 | 0.236 |
| `ixfr_current_tcp` | 0.155 | 0.185 | 0.155 | 0.185 |
| `axfr_tls_100` | 0.433 | 0.588 | 0.433 | 0.588 |
| `axfr_tls_1k` | 0.557 | 0.639 | 0.497 | 0.581 |
| `axfr_tls_10k` | 1.16 | 1.682 | 0.467 | 0.539 |
| `axfr_tls_100k` | 6.736 | 12.526 | 0.41 | 0.685 |
| `ixfr_incremental_tls_10` | 0.43 | 0.584 | 0.43 | 0.584 |
| `ixfr_incremental_tls_100` | 0.453 | 0.543 | 0.452 | 0.543 |
| `ixfr_incremental_tls_1k` | 0.566 | 0.699 | 0.506 | 0.635 |
| `ixfr_full_tls_1k` | 0.565 | 0.609 | 0.498 | 0.56 |
| `ixfr_current_tls` | 0.427 | 0.54 | 0.427 | 0.54 |
| `axfr_tls_signed_100` | 0.41 | 0.613 | 0.41 | 0.613 |
| `axfr_tls_signed_1k` | 0.615 | 0.845 | 0.548 | 0.74 |
| `axfr_tls_signed_10k` | 1.703 | 2.869 | 0.543 | 0.696 |
| `axfr_tls_signed_100k` | 12.689 | 23.3 | 0.59 | 0.781 |
| `ixfr_incremental_tls_signed_10` | 0.441 | 0.49 | 0.441 | 0.49 |
| `ixfr_incremental_tls_signed_100` | 0.338 | 0.625 | 0.337 | 0.625 |
| `ixfr_incremental_tls_signed_1k` | 0.608 | 0.821 | 0.544 | 0.719 |
| `ixfr_full_tls_signed_1k` | 0.608 | 0.742 | 0.54 | 0.635 |
| `ixfr_current_tls_signed` | 0.409 | 0.502 | 0.409 | 0.502 |

#### Client throughput

| Workload | Blood records/s | miekg records/s | Blood MiB/s | miekg MiB/s |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | 568641.115 | 522854.375 | 17.316 | 15.922 |
| `axfr_tcp_1k` | 4810577.509 | 4041675.238 | 142.883 | 120.045 |
| `axfr_tcp_10k` | 12382544.104 | 7806688.838 | 366.779 | 231.239 |
| `axfr_tcp_100k` | 16786489.027 | 8755784.174 | 497.09 | 259.281 |
| `ixfr_incremental_tcp_10` | 91303.951 | 104251.216 | 3.726 | 4.254 |
| `ixfr_incremental_tcp_100` | 747529.2 | 590489.709 | 23.231 | 18.351 |
| `ixfr_incremental_tcp_1k` | 4133813.69 | 3220963.209 | 123.056 | 95.882 |
| `ixfr_full_tcp_1k` | 4207874.016 | 3557922.77 | 124.982 | 105.677 |
| `ixfr_current_tcp` | 6467.259 | 5412.72 | 0.561 | 0.47 |
| `axfr_tls_100` | 235452.716 | 173346.748 | 7.17 | 5.279 |
| `axfr_tls_1k` | 1800134.741 | 1567972.058 | 53.467 | 46.572 |
| `axfr_tls_10k` | 8623343.033 | 5945901.923 | 255.429 | 176.121 |
| `axfr_tls_100k` | 14845627.122 | 7983766.453 | 439.616 | 236.419 |
| `ixfr_incremental_tls_10` | 32548.678 | 23972.603 | 1.328 | 0.978 |
| `ixfr_incremental_tls_100` | 229792.104 | 191410.808 | 7.141 | 5.948 |
| `ixfr_incremental_tls_1k` | 1774506.841 | 1436508.198 | 52.824 | 42.762 |
| `ixfr_full_tls_1k` | 1773711.89 | 1644758.44 | 52.683 | 48.852 |
| `ixfr_current_tls` | 2339.181 | 1850.283 | 0.203 | 0.161 |
| `axfr_tls_signed_100` | 248780.488 | 166428.717 | 7.576 | 5.068 |
| `axfr_tls_signed_1k` | 1628164.318 | 1185330.295 | 48.36 | 35.207 |
| `axfr_tls_signed_10k` | 5874027.309 | 3486080.251 | 173.992 | 103.26 |
| `axfr_tls_signed_100k` | 7880792.473 | 4291931.33 | 233.37 | 127.095 |
| `ixfr_incremental_tls_signed_10` | 31766.994 | 28573.878 | 1.296 | 1.166 |
| `ixfr_incremental_tls_signed_100` | 308034.061 | 166511.096 | 9.573 | 5.175 |
| `ixfr_incremental_tls_signed_1k` | 1651769.483 | 1222959.977 | 49.17 | 36.405 |
| `ixfr_full_tls_signed_1k` | 1646783.103 | 1350555.386 | 48.913 | 40.114 |
| `ixfr_current_tls_signed` | 2447.477 | 1993.851 | 0.212 | 0.173 |

#### Client process resources

| Workload | Blood CPU ms | miekg CPU ms | Blood peak MiB | miekg peak MiB |
| :--- | ---: | ---: | ---: | ---: |
| `axfr_tcp_100` | 3.881 | 1727.334 | 2.719 | 19.75 |
| `axfr_tcp_1k` | 3.313 | 1306.547 | 2.938 | 20.703 |
| `axfr_tcp_10k` | 9.488 | 323.755 | 2.844 | 20 |
| `axfr_tcp_100k` | 71.84 | 910.06 | 2.938 | 21.312 |
| `ixfr_incremental_tcp_10` | 2.358 | 1216.849 | 2.641 | 20.203 |
| `ixfr_incremental_tcp_100` | 3.029 | 867.261 | 2.766 | 19.625 |
| `ixfr_incremental_tcp_1k` | 3.011 | 688.257 | 2.891 | 19.531 |
| `ixfr_full_tcp_1k` | 2.99 | 1024.809 | 2.891 | 20.172 |
| `ixfr_current_tcp` | 2.306 | 2433.903 | 2.609 | 19.469 |
| `axfr_tls_100` | 4.097 | 857.862 | 3.484 | 19.625 |
| `axfr_tls_1k` | 5.352 | 802.515 | 3.797 | 20 |
| `axfr_tls_10k` | 13.696 | 642.437 | 3.891 | 20.984 |
| `axfr_tls_100k` | 78.973 | 1144.615 | 3.922 | 21.797 |
| `ixfr_incremental_tls_10` | 3.927 | 540.488 | 3.375 | 20.219 |
| `ixfr_incremental_tls_100` | 3.962 | 516.897 | 3.531 | 20.156 |
| `ixfr_incremental_tls_1k` | 4.979 | 1794.706 | 3.75 | 21.016 |
| `ixfr_full_tls_1k` | 4.986 | 1021.431 | 3.812 | 20.75 |
| `ixfr_current_tls` | 3.965 | 1042.759 | 3.391 | 20.266 |
| `axfr_tls_signed_100` | 4.346 | 762.619 | 3.609 | 20.578 |
| `axfr_tls_signed_1k` | 5.702 | 843.257 | 3.906 | 20.516 |
| `axfr_tls_signed_10k` | 19.316 | 574.89 | 4.156 | 20.953 |
| `axfr_tls_signed_100k` | 150.813 | 1560.178 | 4.156 | 21.922 |
| `ixfr_incremental_tls_signed_10` | 4 | 1412.868 | 3.453 | 20.125 |
| `ixfr_incremental_tls_signed_100` | 4.304 | 1509.819 | 3.609 | 20.844 |
| `ixfr_incremental_tls_signed_1k` | 5.81 | 409.433 | 3.906 | 20.5 |
| `ixfr_full_tls_signed_1k` | 5.755 | 1077.911 | 4 | 20.734 |
| `ixfr_current_tls_signed` | 4.033 | 680.855 | 3.438 | 20.312 |

#### Signed AXFR server

| Operation | Unit | Blood | miekg |
| :--- | --- | ---: | ---: |
| `server_dot_axfr_wall` | ms | 0.386 | 0.367 |
| `server_dot_axfr_tps` | transfers/s | 2590.288 | 2721.141 |
| `server_queued4_dot_axfr_batch_wall` | ms | 1.183 | 0.594 |
| `server_queued4_dot_axfr_tps` | transfers/s | 3381.025 | 6737.968 |
