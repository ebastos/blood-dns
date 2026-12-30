# Security Policy

## Supported versions

blood-dns is pre-1.0. Security fixes go into the latest release only
(currently 0.1.x).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability
reporting:

<https://github.com/ebastos/blood-dns/security/advisories/new>

If that page is unavailable to you, email <eb@fluxmail.xyz> instead.
Do not open a public issue for a suspected vulnerability.

Please include the affected version, a minimal input or reproducer (wire
bytes or zone text if applicable), and the impact you expect. This project
is maintained on a best-effort basis; you can expect an initial reply
within a few days.

## Scope and caveats

- **Pre-alpha toolchain.** blood-dns is built on Blood, which is
  pre-1.0. Blood's standard-library crypto and BLAKE3 code are unaudited.
  Do not rely on blood-dns for production security decisions yet.
- **Transport security is pre-alpha.** DNS over TLS (RFC 7858, the
  `dns.dot` tier) and DNS over HTTPS (RFC 8484, `dns.doh`) run on
  Blood's own `tls`, `tls.io` and `http` packages, which are pre-alpha
  and unaudited like `std.crypto`: certificate paths are checked, but
  do not rely on them for production security decisions. Plain DNS
  (the `dns` and `dns.net` tiers) is unauthenticated; use a trusted
  resolver.
- **DNSSEC.** The library verifies RRSIGs (Ed25519, ECDSA P-256/P-384 and
  RSA) and validates NSEC/NSEC3 denial of existence, but chain validation
  and trust-anchor policy are the caller's responsibility. Signing and key
  generation are Ed25519 only; RSA and ECDSA signing are not implemented.
- **Transaction security.** TSIG (HMAC-SHA1/224/256/384/512) and SIG(0)
  are implemented for the client, server and multi-message transfers.
  There is no TSIG replay cache, matching miekg/dns.
- **Non-goals.** blood-dns is not a recursive resolver, cache or forwarder.
  Parsing untrusted wire data and zone files is in scope: crashes, traps,
  hangs or memory growth on hostile input are security bugs and should be
  reported as above.
