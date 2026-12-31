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
  and unaudited like `std.crypto`. DoT clients use the caller's trust
  store. DoH delegates TLS policy to the supplied `http.Client`.
  Do not rely on them for production security decisions.
  DoT query handlers receive decoded messages, not the original signed
  bytes. They do not authenticate TSIG. A query handler cannot infer
  client identity from the negotiated ALPN protocol. Plain DNS
  (the `dns` and `dns.net` tiers) is unauthenticated; use a trusted
  resolver.
- **Encrypted zone transfers.** Use the dedicated transfer entrypoint,
  not a regular DoT query handler. This server implements the peer-IP
  ACL plus TSIG option in [RFC 9103 section 7.5](https://www.rfc-editor.org/rfc/rfc9103.html#section-7.5).
  Check the peer IP before passing the raw socket to the library.
  Supply an identity-bound TSIG provider and authorize the verified key
  for the requested zone. A bare shared HMAC secret does not enforce a
  key name. The transfer client authenticates the server, not the
  client's right to read a zone. Configure all transfer peers to use
  TLS for both AXFR and IXFR; do not retry over cleartext.
- **DANE.** TLSA and SMIMEA helpers compare certificate association
  bytes only. They do not authenticate the DNS record, enforce the
  usage field, or check a certificate's name, time or trust chain.
  Those checks belong to the caller's validation policy.
- **Private records.** A registered codec is trusted application code.
  The registry bounds inputs and checks outputs, but it cannot limit
  allocation or computation inside a callback. Keep callbacks bounded
  and return errors on malformed data.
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
