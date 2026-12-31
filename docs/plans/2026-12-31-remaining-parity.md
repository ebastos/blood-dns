# Remaining miekg/dns parity after blood-dns 0.4.1

Baseline: 55f3a8d, Blood 0.0.28, miekg/dns v1.1.57. TestApiMap
reported 1,064 of 1,182 exports mapped, 101 not ported, 9 blocked and
8 not applicable. These count names, not behavior: signing is mapped
even though only Ed25519 can sign. Keep the oracle pinned while closing
gaps. Use git history for delivery status and docs/API.md for current
contracts; this is the implementation order, not a claim of support.

## Wire APIs first

Each item is independently releasable. Reuse pkg/dns/wire internals,
not a synthetic message or a second codec. Offsets are byte positions
in the original packet; never slice away compression targets.

1. W1: expose unpack_domain_name(packet, offset) returning the absolute
   presentation name and next offset. Check bounds before arithmetic.
   Test root, escaped labels, nonzero starts, trailing data, pointers
   (resume after the first pointer), truncation, loops and extreme offsets.
2. W2: expose PackDomainName. Specify destination, offset, compression
   state and failure semantics before coding. Compare bytes and next
   offsets for root, escapes, repeated suffixes and length boundaries.
   Document any uncompressed-only subset rather than claiming full parity.
3. W3: UnpackRR, then UnpackRRWithHeader separately. Preserve packet
   offsets, bound RDATA by RDLENGTH and check unknown types, compressed
   owners, empty UPDATE records and truncation against Go.
4. W4: PackRR, then Len(rr) separately. Check emitted bytes and offset,
   overflow and compression; compare uncompressed size to the encoder.
5. W5: IsMsg, RR_Header.String and RFC3597.ToRFC3597, one change each.
   Pin header-only vs full validation and exact text or generic octets.

## Convenience APIs

These can land independently of W2-W5. Start with OPT version and Z
accessors (preserve adjacent bits), then StringToTime (calendar and
rollover cases, distinct from the zone parser's numeric fallback).
Add size and reserved-type constants, named EDE numeric constants, CERT, LOC and ZONEMD
constants, and certificate, algorithm and hash lookups by family. Reuse
existing tables; test numeric values, unknowns and case semantics. Do
not assign SHA512 to DS digest 5 just to match an obsolete constant.

## Capability and dependency checks

Initial inventory (package.lock, Blood v0.0.28, c3b7430d):
pkg/dot/dot_tests.blood already exercises tls.Tls.open_server and
tls.io.Handshake.server_manual for one request per connection. This
is a fixture, not a public server. tls.Cert.parse exposes the original
SubjectPublicKeyInfo via Cert.spki. Keep parsing in a TLS-aware adapter;
do not import tls into pkg/dns. The locked tls package also exports
ecdsa_p256_sign and ecdsa_p384_sign, but availability alone does not
establish suitability for DNSSEC or resolve the dependency boundary.

- TLS: first inventory the locked tls/tls.io server handshake, identity,
  certificate access, deadlines and shutdown APIs. Correct obsolete DoT
  client notes separately. If supported, put a listener adapter in
  dns.dot, not dns.net. Test Go/Blood loopback, handshake failure,
  multiple queries, timeouts and shutdown. Add connection state only
  where available. Follow with AXFR then IXFR over TLS, checking TSIG
  chaining, stream bounds and no plaintext fallback.
- DANE: split TLSAName and SMIMEAName from certificate operations. Test
  case preservation and relative domains: TLSAName requires an FQDN,
  SMIMEAName preserves the domain verbatim. Start with numeric ports;
  consider named services separately since Go uses net.LookupPort.
  Check for exact certificate and public-key
  DER access before CertificateToDANE, then TLSA and SMIMEA association
  creation and verification. Compare selectors, matching types and
  mismatches with fixed certificates. Do not imply chain validation.
- Extensibility: design an opt-in caller-owned private RR registry with
  bounded codecs, duplicate-code policy and Unknown fallback. Test two
  registries in isolation, wire round trips and zone text separately.
  Defer raw server I/O decorators and UDP sessions unless a concrete
  use case cannot be served by handler wrapping.
- Signing: keep UnsupportedSigning until vetted constant-time primitives
  exist. Recheck std before starting. For each of ECDSA and RSA, land
  key generation, BIND I/O, RRSIG and SIG(0) separately. Require secret
  cleanup, invalid-key tests and cross-verification in both directions.
  Do not implement private operations with general-purpose bigint.

Record missing primitives and the version checked before deferring a
blocked item. Do not widen package caps, add external runtime dependencies
or relax the unaudited TLS/crypto warnings to unblock work.

### Signing decision (2026-12-31)

Keep the existing typed refusal for RSA and ECDSA private operations.
Blood 0.0.28 (#43475fb3) exposes Ed25519 but no corresponding RSA or
ECDSA generation and signing API in std.crypto. The locked tls package
(c3b7430d) provides deterministic P-256 and P-384 signing in DER, not
the DNSSEC fixed-width format. It is explicitly unaudited and is not
a dependency of the pure tier. Its RSA-PSS signer is not the PKCS#1
v1.5 signer needed here. A PEM reader is not BIND key support.

Reopen per algorithm when a vetted provider can supply key generation,
validated private-key import and signing without exposing key material
to ordinary arithmetic or requiring a network dependency. Require the
same explicit wipe lifecycle as Ed25519. Keep verification independent.

## Upstream audit and exclusions

The [v1.1.75 comparison](2026-12-31-upstream-audit.md) records the
export inventory, behavior changes to test and decision to keep the pin.

Compare a newer tagged upstream release in an isolated Go module. List
added, removed and behavior-changed exports against the pinned module,
triage each, then decide on an oracle bump in a separate change. Never
change the reference in the same commit as a behavior change. Exclude
Go reflection, global mutable handlers, no-op flags, redundant dialer
wrappers, recursive resolution and chain validation from parity goals.

## Per-change gate

Use one contract per commit, including its Blood tests, direct Go oracle
comparison, API text and map row. For malformed inputs require typed
errors and narrow, cause-checked divergence cases. Run focused tests,
then make check; follow docs/TESTING.md for Linux Urubu and extended
fuzz runs. Have a separate reviewer check the diff, resolve findings,
then have the coordinator inspect the final staged patch before commit.
Keep unrelated cleanup and dependency changes separate.
