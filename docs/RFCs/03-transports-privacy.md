# 03 — Transports, EDNS Options, and Privacy

Base references: RFC 6891 (EDNS0), RFC 9210 (TCP operations, BCP 217 update), RFC 7766 (TCP
implementation), RFC 9715 (IP fragmentation avoidance), RFC 7858 (DoT), RFC 8310 (DoT/DTLS
profiles), RFC 8484 (DoH), RFC 9250 (DoQ), RFC 9230 (ODoH), RFC 9953 (DoC), RFC 9076 (privacy
considerations), RFC 8932 (privacy operator recommendations).

---

## 3.1 EDNS(0) option registry (IANA, Jan 2027) — complete list

| Code | Name | Status | RFC | Notes |
|---|---|---|---|---|
| 0 | Reserved | — | 6891 | |
| 1 | LLQ | Optional | 8764 | Apple legacy; parse/ignore unless implementing LLQ |
| 2 | Update Lease | Standard | 9664 | lease lifetime for DDNS records |
| 3 | NSID | Standard | 5001 | opaque server identifier; echo in response |
| 4 | Reserved | — | — | (old owner-option draft) |
| 5/6/7 | DAU / DHU / N3U | Standard | 6975 | understood algorithm lists (DNSSEC/TSIG/NSEC3) |
| 8 | edns-client-subnet (ECS) | Optional | 7871 | see §3.6 |
| 9 | EDNS EXPIRE | Optional | 7314 | secondary learns zone expiry |
| 10 | COOKIE | Standard | 7873 | see §3.8 (construction: RFC 9018) |
| 11 | edns-tcp-keepalive | Standard | 7828 | idle timeout signaling |
| 12 | Padding | Standard | 7830 | policy: RFC 8467 (block-aligned to 468) |
| 13 | CHAIN | Standard | 7901 | include chain upstream (experimental-ish; P2) |
| 14 | edns-key-tag | Optional | 8145 | trust-anchor knowledge signaling |
| 15 | Extended DNS Error (EDE) | Standard | 8914 | see §3.10 |
| 16/17 | Client-Tag / Server-Tag | 🧪 | draft | ignore |
| 18 | Report-Channel | Standard | 9567 | DNS error reporting (see 05 §9.4) |
| 19 | ZONEVERSION | Standard | 9660 | zone version echo (SOA serial) |
| 20/21 | MQTYPE-Query / Response | Optional | 10029 | multiple QTYPEs (see 01 §1.14) |
| 22-25 | FILTERING-* / EDE language | 🧪 | drafts | ignore |
| 26 | Structured DNS Error | Standard | (in publication) | watch registry |
| 20292 | Umbrella Ident | Optional (Cisco) | — | ignore unless used |
| 26946 | DeviceID | Optional (Cisco) | — | ignore unless used |
| 65001-65534 | Local/Experimental | — | 6891 | |
| 65535 | Reserved | — | 6891 | |

**Unknown options MUST be ignored** (RFC 6891 §6.1.1); never FORMERR on unknown option codes.

## 3.2 UDP behavior (RFC 1035; RFC 6891; RFC 9715)

- Advertise EDNS payload 1232 (or configurable); never advertise > what you can receive.
- Avoid IP fragmentation: don't set don't-fragment-less payloads that exceed path MTU; if the
  response doesn't fit, set TC and let the client use TCP (RFC 9715 techniques).
- Respond to EDNS queries even if you don't support all options; dropping EDNS queries is broken
  (DNS Flag Day 2020 position).
- Randomize transaction ID and source port (RFC 5452); enforce query matching (ID + QNAME + QTYPE +
  QCLASS + address/port) before accepting a response.

## 3.3 TCP behavior (RFC 9210 — operational BCP; RFC 7766 — implementation)

Client (query) side:
- MUST support pipelining (multiple outstanding queries on one connection).
- MUST match responses to queries by ID + question (responses may arrive out of order).
- SHOULD reuse connections; SHOULD implement edns-tcp-keepalive (RFC 7828) to signal idle timeouts
  (option value: 16-bit timeout in 100ms units; keepalive in queries has empty value, in responses
  carries the timeout).
- Idle timeout defaults if no keepalive: ~10s idle; close cleanly.

Server (response) side:
- MUST accept multiple outstanding queries; SHOULD answer in any order (MAY answer in order).
- MUST NOT close on request bursts beyond capacity; use RCODE/backpressure sensibly.
- SHOULD support edns-tcp-keepalive.

## 3.4 DNS over TLS — DoT (RFC 7858; profiles RFC 8310) — P1

- Port 853. TCP framing (2-byte length) inside TLS. Use TLS 1.3+ (RFC 8310 recommends).
- SNI: the client SHOULD send the resolver's name; server presents a certificate for it.
- **Strict profile (RFC 8310):** certificate validated against a name the client was configured
  with — authenticated resolver identity.
- **Opportunistic profile:** best-effort encryption, unauthenticated (upgrade-in-place); client
  SHOULD attempt Strict when possible.
- Session resumption SHOULD be supported to reduce latency.
- Pooling/reuse as in TCP §3.3; DSO (RFC 8490) is designed to run over DoT.

## 3.5 DNS over HTTPS — DoH (RFC 8484) — P1

- HTTP/2 minimum (HTTP/3 fine); media type `application/dns-message` for the raw DNS wire message.
- GET: URI Template variable `dns` = base64url (no padding) of the query. POST: body = the query,
  `Content-Type: application/dns-message`. Servers MUST support both GET and POST (RFC 8484 §4.1).
- Client SHOULD send `Accept: application/dns-message`; must accept it regardless.
- HTTP status 2xx = DNS message present in body (errors inside the DNS RCODE); 4xx/5xx = transport
  failure. `Cache-Control` handling: server sets `max-age` ≤ DNS TTL; clients using HTTP caches
  must respect freshness.
- Use a fresh DNS message ID (0 is acceptable; IDs are not security-relevant over DoH) — but if the
  ID is included in the media type it SHOULD be 0 for cache friendliness (RFC 8484 §4.1).
- URI Templates are server-specific (`https://example/dns-query{?dns}`); discovery via
  configuration, DDR (§3.7), or the SVCB `dohpath` key (RFC 9461).
- Don't forget: DoH servers/proxies still need correct DNS semantics (EDE, DNSSEC records, ECS
  handling per policy).

## 3.6 EDNS Client Subnet — ECS (RFC 7871, Informational) — P2

- Option wire: FAMILY (u16: 1 IPv4, 2 IPv6) + SOURCE PREFIX-LENGTH (u8) + SCOPE PREFIX-LENGTH (u8,
  0 in queries) + ADDRESS (truncated to ceil(source/8) octets, padded with zeros).
- Resolver behavior: forwarder includes client subnet with a prefix length ≤ /24 (v4) or /56 (v6)
  per policy; caches per (scope, qname, qtype, class); authoritative answers carry the SCOPE the
  response applies to.
- Privacy: send scope-0 in queries when possible ("no ECS" is also valid); see RFC 9076 §. ECS is
  not recommended by default; implement behind explicit policy.

## 3.7 Discovery of encrypted resolvers — P2

- **DDR — Discovery of Designated Resolvers (RFC 9462):** a client using a network resolver
  discovers its encrypted endpoints by querying `_dns.resolver.arpa` (TXT shows name; HTTPS/SVCB RR
  under the resolver's name gives endpoints; AD bit set on the response authenticates the
  resolver's own records). Resolver side: publish the records; set AD.
- **DDoD — DHCP/RA options (RFC 9463):** DHCP(v4/v6) option and IPv6 RA option carrying DoT/DoH/DoQ
  templates. IKEv2 variant: RFC 9464.
- **SVCB mapping for DNS servers (RFC 9461):** resolvers publish SVCB records with `alpn`
  (`dot`, `doq`, `h2`, `h3`), `port`, and `dohpath` (URI template for DoH, e.g. `/dns-query{?dns}`).
- **ECH bootstrap (RFC 9848):** `ech` SvcParam carries the ECHConfigList for TLS ECH.

## 3.8 DNS Cookies (RFC 7873; interoperable construction RFC 9018) — P1

- Option wire: CLIENT-COOKIE (exactly 8 octets) + optional SERVER-COOKIE (8–32 octets).
- Client: generate a stable (per-server) 8-byte cookie; on BADCOOKIE (RCODE 23) retry with the
  returned server cookie.
- Server (RFC 9018): a query with a *valid* client cookie and **no** server cookie → respond
  normally (NOERROR) and include a fresh server cookie; a query with a valid client cookie but an
  **unknown/invalid** server cookie → respond with RCODE **BADCOOKIE (23)** and a fresh server
  cookie (the client must retry). Servers MAY rate-limit clients without valid cookies.
- Interoperable server-cookie construction (RFC 9018): `Hash( ClientCookie | ServerSecret |
  ClientIP )` truncated to ≥ 8 bytes, e.g. AEAD/SipHash-style constructs per RFC 9018 §; versions
  (leading 2 bytes) registered in the IANA "DNS Server Cookie Methods" registry.
- Cookies are for DoS protection, not authentication.

## 3.9 Padding & keepalive (RFC 7830, RFC 8467, RFC 7828)

- Padding option: any octets; policy for clients (RFC 8467): pad queries to block-aligned sizes
  (e.g. 468/1280) to hide query sizes; servers SHOULD pad responses only if the query was padded
  (policy choice).
- edns-tcp-keepalive (RFC 7828): see §3.3; timeouts in 100ms units, ≤ 65535×100ms.

## 3.10 Extended DNS Error — EDE (RFC 8914) — P1

- Option code 15: INFO-CODE (u16) + extra text. Sent in responses to explain failures beyond RCODE.
- Registered codes: 0–24 (RFC 8914), 25 (private), 26 Too Early (RFC 9250 DoQ 0-RTT rejection),
  27 Unsupported NSEC3 Iterations (RFC 9276), 28–29 (private/draft), 30 Invalid Query Type
  (RFC 9824 NXNAME), 31–33 drafts, 34 New Delegation Only (draft-ietf-deleg), 35 Blocked by
  Upstream (structured DNS error, in publication), 49152–65535 private.
- Implement: emit (resolver side: validation failures, filtering, stale data) and parse/expose
  (client side). See 04 §4.12 for DNSSEC-specific codes.

## 3.11 DNS over QUIC — DoQ (RFC 9250) — P2

- ALPN `doq`; one QUIC stream per query/response; use NEW_TOKEN/ADDRESS_VALIDATION per RFC 9000;
  DoQ error codes registered by IANA (DOQ_NO_ERROR, DOQ_INTERNAL_ERROR, DOQ_PROTOCOL_ERROR,
  DOQ_REQUEST_CANCELLED, DOQ_EXCESSIVE_LOAD, DOQ_UNSPECIFIED_ERROR, DOQ_ERROR_RESERVED).
- 0-RTT: server MAY reject with EDE 26 "Too Early" if replay risk. No pipelining limit; keepalive
  via QUIC idle timeout, not edns-tcp-keepalive (RFC 9250 §7: keepalive option MUST NOT be used
  over DoQ).
- RFC 9250 also covers zone transfer and recursive-to-authoritative use.

## 3.12 Oblivious DNS over HTTPS — ODoH (RFC 9230, Experimental) — P2

Client → oblivious proxy (HTTP relay) → oblivious target (actual resolver). Query and response are
encrypted end-to-end with the target's public key using HPKE (RFC 9180); the proxy sees only the
target name. Discovery of oblivious services via SVCB `ohttp` parameter (RFC 9540). Implement only
if privacy-proxy scenarios are in scope.

## 3.13 DNS over CoAP — DoC (RFC 9953) — P2

OPCODE-0 DNS messages over CoAP (RFC 7252) with OSCORE/(D)TLS; `docpath` SvcParamKey discovery.
IoT-focused; optional.

## 3.14 XFR over TLS — XoT (RFC 9103) — P2

AXFR/IXFR over TLS (port 853 with ALPN `xot` or dedicated ports); also updates connection-count
guidance for XFR (multiple concurrent connections discouraged; one connection per zone transfer,
pipelined). Confidentiality for zone transfers; TSIG still applies for authentication.

## 3.15 Opportunistic encrypted recursive-to-authoritative (RFC 9539, Experimental) — P2

Servers advertise DoT/DoQ on the authoritative side (SVCB records, port 853/DoQ ALPN) and resolvers
upgrade opportunistically. For library support: able to attempt TLS to authoritative servers and
fall back cleanly. Related: DTLS proposal RFC 8094 (Experimental, largely unused).

## 3.16 Proxy mode (RFC 5625, BCP) — P2

A "DNS proxy" (forwarder that does not fully implement a recursive resolver) has specific
requirements: forward RD=1 queries; don't cache unless implementing full resolver semantics;
respond correctly on upstream SERVFAIL/timeout; preserve EDNS and OPT handling. If the library has
a proxy mode, follow RFC 5625.

## 3.17 Privacy (RFC 9076 — obsoletes RFC 7626; RFC 8932)

- Threat model: passive observers, shared caches, data minimization.
- Practical mitigations to support: QNAME minimization (RFC 9156, see 05 §7.6), padding, cookies,
  encrypted transports, ECS minimization (scope 0 / disabled), no logging guidance for operators
  (RFC 8932).
- A library can't enforce operator policy but should expose the knobs.

---

## Acceptance tests (transport)

1. DoT: connect to a public resolver (e.g. 1.1.1.1:853 / 8.8.8.8:853) — strict profile with
   configured name; pipelined queries over one connection; keepalive honored.
2. DoH: query via GET (cacheable) and POST; check `?dns=` base64url without padding; RCODEs
   surfaced from the DNS message, HTTP errors surfaced as transport errors.
3. DoQ: stream-per-query; server rejecting 0-RTT yields EDE 26 handling.
4. Cookies: BADCOOKIE → retry with server cookie; construction per RFC 9018 interoperates with
   BIND/Unbound/Knot.
5. Padding: block-aligned padding policy applied to queries over encrypted transports only.
6. EDE: parse and expose codes; emit for DNSSEC-bogus and filtered cases.
7. TCP: 1000-query pipeline with out-of-order responses; connection reuse across queries;
   graceful idle close via keepalive.
