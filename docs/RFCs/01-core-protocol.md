# 01 — Core Protocol (Messages, Names, EDNS, Transport Framing)

Normative base: **RFC 1034** (concepts) and **RFC 1035** (implementation), both Internet Standard
(STD 13), as updated by **RFC 1123 §6.1**, **RFC 2181**, **RFC 2308**, **RFC 3597**, **RFC 4343**,
**RFC 6891**, **RFC 9499** (terminology, BCP 219), and newer clarifications cited below.

---

## 1.1 Message format (RFC 1035 §4.1)

**Header (12 octets):** ID (16) · QR · OPCODE (4) · AA · TC · RD · RA · Z · AD · CD · RCODE (4) ·
QDCOUNT · ANCOUNT · NSCOUNT · ARCOUNT (16 each).

Requirements:
- **MUST** parse/serialize all header bits. The `Z` bit must be zero on send; treat nonzero as
  ignorable on receive (do not FORMERR; some implementations set it).
- **AD bit** (RFC 4033/4035, clarified RFC 6840 §5.7–5.8): a validating resolver SHOULD set AD only
  when the response data was validated **and** the query had either the DO bit or the AD bit set.
  Setting AD in a *query* signals "I understand AD" (RFC 6840 §5.7).
- **CD bit** (RFC 4035 §3.2.2, amended RFC 6840 §5.9): a validating resolver SHOULD set CD on every
  upstream query; when answering a CD=1 query it SHOULD return data even if validation failed.
  Cache both states; see 04-dnssec.md §4.10.
- **QDCOUNT:** exactly one question is allowed in OPCODE=0 QUERY messages (RFC 9619 updates
  RFC 1035). Receiving QDCOUNT > 1 for QUERY: handle per RFC 9619 — pick the first / FORMERR per
  implementation, but never process multiple questions; sending more than one is a protocol error.
- Section counts must agree with actual RRs; be liberal (parse trailing garbage where tolerable)
  but never send inconsistent counts.
- Response must echo the question section, preserving QNAME **case** (RFC 1035 §4.1.2; RFC 4343).
- A response with a mismatched ID, or QNAME/QTYPE/QCLASS not matching an outstanding query, MUST be
  discarded silently (no error response) — this is the anti-spoofing filter.

**Question section:** QNAME, QTYPE (16), QCLASS (16). QTYPE may be a meta-type (AXFR, IXFR, `*`
ANY, MAILB, MAILA — see 02-rr-types.md §2.13).

**RR format (RFC 1035 §3.2.1 / §4.1.3):** NAME · TYPE · CLASS · TTL (32) · RDLENGTH (16) · RDATA.
- TTL: unsigned 31-bit value, 0..2^31−1 seconds (RFC 2181 §8). Cap and clamp on parse; TTL 0 means
  "do not cache".
- All RRs in an RRset (same NAME+TYPE+CLASS) should share one TTL; differing TTLs within an RRset are
  a protocol error — RFC 2181 §5.2 says treat the RRset with the lowest TTL (and implementations
  commonly reject/flag it at zone load).
- TYPE 41 (OPT) is a pseudo-RR allowed only in the additional section, at most once (RFC 6891).

## 1.2 Domain names on the wire (RFC 1035 §4.1.4; RFC 4343)

- Label = length octet (1–63) + bytes; terminated by a zero-length root label; alternative form:
  two high bits `11` = compression pointer (lower 14 bits = message offset).
- Whole name (expanded) ≤ 255 octets including length octets and root label; each label ≤ 63 octets.
- Presentation form: dot-separated, trailing dot = fully qualified, `\.` `\\` `\DDD` escapes;
  a name without trailing dot is relative (zone files) — APIs must distinguish FQDN vs relative.

**Case (RFC 4343):**
- Names compare ASCII-case-insensitively; comparisons use *lowercased* octets for ASCII letters only.
- Preserve the case of QNAME in responses; cache keys are case-insensitive; store the case of the
  first response received.
- Non-ASCII bytes in labels (not valid in IDNA A-labels) still compare as raw octets.
- Optional hardening: 0x20 randomization (query with mixed case, drop responses whose case doesn't
  match) — widely used; not an RFC (documented in draft-vixie-dnsext-dns0x20). If implemented,
  discard non-matching responses and retry (possibly without 0x20), since some servers lowercase
  the QNAME — do not treat a case mismatch as a spoof on the very first retry.

## 1.3 Compression (RFC 1035 §4.1.4; RFC 3597 §4; RFC 9460)

Parsing requirements (security-critical — see RFC 9267 for the CVE history):
- Compression pointer MUST point *backwards* (strictly decreasing offset chain); enforce loop
  detection (offset must be less than the current position; bound total expansion to 255 octets).
  Violations → FORMERR/ignore, never crash, never hang.
- Pointer offset is limited to 14 bits (0–16383); messages longer than 16 KiB can only occur on
  TCP, where pointer offsets past 16383 are unreachable — do not attempt to encode them.

Emission requirements:
- When emitting, you MAY compress owner names and RDATA names **only** for types whose RDATA name
  positions are defined as compressible (RFC 1035 §4.1.4 and per-type specs: NS, CNAME, SOA, MB,
  MG, MR, PTR, MX, MINFO, and the question/answer owner positions).
- **MUST NOT compress** RDATA of: unknown types (RFC 3597 §4 — all unknown types' RDATA is opaque
  and may not be compressed), SVCB/HTTPS (RFC 9460 — TargetName must be uncompressed), and DNSSEC
  records (RRSIG/NSEC/etc. — canonical form forbids it; validators will fail).
- On AXFR responses, compression must be case-preserving ("a" ≠ "A" for compression matching) —
  RFC 5936 §3.4 (see 05-zones-and-operations.md §5.2).

## 1.4 Opcodes (IANA registry; RFC 6895)

| Code | Name | Status / RFC |
|---|---|---|
| 0 | QUERY | RFC 1035 |
| 1 | IQUERY | **Historic** (RFC 3425) — parse-only, never emit |
| 2 | STATUS | RFC 1035 — rarely used |
| 3 | Unassigned | — |
| 4 | NOTIFY | RFC 1996 |
| 5 | UPDATE | RFC 2136 |
| 6 | DSO (DNS Stateful Operations) | RFC 8490 |

Unknown opcode on receive → NOTIMP. (P0 for QUERY/NOTIFY/UPDATE; P2 for DSO.)

## 1.5 RCODEs (IANA registry; RFC 1035/2136/6891/8945/8490/2930/7873)

| Code | Mnemonic | Meaning | Source |
|---|---|---|---|
| 0 | NOERROR | (empty non-terminals return NOERROR + no data) | 1035 |
| 1 | FORMERR | | 1035 |
| 2 | SERVFAIL | | 1035 |
| 3 | NXDOMAIN | name error | 1035 |
| 4 | NOTIMP | | 1035 |
| 5 | REFUSED | policy (e.g. ACL) | 1035 |
| 6 | YXDOMAIN | name exists when it should not | 2136/6672 |
| 7 | YXRRSET | RRset exists when it should not | 2136 |
| 8 | NXRRSET | RRset that should exist does not | 2136 |
| 9 | NOTAUTH | not authoritative for zone (or, for TSIG: not authorized) | 2136/8945 |
| 10 | NOTZONE | name not in zone | 2136 |
| 11 | DSOTYPENI | DSO-TYPE not implemented | 8490 |
| 16 | BADVERS | bad EDNS version (in extended RCODE) | 6891 |
| 16 | BADSIG | TSIG failure (same code as BADVERS, context = TSIG) | 8945 |
| 17 | BADKEY | TSIG key not recognized | 8945 |
| 18 | BADTIME | TSIG out of time window | 8945 |
| 19 | BADMODE | TKEY bad mode | 2930 |
| 20 | BADNAME | TKEY duplicate key name | 2930 |
| 21 | BADALG | TKEY algorithm not supported | 2930 |
| 22 | BADTRUNC | TSIG bad truncation | 8945 |
| 23 | BADCOOKIE | bad/missing server cookie | 7873 |

The extended RCODE (8 high bits in OPT TTL field) combines with the header RCODE (4 bits). Extended
DNS Error (EDE, RFC 8914) carries richer reason codes — see 03-transports-privacy.md §3.10 and
04-dnssec.md §4.12.

## 1.6 EDNS(0) (RFC 6891 — Internet Standard; obsoletes RFC 2671; moved binary labels RFC 2673 to
Historic)

- OPT pseudo-RR: NAME = root, TYPE = 41, CLASS = requestor's UDP payload size, TTL = extended-rcode
  (8 bits) | version (8) | DO + Z (16, DO is the top bit), RDATA = options.
- At most one OPT, only in the additional section. OPT elsewhere/multiple → treat as malformed
  (FORMERR).
- Version negotiation: if the responder supports a *lower* version than requested, respond with
  RCODE BADVERS and OPT version = its own. Unknown version on receive → BADVERS.
- Payload size: values < 512 MUST be treated as 512. Responder MUST NOT send a UDP response larger
  than the requestor's advertised size (minus nothing; keep under it). The practical modern
  recommendation: advertise **1232** (fits typical IPv6 path MTU; DNS Flag Day position). Avoid
  IP fragmentation — RFC 9715 gives techniques (P0: don't fragment; set TC and let the client
  retry over TCP).
- DO bit set → include DNSSEC records (RRSIG/NSEC/NSEC3) in answers.
- **Unknown EDNS options MUST be ignored**, not rejected (RFC 6891 §6.1.1). Unknown EDNS option
  *values* MUST be ignored when the option code is known but value unrecognized.
- No OPT in a response means EDNS0-unaware — clients must retry without EDNS (rare today; RFC 6891
  §7).

**Full EDNS option registry:** see 03-transports-privacy.md §3.

## 1.7 UDP and TCP framing (RFC 1035; RFC 7766/9210; RFC 9715)

UDP:
- Port 53. Without EDNS, max message 512 octets; server must set TC=1 and (best practice) send a
  partial/empty answer when it does not fit. With EDNS, use the negotiated payload.
- TC=1 in a response → the client MUST retry the same query over TCP (or larger EDNS buffer).
  Note: per the DNS Flag Day consensus, a server MUST respond to EDNS queries; silently dropping
  EDNS queries (or TC'ing everything) is broken behavior.
- Query ID must be uniformly random; source port randomization (RFC 5452). Never reuse ID+port+QNAME
  simultaneously for parallel identical queries (RFC 9520 §2.2 rationale; RFC 4697).

TCP (RFC 9210 — BCP, operational requirements; RFC 7766 — implementation requirements; RFC 1035):
- 2-octet length prefix precedes each message; max message 65 535 octets.
- Clients MUST support multiple outstanding queries per connection; servers SHOULD answer in any
  order (out-of-order is permitted; clients MUST match by ID+question).
- Support EDNS TCP keepalive (RFC 7828) to manage idle timeouts; otherwise implement reasonable
  idle timeouts and connection reuse.
- A truncated UDP response and the same query over TCP must be treated as one logical query
  (cache states merge).
- After an EDNS payload negotiation, never assume TCP carries > 65535-byte messages — AXFR splits
  into multiple messages instead.
- Interleaving/pipelining: don't head-of-line block; per-message ordering is not guaranteed.
- On TLS transports (DoT/DoQ), the same framing and ID-matching rules apply (see 03-transports-privacy.md).

**Truncation policy (authoritative/forwarder side):** never emit a partial RRset or a partial EDNS
option; if an RRset + its RRSIGs don't fit, drop the whole RRset and set TC (DNSSEC-relevant per
RFC 4035 §3.1.4 — a TC response signals "retry over TCP"). Including some RRs of an RRset without
its RRSIG while setting TC=0 is a conformance failure.

## 1.8 Limits and robustness

- Max labels/name: 63/255 octets (wire). Presentation name: up to 253 ASCII chars + root dot.
- Messages: 512 (UDP, no EDNS) / 65535 (TCP) octets.
- RDLENGTH up to 65535; RDATA content must be validated per type (e.g. A = exactly 4 octets).
- Malformed input → FORMERR or drop, never crash. Resource: RFC 9267 (anti-patterns causing DoS/RCE
  in real libraries: unbounded decompression, length-trust without validation, integer overflow).
- Property/fuzz tests: random byte flips of valid messages must never panic.

## 1.9 Classes and CHAOS (RFC 1035 §3.2.4; RFC 4892; IANA registry)

- Classes: IN (1), CH (3, Chaos), HS (4, Hesiod); QCLASS NONE (254) used by UPDATE deletes;
  QCLASS `*` (255) matches all classes.
- CHAOS TXT `version.bind.` / `hostname.bind.` / `id.server.` (RFC 4892) — recommended to implement
  for authoritative servers (returns software/version info; deliberately configurable).

## 1.10 DSO — DNS Stateful Operations (RFC 8490) — P2

Opcode 6, long-lived TLS connections. TLV-based: DSO type code (16) + length (32) + value. Session
TLVs: KeepAlive (0x0001), RetryDelay (0x0002), EncryptionPadding (0x0003). Non-session (unidirectional
or bidirectional) TLVs, e.g. DNS Push SUBSCRIBE (0x0040)/PUSH (0x0041)/UNSUBSCRIBE (0x0042)/RECONFIRM
(0x0043) per RFC 8765. RCODE 11 (DSOTYPENI) when an unidirectional TLV is unknown. Full rules are
strict (half-closed states, unidirectional retries) — only implement if the library targets DoT
servers with DSO (e.g. push).

## 1.11 Zone files (master files) — RFC 1035 §5, with the de-facto superset

A practical parser/serializer MUST handle (all of this is de-facto interoperable content, not all of
it in an RFC):

- Directives: `$ORIGIN <name>`, `$INCLUDE <file> [origin]`, `$TTL <time>` (defined in RFC 2308 §4 —
  default TTL for subsequent records), and BIND's `$GENERATE` (non-RFC but common).
- TTL inheritance: explicit per-record TTL > last stated TTL > `$TTL` (RFC 2308 §4.1) > SOA MINIMUM
  (only as last resort / pre-$TTL compat).
- `@` = current origin; blank owner = previous owner; parentheses for line continuation; `;` comments;
  quoted strings (inside TXT/HINFO/etc.) preserving spaces and escapes; `\DDD` decimal escapes and
  `\X` escapes; tabs/spaces separate fields; owner names are relative unless dotted.
- TTLs accept BIND-style units (`3600`, `1h`, `2d`, `1w`); RFC 1035 specifies seconds only — accept
  both, emit seconds (or configurable).
- Unknown RRs in generic `\# <len> <hex...>` form (RFC 3597 §5).
- SOA record text form: `mname rname serial refresh retry expire minimum` — the `rname` has its
  first `.` escaped (e.g. `hostmaster\.name.example.`).
- Escaping subtleties: `.` inside labels must be escaped in presentation output; a label can end
  with a dot-lookalike byte; `\DDD` can encode `.`/`\`; a trailing unpresentable byte must be
  emitted as `\DDD`.

**Serializer requirements:** emit valid master files for arbitrary RRs (including unknown types via
`\#`), canonical presentation order (owner, ttl, class, type, rdata — accept any order on parse;
class is optional and commonly placed anywhere among the first fields).

## 1.12 Terminology (RFC 9499, BCP 219 — obsoletes 8499/7719)

Use the RFC 9499 vocabulary in code/docs (authoritative/recursive/forwarding/redirector, primary
vs secondary, zone vs domain, resolver vs stub). Recommended reading for the agent to avoid
misclassifying features.

## 1.13 JSON representation (RFC 8427) — P2

A JSON encoding of DNS messages for tooling/APIs. Optional; useful for debug output and
machine-readable logging.

## 1.14 Multiple QTYPEs (RFC 10029) — P2 (new, 2025)

A client can request additional QTYPEs alongside the primary question using EDNS options
`MQTYPE-Query` (20) and `MQTYPE-Response` (21). Adopt only if targeting cutting-edge behavior;
a conformance library should at least ignore these options.

---

## Acceptance tests (core)

1. Round-trip byte-identical: sample messages covering every header bit, all sections, compressed
   and uncompressed names, every registered RR type.
2. Compression: parse a message with a legal pointer chain; reject loops/forward pointers/overlong
   expansions with an error (not a crash). Fuzz ≥ 10⁶ mutated messages without panic.
3. Case: cache lookup is case-insensitive; a response preserves the query's QNAME case.
4. EDNS: version 1 query → BADVERS + version 0 OPT; unknown option ignored; OPT in the answer
   section → FORMERR.
5. QDCOUNT=2 → handled per RFC 9619 (never processed as two questions).
6. TC=1 → client retries over TCP; server never emits partial RRsets with TC=0.
7. Zone files: parse → emit → re-parse produces identical RRsets for a corpus including escapes,
   parentheses, directives, generic `\#` records.
