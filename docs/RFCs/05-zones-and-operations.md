# 05 — Zones, Transfers, Dynamic Update, and Resolver Behavior

Base references: RFC 1034/1035, RFC 1982 (serial arithmetic), RFC 5936 (AXFR), RFC 1995 (IXFR),
RFC 1996 (NOTIFY), RFC 2136 (UPDATE), RFC 2308 (negative caching), RFC 2181 (clarifications),
RFC 9499 (terminology), and the behavioral RFCs cited per section.

---

## 5.1 Zone and SOA semantics

- SOA: MNAME (primary master name — informational), RNAME (admin mailbox, `.`-escaped),
  SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM (u32 seconds each; RFC 1035 §3.3.13).
- **Serial arithmetic is RFC 1982** (32-bit serial space): s1 < s2 iff (s1 < s2 && s2−s1 < 2^31) ||
  (s1 > s2 && s1−s2 > 2^31). Equality → no change. Out-of-window → treat as unknown (zone dump
  required). Use this everywhere serials compare (IXFR, NOTIFY-triggered checks, CSYNC).
- MINIMUM field is the *negative-caching TTL hint* (RFC 2308 §4) — not the default record TTL.
- Delegation model: NS RRset at delegation point (parent side); child apex has its own NS. A zone
  cut exists where NS records (non-apex) appear. Glue = in-bailiwick A/AAAA needed to reach
  delegated NS names (RFC 1034 §4.2.2; glue rules in §6.1 here).
- Empty non-terminals: every node between apex and existing names "exists" (NOERROR/NODATA, not
  NXDOMAIN) — RFC 1034 §4.3.2; clarified by RFC 8020 for the NXDOMAIN cut.
- Zone apex = SOA owner. Exactly one SOA per zone. CNAME prohibited at apex and at any name with
  other data; DNAME prohibited at apex (RFC 6672 §2.4).

## 5.2 AXFR (RFC 5936) — P1

- QTYPE=AXFR over TCP (TLS optional per RFC 9103). OPCODE=0, QR=1, AA normally 1, TC=0,
  QDCOUNT=1 in first message (0 or 1 later).
- Response stream: **first message begins with the zone SOA, last message ends with the same SOA,
  intermediate messages contain no SOA.** Content is an *unordered set* — clients MUST accept any
  ordering/grouping and MUST ignore duplicates. RRs are never split mid-RR across messages.
- **Compression:** AXFR-specific case-preserving compression matching ("a" ≠ "A"); RDATA
  compression per RFC 3597 §4 rules. Compression pointers are offsets relative to the start of a
  message (RFC 1035 §4.1.4), so each message must be self-contained.
- **Occluded names** (below delegations / DNAMEs inserted via UPDATE) MUST be transferred and
  clients MUST be able to parse and represent them (RFC 5936 §3.5).
- Client: read until the terminating SOA; verify stream termination; TSIG per-message chaining
  (RFC 8945 §5.3.1); AXFR with a class of NONE etc. — reject.
- Server: enforce ACLs (REFUSED), support TSIG-signed AXFR.

## 5.3 IXFR (RFC 1995) — P1

- Query: QTYPE=IXFR, with the client's current SOA RR placed **in the authority section**
  (RFC 1995 §2) of the query.
- Response variants:
  1. **Full zone (AXFR-style):** server can't/won't do incremental — client detects AXFR-shaped
     stream (SOA + ... + SOA) and replaces the zone.
  2. **Single SOA:** serial is current — no changes needed.
  3. **Deltas:** SOA(current server serial) then alternating (SOA(delete-from-serial) + RRs
     deleted, SOA(add-to-serial) + RRs added) ending with SOA(server serial). Apply in order,
     checking each intermediate serial is a valid RFC 1982 successor of the previous.
- Fallback logic on client: if server replies FORMERR/NOTIMP → retry as AXFR.
- IXFR over UDP is allowed only if the response fits in one message; otherwise the server sets TC
  or truncates and the client retries over TCP.

## 5.4 NOTIFY (RFC 1996) — P1

- OPCODE=4, QR=0, AA=1, question = zone apex/IN/SOA. Sent by primary to secondaries' NS IPs when a
  zone changes (serial changed).
- Secondary: verify the notify is for a zone it serves (match the IP of the NS), then SOA-query the
  primary (or the notify's source) and IXFR/AXFR if the serial advanced. Respond with an empty
  opcode-4 response (echo ID) — but never start a transfer before checking (avoid spoofed-notify
  amplification).
- NOTIFY forwarding: secondaries may notify further secondaries in upstream/parent NS order
  ("serial forwarder" behavior optional).
- **Generalized DNS Notifications (RFC 9859):** extends NOTIFY to other actions (initial registry:
  CDS/CDNSKEY and CSYNC "Delegation management") with endpoint discovery via the new **DSYNC (66)**
  RR (e.g. `_cdsync.example. DSYNC ...` pointing at parental-agent endpoints). P2 — new (2025);
  implement if parental-agency/automation is in scope. (The "DNS Push" RFC 8765 is *different* —
  see §10.4.)

## 5.5 ZONEMD verification for transfers (RFC 8976) — P2

Secondaries SHOULD verify ZONEMD after AXFR (or skip records if the zone has no ZONEMD). The
digest covers the zone in canonical form; scheme 1 (Simple) = hash over RRs sorted canonically
with the ZONEMD RRset itself included at the end (per RFC 8976 §4.2.2 — follow exactly:
in the Simple scheme the digest is computed with the ZONEMD RRset present with the digest field
zeroed). Reject transfer on mismatch (SERVFAIL-equivalent local error).

## 5.6 Dynamic Update — DDNS (RFC 2136; secure: RFC 3007) — P1

- OPCODE=5. Sections: **Zone** (exactly 1 RR: apex name/IN/SOA), **Prerequisite** (conditions),
  **Update** (changes), **Additional** (glue + TSIG/SIG(0)).
- Prerequisite forms (RFC 2136 §3.2):
  1. RRset exists (value-independent) — NAME+TYPE, CLASS=ANY, RDLENGTH=0
  2. RRset exists (value-dependent) — full RRset match
  3. RRset does not exist — NAME+TYPE, CLASS=NONE
  4. Name is in use — NAME, CLASS=ANY, TYPE=ANY
  5. Name is not in use — NAME, CLASS=NONE, TYPE=ANY
- Update forms (§3.4.2): add RR (full, TTL, RDLENGTH>0); delete RRset (NAME+TYPE, CLASS=ANY);
  delete all RRsets at name (TYPE=ANY, CLASS=ANY); delete single RR (CLASS=NONE with full RDATA).
  Restrictions: SOA/NS-at-apex updates have special rules (§3.4.2.2–4: e.g. cannot delete the last
  NS, SOA serial must advance).
- Processing order: zone check (NOTZONE/NOTAUTH) → prerequisites → updates applied atomically
  (all-or-nothing on error).
- Prerequisite failures map to specific RCODEs (RFC 2136 §3.2): "RRset exists" fails → NXRRSET;
  "RRset does not exist" fails → YXRRSET; "name is in use" fails → NXDOMAIN; "name is not in use"
  fails → YXDOMAIN. Other RCODEs: FORMERR, SERVFAIL, REFUSED (policy), NOTIMP, NOTZONE.
- Server responses echo the zone section; ANCOUNT=NSCOUNT=0, additional may contain TSIG.
- Secure update (RFC 3007): TSIG/SIG(0) required; re-sign affected RRsets + maintain NSEC(3)
  after update (incremental or full-zone re-sign).
- **Update leases (RFC 9664, EDNS option 2):** requester includes a lease lifetime; server
  garbage-collects expired updates. Implement if targeting DDNS-based service registration.
- Interop test against `nsupdate` (bind9).

## 5.7 Iterative resolution algorithm (RFC 1034 §4.3.2; behavioral updates)

A recursive resolver MUST:
1. Start from configured root hints (or a forwarded zone) — prime per RFC 9609.
2. Send queries with RD=0 to authoritative servers; match on referral (NS in authority + optional
   glue in additional, no SOA) → descend; answers end the loop; CNAMEs chase; DNAMEs synthesize
   CNAME and continue.
3. **Lame delegation detection:** server not authoritative for the zone and no useful referral →
   mark NS lame for a period, try the next NS in the NS RRset (shuffled).
4. Track "out-of-zone" answers (REFUSED/NXDOMAIN from a server not authoritative for the bailiwick).
5. Retry strategy: timeout ~1–5s, exponential backoff, parallel queries to multiple NS IPs after
   timeout, cap total resolution time (~10–15s), then SERVFAIL (cached per RFC 9520).
6. **Avoidable-query hygiene (RFC 4697 BCP):** no simultaneous identical queries to the same server;
   don't query the parent zone for child NS records on every hit ("avoidable event" list §3);
   handle AAAA-filtering misbehavior (RFC 4074: servers that reply AAAA with a referral to the
   same zone or wrong-section data — detect and work around, e.g. by retrying over TCP or another
   server); parallel A+AAAA when both needed.
7. QNAME minimization (RFC 9156) — see §7.1.
8. Serve-stale (RFC 8767) — see §7.3.
9. Minimum resolving behavior for stubs (RFC 1123 §6.1.4.3): retry on timeout, use multiple
   servers, support search lists / ndots (non-RFC, OS convention — expose configuration).

## 6. Caching semantics

## 6.1 Referrals, glue, and cache scope

- Cache referrals with their TTLs; child NS RRsets from *child* apex (authoritative answers) cache
  normally; don't cache NS from additional sections beyond the delegation point (RFC 2181 §5.4.1:
  additional-section data is not authoritative unless the AA bit semantics say so — trust levels
  from RFC 2181 §5.4: additional data is rank-lower).
- **Glue requirements (RFC 9471, updates RFC 1034):** authoritative servers MUST include all
  available in-bailiwick glue for in-domain nameservers in referrals; if it doesn't fit → set TC.
  Resolvers MUST NOT consider glue from other zones; glue must be *below the delegation* to be used.
- TTL clamping: cached RRset TTL decreases monotonically; refresh from authoritative data resets it.

## 6.2 Positive caching

- Cache by (QNAME case-insensitive, QTYPE, QCLASS); serve with decremented TTL; never serve expired
  data unless serve-stale mode (§7.5).

## 6.3 Negative caching (RFC 2308; failure caching RFC 9520) — P0

- **Negative answer = SOA in AUTHORITY, no answer data.** NXDOMAIN and NODATA both cached.
- Negative TTL = **min(SOA.MINIMUM field, SOA RR's TTL)** — the authoritative server sets the SOA
  RR's TTL to that min in negative responses; resolvers cache for the SOA RR's TTL (RFC 2308 §§3,5).
- Cache key: NXDOMAIN → (QNAME, QCLASS) — applies to *all* types at that name;
  NODATA → (QNAME, QTYPE, QCLASS).
- Negative responses without an SOA SHOULD NOT be cached (RFC 2308 §5).
- Serve from cache: include SOA with decremented TTL (RFC 2308 §6); AA bit = 0 from cache,
  RA = 1 (RFC 2308 §3: "responses from cache SHOULD have AA=0"? — RFC 2308 §3 says authoritative
  servers include SOA; cached responses: AA clear).
- **NXDOMAIN cut (RFC 8020):** an authenticated NXDOMAIN from a server authoritative for the zone
  implies no name below exists — resolvers SHOULD consider all subqueries below an NXDOMAIN
  unreachable (until the negative TTL lapses).
- **Resolution-failure caching (RFC 9520, updates RFC 2308/4035/4697):** resolvers MUST cache
  resolution failures (all nameservers unresponsive, DNSSEC-bogus) for 1s–5min; MUST limit requery
  of failed zones to ≥ every 30s; extends the no-parent-NS-requery rule to all types and ancestor
  zones.

## 6.4 Wildcards (RFC 4592) — P0 for authoritative & resolver

- `*` only valid as the *leftmost* label; a query for `a.b.example` may be answered by
  `*.example` via "closest encloser" synthesis. Authoritative servers synthesize; the RRSIG labels
  field records that synthesis (RFC 4035 §5.3.2).
- Wildcards do not match: (a) if the exact name exists (empty non-terminals exist!),
  (b) queries for the literal `*` label are NOT wildcard queries, (c) below a closer match.
- "Source of synthesis" = closest encloser prepended with `*`.

## 6.5 CNAME / DNAME handling

- CNAME: server returns CNAME + chased data (for recursive). Client chases to a configured depth;
  loop → SERVFAIL. CNAME + other data → treat as error (RFC 2181 §10.4.1 CNAME rules; RFC 1034
  §3.6.2).
- DNAME (RFC 6672): authoritative synthesizes CNAME per query; resolver may synthesize or chase
  DNAME directly; DNAME applies to *subtree*, must not be at apex; DNAME + other data rules
  (RFC 6672 §3). Cache DNAME + synthesized CNAME separately (synthesized CNAME TTL = DNAME TTL).

## 7. Resolver policy features

## 7.1 QNAME minimization (RFC 9156 — obsoletes RFC 7816) — P1

- Relaxed mode (default recommendation): ask only as many labels as needed; for DS queries the
  parent zone is queried; NXDOMAIN applies to the longer name (§4.1 rules); handle CNAME/DNAME
  mid-path.
- Strict mode: never send the full QNAME until the final authoritative query.
- Implement both modes; relaxed is the safe default (RFC 9156 §5).

## 7.2 Aggressive NSEC (RFC 8198; RFC 9077) — see 04 §4.11.

## 7.3 Serve stale (RFC 8767) — P1 for resolvers

- When all authoritative servers fail for an expired RRset, serve the stale data with TTL 30,
  while refreshing in the background; failure recheck ≥ every 30s (aligns with RFC 9520).
- Configurable stale window (commonly 1–3 days); document divergence risk.

## 7.4 Root hints, priming, local root (RFC 9609; RFC 8806) — P0/P2

- Priming: query `.` NS with EDNS/DO, expect AA, verify against hints; refresh periodically.
- Local root (RFC 8806): option to serve a local copy of the root zone — authoritative answer mode
  for `.`; P2.

## 7.5 ECS-aware caching — see 03 §3.6.

## 7.6 Behavioral correctness (avoid becoming a "misbehaving resolver") — P0

- RFC 2181 (clarifications): reject NS sets pointing to CNAMEs in zone data; don't send multiple
  identical queries; handle TC properly.
- RFC 4697 (BCP): avoidable events list — duplicate queries, root NS re-priming per query,
  parent-NS querying; use negative caching to avoid re-querying NXDOMAIN.
- RFC 1536 (updated by RFC 9210): classic implementation errors — 0x20 in QNAME from case
  conversion bugs, TC handling, retry storms.
- RFC 8906 (BCP): respond to *all* received queries (or silently drop); never respond with a
  referral to a query for a zone you're authoritative for; never return FORMERR for valid EDNS.
- RFC 9267: don't trust lengths/offsets; bound everything.

## 8. Special namespaces and reverse

## 8.1 Special-use domain names

- RFC 6761 (`localhost`, `invalid`, `test`, `example`, ... + IANA registry + RFC 2606 reserved
  names): resolvers should answer/synthesize or NXDOMAIN per the registry guidance; e.g.
  `localhost` → loopback (many resolvers synthesize 127.0.0.1/::1), never forward upstream.
- `.onion` (RFC 7686): NXDOMAIN; never resolved.
- `home.arpa` (RFC 8375): home-network use; don't forward to public DNS.
- `ipv4only.arpa` (RFC 8880): DNS64-related (see §9.2).
- **Locally served zones (RFC 6303, BCP):** reverse zones for RFC 1918 and non-routable space
  (10.in-addr.arpa, 127.in-addr.arpa, 16.172..., 168.192..., 127.in-addr.arpa, 254.169..., etc.)
  are answered locally (empty/NXDOMAIN) rather than leaked upstream; RFC 7793 adds 100.64/10.
- AS112 (RFC 6304/6305): background for the reverse-zone sinkholes (not a library requirement).

## 8.2 Reverse mapping

- IPv4: `in-addr.arpa` labels reversed decimal (RFC 1035); classless delegations via CNAME hack
  (RFC 2317, BCP): `<last-octet>.<prefix>.in-addr.arpa CNAME <last-octet>.<prefix-owner>`.
- IPv6: `ip6.arpa` with 32 reversed nibble labels (RFC 3596 §2.5).

## 8.3 IDNA — internationalized names — P1

- Model: **IDNA2008** (RFC 5890–5895) with **UTS #46** mapping for lookup (registry policies differ
  — RFC 5891/5892/5893 (bidi)/5895 (mapping), Punycode RFC 3492, A-label = `xn--...`).
- API: `to_ascii(domain)` (UTS-46 nontransitional mapping + validation → A-labels), `to_unicode`
  (decode + validate). Enforce: A-label ≤ 63 bytes; full name ≤ 253 chars (A-label form);
  reject labels starting/ending with `-`? (per validity tables), disallowed code points per the
  UTS-46 derived tables (vendored or via a Unicode library); handle `.`-separation (including
  U+3002 ideographic full stop as a separator per UTS-46).
- Wire format is always A-labels; compare case-insensitively (ASCII), preserve the case.
- IDNA2003 (RFC 3490/3491) is obsoleted; nameprep/stringprep (RFC 3454) only for legacy protocols.
- Unicode versions: RFC 9233 (IDNA2008 + Unicode 12.0.0) documents how derived tables track
  Unicode; the tables themselves are what matter (UTS-46).

## 9. Adjacent/optional behaviors

## 9.1 DNS64 (RFC 6147) — P2 (resolvers)

Synthesize AAAA from A + WKP (`64:ff9b::/96` or configured) when only A exists; interplay with
DNSSEC validation (must validate then synthesize; RFC 6147 §5.5.1 — when validation is on,
synthesis requires CD handling); `ipv4only.arpa` mechanics (RFC 8880, RFC 7050).

## 9.2 Address selection / Happy Eyeballs (RFC 6724, RFC 8305) — P2

Not DNS per se, but resolver-adjacent clients (getaddrinfo-like APIs) need RFC 6724 sorting and
RFC 8305 racing. A DNS library's "resolve + connect" helpers should support both.

## 9.3 Split-horizon / local authority (RFC 9704) — P2

Publish `_local.<domain>` SVCB/HTTPS? (mechanism: domain owners publish records that designate
network-local resolvers authorized for subdomains — "Establishing Local DNS Authority in Validated
Split-Horizon Environments", RFC 9704). Implement if enterprise/local scenarios matter.

## 9.4 DNS Error Reporting (RFC 9567) — P2

Resolvers report resolution/validation failures to a "monitoring agent" chosen by the authoritative
zone owner via a Report-Channel EDNS option; error is encoded in the QNAME
(`_er.<rcode>.<ede>....`), i.e. the query itself is the report. Implement if operating
authoritative or recursive services; parse Report-Channel option regardless.

## 9.5 RESINFO (RFC 9606) — P2

`res.arpa`-style resolver self-description via RESINFO RR (type 261) with registered keys
(`qnamemin`, `exterr`, `infourl`). Publish if you run a resolver; parse regardless.

## 9.6 Catalog zones (RFC 9432) — P2

Provision secondary servers automatically: a "catalog zone" whose members (special properties
`zone`, `coo`, `grp`, `opt`...) name the zones to serve. Implement in authoritative-server
library parts if automation matters.

## 9.7 DELEG / DELEGPARAM (draft-ietf-deleg, temporary IANA registration through Oct 2027)

Extensible delegation (moving glue/etc. out of the parent zone via DELEG RR / DELEGPARAM).
Not yet an RFC — **do not implement** yet, but keep the type registry generic enough to carry
types 54/61440 and note EDE 34 in error handling. Watch for publication.

## 10. Service discovery / multicast / push — all P2, only if in scope

- **mDNS (RFC 6762) & DNS-SD (RFC 6763):** link-local multicast `.local` resolution; DNS-SD
  instance naming `_service._proto.local`; unicast DNS-SD uses SRV/TXT with underscore prefixes
  (RFC 8552 registry of underscored names).
- **DNS Push Notifications (RFC 8765):** SUBSCRIBE/PUSH over DSO (RFC 8490) on TLS; replaces
  Apple LLQ (RFC 8764).
- **Discovery Proxy (RFC 8766):** unicast proxy for mDNS across links.
- **SRP (RFC 9665):** DNS-SD registration via SIG(0)-signed dynamic update.

## 11. Operational references for server behavior

- RFC 9199 (large authoritative operators), RFC 8906 (respond to everything), RFC 9267 (parsing
  anti-patterns), RFC 10001 (mixed IPv4/IPv6 BCP, obsoletes RFC 3901), RFC 8932 (privacy
  statements for resolver operators), RFC 2182 (secondary selection, BCP), RFC 1912 (common
  errors — informational), RFC 8806 (local root).

---

## Acceptance tests (zones/ops)

1. AXFR client consumes a real BIND/Knot AXFR stream including occluded names; rejects a stream
   whose terminating SOA never comes; handles case-preserving compression.
2. IXFR: delta application in RFC 1982 order; fallback to AXFR on NOTIMP; UDP-fits single-message
   case works.
3. DDNS: all five prerequisite forms (positive/negative each) and four update forms verified
   against `nsupdate`; all-or-nothing rollback on a mid-update failure.
4. Negative caching: NXDOMAIN cached for min(MINIMUM, SOA TTL) and served for *any* type; NODATA
   keyed by type; NXDOMAIN-cut stops subqueries.
5. RFC 9520: unresponsive authority → SERVFAIL cached ≥1s ≤5min; no query storm to parent zones.
6. Wildcards: exact-name-beats-wildcard; empty-non-terminal returns NODATA not wildcard data;
   DNSSEC labels field validated on synthesized answers.
7. IDNA: `to_ascii("Bücher.example")` → `xn--bcher-kva.example`; reject disallowed code points;
   round-trip via `to_unicode`.
8. Classless reverse (RFC 2317) zone parses and resolves.
