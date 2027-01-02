# 04 — DNSSEC: Signing, Validation, and Key Management

Base references: RFC 4033 (intro/requirements), RFC 4034 (records), RFC 4035 (protocol), as
updated by **RFC 6840** (implementation clarifications — critical), RFC 6014/9157 (algorithm
allocation/IANA), RFC 9077 (NSEC/NSEC3 TTLs & aggressive use), RFC 9520 (failure caching),
RFC 9824 (compact denial), RFC 9905 (SHA-1 deprecation). Overview/BCP: RFC 9364.
Historic: RFC 2535 (old DNSSEC), RFC 8749 (DLV retired — do not implement).

---

## 4.1 Record types and wire formats (RFC 4034)

- **DNSKEY (48):** flags (u16: bit 7 zone key, bit 15 SEP), protocol (u8, MUST be 3), algorithm
  (u8), public key. Flags field REVOKE bit (400 = 0x0100) per RFC 5011.
- **RRSIG (46):** type covered (u16), algorithm (u8), labels (u8), original TTL (u32), signature
  expiration (u32), signature inception (u32), key tag (u16), signer's name (uncompressed), signature.
  Presentation: base64 signature; times as YYYYMMDDHHmmSS or plain seconds.
- **DS (43):** key tag (u16), algorithm (u8), digest type (u8), digest.
  `digest = H( canonical(owner name) | DNSKEY RDATA )` (RFC 4034 §5.1.4).
- **NSEC (47):** next domain name (uncompressed) + type bit map (window blocks: u8 window + u8
  bitmap length + bitmap). Used for authenticated denial.
- **NSEC3 (50) / NSEC3PARAM (51):** hash algorithm (u8, only 1 = SHA-1), flags (u8, bit 0 OPT-OUT),
  iterations (u16), salt length (u8) + salt, then (NSEC3) next hashed owner + type bitmap;
  (NSEC3PARAM ends after salt — no next-hash/bitmap). Hash: `SHA1( iterations+1 times of ( salt |
  x( salt | SHA1( salt | name ) ) ) )` per RFC 5155 §5 — implement exactly per the RFC pseudocode.
  Base32hex (no padding) presentation of the hashed owner label.

## 4.2 Canonical form and ordering (RFC 4034 §6, amended by RFC 6840 §5.1) — the #1 bug source

Canonical RR form for signing/verifying:
1. Owner name: fully expanded, **lowercased**, no compression. Wildcard `*` kept unexpanded.
2. RDATA: fully expanded names, no compression; TTL = original TTL from the zone (not the RRSIG
   original-TTL of the covering sig when verifying — the RRSIG field carries the value to use when
   the RR has been cached with a different TTL; per RFC 4035 §5.3.2 use the original TTL field of
   RRSIG for validation).
3. **Case folding of RDATA names (RFC 4034 §6.2 list, corrected by RFC 6840 §5.1):** names in RDATA
   are lowercased for these types: NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR, MINFO, MX, RP, AFSDB,
   RT, SIG, PX, NAPTR, KX, SRV, DNAME, A6, RRSIG, **NSEC** — with the RFC 6840 corrections:
   - **NSEC RDATA names are NOT lowercased** (RFC 6840 changed this),
   - **RRSIG RDATA names ARE lowercased** (retained),
   - HINFO was erroneously listed (contains no names) — ignore it.
   When signing, the safest implementation signs with the exact case as it appears; a verifier
   MUST verify against the RDATA case as transmitted (do not pre-normalize cached RDATA).
4. Canonical DNS name order (RFC 4034 §6.1): compare labels right-to-left, labels as unsigned
   octet strings, uppercase = lowercase, absence of octet sorts before zero. NSEC chains and zone
   canonical order use this.
5. RRsets sort by canonical RDATA octets; duplicate RRs are a protocol error (RFC 4034 §6.3).

## 4.3 Key tag (RFC 4034 Appendix B)

Simple 32-bit accumulator (sum of octets with rotation) over the DNSKEY RDATA. Collision-prone by
design; always match key tag + algorithm + actual key.

## 4.4 Validation algorithm (RFC 4035 §5, as amended)

For a signed response to QNAME/QTYPE:
1. Find an RRSIG covering the RRset whose signer name leads (via DS chain or trust anchor) to a
   trusted DNSKEY.
2. Verify: key tag, algorithm, labels field vs wildcard expansion (labels = number of labels in
   the *original* owner minus the `*`; if labels < actual owner labels minus wildcard, the RRSIG
   covers a wildcard — see RFC 4035 §5.3.2), time window (inception ≤ now ≤ expiration using
   RFC 1982 serial comparison over 32-bit values), and the signature over the canonical RRset.
3. If no RRSIG validates → **bogus** (SERVFAIL with EDE; AD=0). If a provable insecure delegation
   (no DS, supported algorithms) → **insecure** (answer with AD=0). Distinguish bogus vs insecure
   correctly — this is a common bug.
4. **Unsupported algorithm/DS digest (RFC 6840 §5.2):** disregard DS records with unknown digest
   algorithms or unknown DNSKEY algorithms; if none remain → treat as unsigned (insecure), NOT bogus.
5. CD/AD bit handling per 01 §1.1 (RFC 6840 §5.7–5.9): validating resolvers SHOULD set CD on all
   upstream queries; set AD on answers only when validation succeeded and the query had DO or AD
   set; cache both CD states.
6. Cache validation failure (bogus) results per RFC 9520 (see 05 §7.4).

**Chain building (resolver):** trust anchor (e.g. root KSK) → DS → DNSKEY (child) → RRSIG. Insecure
delegations end the chain. A zone is secure only if a chain exists; NSEC/NSEC3 records at insecure
points prove the DS absence (this is the authenticated denial of the DS itself).

## 4.5 Authenticated denial of existence — NSEC (RFC 4034/4035; explainer RFC 7129)

- **Name error (NXDOMAIN):** NSEC proving no name exists between the two canonical-order neighbors
  of QNAME + NSEC proving no covering wildcard exists (`*.<closest-encloser>`).
- **NODATA:** NSEC at the QNAME proving the type is not in its bitmap (empty non-terminal: NSEC of
  a covering range).
- Resolver MUST verify both the covering NSEC and the wildcard NSEC.
- TTL handling of NSEC/NSEC3 and aggressive use: RFC 9077.

## 4.6 NSEC3 (RFC 5155) — hashed denial

- Opt-out flag: DS absence for insecure delegations may be covered by an opt-out NSEC3 without
  individual proof; validators must accept that "no DS" is only proven in aggregate for opt-out
  spans.
- Closest-encloser proof: (a) NSEC3 matching closest encloser (or covering one proving it exists),
  (b) NSEC3 covering the next-closer name, (c) NSEC3 covering the wildcard at the closest encloser.
- NSEC3PARAM is queried to learn the hashing parameters (and is itself signed).
- **Parameter guidance (RFC 9276, BCP):** sign with iterations = 0 and empty salt; resolvers that
  encounter too many iterations SHOULD return EDE 27 (Unsupported NSEC3 Iterations Value) and treat
  the zone as insecure rather than burning CPU. RFC 9276 sets expected implementation caps — follow
  its recommendations (implement a configurable upper bound; treat excess as insecure).
- White-lies-style online signing: the now-standardized form is **compact denial (RFC 9824)** —
  respond NODATA-style with a single minimally-covering NSEC/NSEC3 and an **NXNAME (128)** record
  in the additional section to signal true name-nonexistence semantics; EDE 30
  (Invalid Query Type) is related (RFC 9824). Validators MUST accept NXNAME-signaled compact
  responses.

## 4.7 Algorithms (IANA registry is canonical per RFC 9904, which obsoleted RFC 8624)

Implementation requirements now live in the IANA registry columns ("Use for Signing", "Use for
Validation", "Implement for Signing/Validation"). Verified state, Jan 2027:

| Num | Mnemonic | Status (sign / validate-implement) |
|---|---|---|
| 0 | DELETE | special value for CDS/CDNSKEY (RFC 4034/8078) |
| 1 | RSAMD5 | MUST NOT |
| 2 | DH | historic (transaction security only) |
| 3 | DSA | MUST NOT |
| 5 | RSASHA1 | MUST NOT sign; validators MUST implement (legacy) — deprecated by RFC 9905 |
| 6 | DSA-NSEC3-SHA1 | MUST NOT |
| 7 | RSASHA1-NSEC3-SHA1 | MUST NOT sign; deprecated by RFC 9905 |
| 8 | RSASHA256 | MUST implement (sign+validate); RECOMMENDED to use |
| 10 | RSASHA512 | NOT RECOMMENDED to use; implement |
| 12 | ECC-GOST | MUST NOT (retired by RFC 9906) |
| 13 | ECDSAP256SHA256 | MUST implement; RECOMMENDED to use |
| 14 | ECDSAP384SHA384 | MAY implement; RECOMMENDED to validate |
| 15 | ED25519 | RECOMMENDED |
| 16 | ED448 | MAY implement; RECOMMENDED to validate |
| 17 | SM2SM3 | MAY (RFC 9563, informational) |
| 18 | MLDSA44 | MAY (post-quantum, draft — watch) |
| 19 | MTLMLDSA44 | MAY (post-quantum, draft — watch) |
| 23 | ECC-GOST12 | MAY (RFC 9558) |
| 252 | INDIRECT | reserved |
| 253 | PRIVATEDNS | MAY (name-based private algorithm) |
| 254 | PRIVATEOID | MAY (OID-based) |

Key format details: RSA per RFC 3110 (exponent length 1 or 3 octets then exponent then modulus);
RSA/SHA-2 signing RFC 5702; ECDSA RFC 6605 (raw r‖s, 64/96 bytes); EdDSA RFC 8080 (raw key/signature).

**DS digest types (IANA):** 1 SHA-1 (MUST NOT use when *creating* DS records; MUST implement
*validation*; note RFC 9905 deprecates the SHA-1-based *signature* algorithms — RSASHA1,
RSASHA1-NSEC3-SHA1 — which is a separate registry), 2 SHA-256 (RECOMMENDED to use; MUST
implement), 3 GOST R 34.11-94 (MUST NOT — deprecated), 4 SHA-384 (MAY create; RECOMMENDED to
implement validation), 5 GOST 2012 (MAY), 6 SM3 (MAY). 253/254 private use.

## 4.8 Trust anchors and rollover (RFC 5011, RFC 9718, RFC 9609)

- Ship/accept configured trust anchors (root anchor from <https://data.iana.org/root-anchors/>
  per RFC 9718 — XML + plain text formats; the root anchor publication methods are normative for
  tooling).
- **RFC 5011 automated update:** state machine per trust anchor: HOLD DOWN (30-day add-hold),
  NEW, VALID; MISSING (30-day revocation window), REVOKED. DNSKEY REVOKE bit (flag 0x0100) + parent
  DS removal. Implement the full state machine with persistence.
- Priming queries (RFC 9609): resolver bootstraps with `.` NS + A/AAAA (root hints), sets DO,
  expects AD/AA; validates the root DNSKEY RRset from the anchor.
- Sentinel (RFC 8509): special labels `_is-ta-<keyid>.root-servers.net` / `_unmatched-<keyid>`
  probe to test which root keys a resolver trusts — implement if you operate a resolver.
- Key-tag signaling (RFC 8145, EDNS option 14): resolvers report which trust anchors they hold —
  optional monitoring aid.

## 4.9 Negative trust anchors (RFC 7646) — P2

Operators can configure NTAs ("treat this zone as unsigned") to survive broken validations; a
validation failure under an NTA is answered as insecure, not SERVFAIL. Expose as configuration;
log when triggered (EDE 33 is being registered for this).

## 4.10 Caching & state (RFC 4035 §4.5; RFC 9520; RFC 6840 §5.9)

- Cache validated vs insecure vs bogus distinctions; bogus is cached per RFC 9520 (1s–5min window,
  MUST cache ≥ 1s; MUST NOT > 5min) with EDE reason retained.
- The CD-bit state of the fetch must be tracked (data fetched with CD=1 usable for CD=0 only if it
  validates).

## 4.11 Aggressive use of DNSSEC cache (RFC 8198; updated by RFC 9077) — P1 for resolvers

Synthesize NXDOMAIN/NODATA answers from cached NSEC/NSEC3 chains without re-querying. Requires
canonical order understanding; respects NSEC TTLs (RFC 9077 clarifies: use the NSEC RRset TTL and
applies to both NSEC and NSEC3). Careful with opt-out NSEC3 (cannot synthesize DS absence) and with
zones that use compact denial (RFC 9824) — the synthesized answers must mirror what the
authoritative server would have said.

## 4.12 Extended DNS Errors for validation (RFC 8914)

Emit (resolver) and parse (client): 4 Forged Answer, 5 DNSSEC Indeterminate, 6 DNSSEC Bogus,
7/8 Signature Expired/Not Yet Valid, 9 DNSKEY Missing, 10 RRSIGs Missing, 11 No Zone Key Bit Set,
12 NSEC Missing, 27 Unsupported NSEC3 Iterations. Full table in 03 §3.10.

## 4.13 Signing-side (authoritative/signer library) — P1 if the library signs zones

- Sign all RRsets at zone apex and below (delegations: NS + glue unsigned; DS at parent signed by
  parent; occluded names excluded).
- RRSIG inception/expiration: allow fuzz/clock-skew (sign slightly in past / future), RFC 4035
  §5.3.1 says use "at least as recent"; RFC 6781 §4.5 recommends a validity margin (e.g. ≥ 1h) —
  expose knobs.
- NSEC generation in canonical order (or RFC 4470 minimally-covering NSEC for online signers, or
  RFC 9824 compact denial — NXNAME in additional section; validators must accept these).
- Key timing (RFC 7583): pre-publish, double-sign, double-DS strategies; expose scheduling
  primitives (publish, activate, inactive, remove — with TTL-aware timings).
- Operational guidance: RFC 6781 (DNSSEC ops), RFC 8901 (multi-signer DNSSEC models — same zone
  signed by multiple operators: accept foreign DNSKEYs, sign own KSK/ZSK set).
- ZONEMD over signed zones: include ZONEMD in hashing per RFC 8976 §4.2.2.

## 4.14 TSIG — request/response authentication (RFC 8945 — Internet Standard; obsoletes 2845/4635)

- TSIG RR in additional section: algorithm name (lowercase, uncompressed), time signed (48-bit
  epoch seconds), fudge (16-bit seconds), error (16), other-len + other (carries server time on
  BADTIME), MAC(s).
- MAC computation (RFC 8945 §4.3): HMAC over (a) the request MAC (for responses), (b) the **whole
  DNS message in wire format as transmitted** with TSIG removed, ARCOUNT decremented, and the
  original message ID substituted if it differs, then (c) TSIG variables (name, class, ttl, rdlen
  minus MAC+other, algorithm, times, fudge, error, other-len).
- Multi-message responses (AXFR): first message signs the request MAC; subsequent messages chain
  the prior message's MAC; the final message includes the TSIG RR (see RFC 8945 §5.3.1).
- Algorithms (IANA): `HMAC-MD5.SIG-ALG.REG.INT` (historic — accept only), `hmac-sha1` /
  `hmac-sha224` (deprecated), `hmac-sha256` / `hmac-sha384` / `hmac-sha512` (standard; use 256+),
  truncated variants `hmac-sha256-128` / `hmac-sha384-192` / `hmac-sha512-256` (RFC 4868).
  `gss-tsig` (RFC 3645) for Kerberos environments (P2).
- Error RCODEs: BADSIG(16), BADKEY(17), BADTIME(18, with server time in Other Data), BADTRUNC(22).
- Truncation support per RFC 8945 §5.3.3 (MAC size ≥ 10 octets or half the hash, whichever greater).

## 4.15 SIG(0) and TKEY (RFC 2931; RFC 2930) — P2

- SIG(0): public-key signing of requests (SIG RR in additional, covering the message; keys
  published as KEY records; used by e.g. SRP — RFC 9665 — and some update scenarios).
- TKEY: establish shared keys (e.g. via Diffie-Hellman or GSS) using KEY RR exchange — rarely used
  outside Kerberos; implement only if TSIG-key-automation is required.

## 4.16 Secure Dynamic Update (RFC 3007)

DDNS authenticated by TSIG or SIG(0); signer-side implications (zone re-signing after updates,
NSEC maintenance on the fly). See also 05 §8.

## 4.17 CDS/CDNSKEY, CSYNC, DSYNC — delegation trust automation — P2

- **CDS (59) / CDNSKEY (60)** (RFC 7344; parent-side management RFC 8078): the child publishes
  CDS (RDATA = DS format) / CDNSKEY (RDATA = DNSKEY format) at its apex to signal the DS records
  it wants the parent to publish. Algorithm 0 ("DELETE", RFC 4034/8078) signals DS removal.
- **Authenticated bootstrapping (RFC 9615, updates 7344/8078):** for zones *not yet* secured by a
  DS, the DNS operator publishes a signal as TXT records at owner names of the form
  `_dsboot.<zone>._signal.<nameserver-name>` (e.g. `_dsboot.example.co.uk._signal.ns1.example.net`),
  i.e. in the *operator's* zone — enabling the parent (registry/registrar "parental agent") to
  cryptographically validate the child's CDS/CDNSKEY before creating the first DS, instead of
  weaker "Accept after Delay" checks. This is now the preferred DS enrollment method.
- **Consistency (RFC 9975):** before acting, the parent must observe identical CDS/CDNSKEY (and
  CSYNC) answers across all of the child's authoritative servers.
- **Parental-agent operations (RFC 10026, BCP):** acceptance checks, error/success reporting,
  handling concurrent updates.
- **CSYNC (62)** (RFC 7477): child → parent synchronization of the delegation's NS + glue
  (SOA serial + flags: bit 0 "immediate", bit 1 "A/AAAA" + type list).
- **DSYNC (66)** (RFC 9859): RR telling parental agents *where* to receive Generalized DNS
  Notifications for delegation management (see 05 §5.4); IANA registry of notification schemes
  starts with CDS and CSYNC.

## 4.18 Do NOT implement

- DLV (RFC 4431/5074) — retired (RFC 8749): skip lookaside validation entirely.
- Old DNSSEC (RFC 2535), NXT records, KEY-as-zone-key semantics from RFC 2535, algorithm 2 DH keys.

---

## Acceptance tests (DNSSEC)

1. Validate real signed zones (root, `.com`, `.nl`, `isc.org`, `cloudflare.com`) — expect AD=1.
2. Known-bogus domains (e.g. `dnssec-failed.org`, `bogus.example` test zones per RFC 8499 examples)
   — SERVFAIL + EDE 6 with reason preserved.
3. RRSIG time window: expired → EDE 7; not-yet-valid → EDE 8; use RFC 1982 comparison (test the
   wrap edge).
4. NSEC3: verify closest-encloser proofs on a zone with opt-out; reject forged NSEC3 that skips the
   wildcard proof.
5. Canonical form: a zone signed with mixed-case RDATA names (e.g. `WWW.Example.ORG` NS targets)
   validates — tests the RFC 6840 §5.1 correction (NSEC not folded, RRSIG folded).
6. RFC 5011: simulate add-hold (30d), revocation; states persist across restarts.
7. TSIG: sign/verify against `dig -y` and `nsupdate`; AXFR across multiple messages verifies.
8. Compact denial: validator accepts NXNAME-signaled NODATA responses as nonexistence proof.
9. Aggressive NSEC: cached NSEC chain synthesizes NXDOMAIN for a random name under a signed zone.
