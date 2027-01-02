# 02 — Resource Record Types

Canonical source: the IANA **Resource Record (RR) TYPEs** registry
(<https://www.iana.org/assignments/dns-parameters/#dns-parameters-4>). The table below is the
verified registry state as of January 2027. Status markers: ⛔ = historic/obsolete — parse-only;
🧪 = experimental/draft/private — parse-only unless the library targets them.

## 2.1 Implementation strategy (applies to every type)

1. **Typed accessors** (P0/P1 depending on type): a dedicated struct + wire/text codecs + validation.
2. **Generic fallback (P0, RFC 3597):** any unknown or unimplemented type is representable as
   `TYPE<nnn> \# <rdlength> <hex>` in presentation form, and must round-trip byte-identically.
   Caches and authoritative servers MUST treat unknown RRs as opaque data: store them, serve them,
   transfer them (AXFR) — and MUST NOT compress names inside unknown RDATA.
3. **Round-trip + validation:** each typed codec validates length constraints (e.g. A=4 octets,
   AAAA=16, MX preference+name, RRSIG fixed fields) and rejects trailing garbage in RDATA.
4. New types get added to IANA periodically; the library must not require a release to *handle*
   (parse/emit/cache/transfer) them.

## 2.2 Full registry (IANA, Jan 2027)

| TYPE | Name | RFC | Note |
|---|---|---|---|
| 1 | A | 1035 | 32-bit IPv4 address |
| 2 | NS | 1035 | name; compressible RDATA name |
| 3 | MD | 1035 | ⛔ obsolete — use MX |
| 4 | MF | 1035 | ⛔ obsolete — use MX |
| 5 | CNAME | 1035 | name; no other data at the name (RFC 2181 §10.4.1 CNAME rules) |
| 6 | SOA | 1035 | serial arithmetic = RFC 1982 |
| 7 | MB | 1035 | ⛔ experimental |
| 8 | MG | 1035 | ⛔ experimental |
| 9 | MR | 1035 | ⛔ experimental |
| 10 | NULL | 1035 | ⛔ experimental; RDATA opaque (any bytes) — never serve over the wire |
| 11 | WKS | 1035 | ⛔ deprecated — parse-only |
| 12 | PTR | 1035 | name; compressible |
| 13 | HINFO | 1035 | two <character-strings>; also used for ANY-minimization (RFC 8482) |
| 14 | MINFO | 1035 | ⛔ experimental |
| 15 | MX | 1035 | 16-bit preference + name (compressible) |
| 16 | TXT | 1035 | one or more <character-string>s (each ≤ 255); semantics = concatenation |
| 17 | RP | 1183 | mbox-dname + txt-dname |
| 18 | AFSDB | 1183 | 16-bit subtype (IANA registry) + name |
| 19 | X25 | 1183 | X.25 PSDN address string |
| 20 | ISDN | 1183 | ISDN address (+ optional subaddress) |
| 21 | RT | 1183 | 16-bit preference + intermediate host |
| 22 | NSAP | 1706 | ⛔ historic |
| 23 | NSAP-PTR | 1706 | ⛔ historic |
| 24 | SIG | 2536/2931/3110/4034 | DNSSEC RRSIG's predecessor; still the wire format for SIG(0) (RFC 2931) |
| 25 | KEY | 2536/2539/3110/4034 | legacy KEY; DNSKEY (RFC 4034) for DNSSEC; TKEY (2930) uses it |
| 26 | PX | 2163 | 16-bit preference + map822 + mapx400 |
| 27 | GPOS | 1712 | ⛔ deprecated (latitude/longitude strings) |
| 28 | AAAA | 3596 | 128-bit IPv6 address; ip6.arpa reverse (see 05 §7.3) |
| 29 | LOC | 1876 | version/size/horiz/vert (u8 each) + lat/lon/alt (u32 each); presentation like `51 30 12.748 N 0 7 39.611 W 47.00m 1.00m 10000.00m 10.00m` |
| 30 | NXT | 2535/3755 | ⛔ obsolete (→ NSEC) |
| 31 | EID | — | 🧪 private (Nimrod); parse-only |
| 32 | NIMLOC | — | 🧪 private (Nimrod); parse-only |
| 33 | SRV | 2782 | priority, weight, port (u16 each) + target; `.` target = service decidedly not supported |
| 34 | ATMA | — | 🧪 private (ATM Forum); parse-only |
| 35 | NAPTR | 3403 | order, preference (u16) + flags/service/regexp <character-string>s + replacement; DDDS rules RFC 3401-3404; regexp delimiters |
| 36 | KX | 2230 | 16-bit preference + exchanger |
| 37 | CERT | 4398 | type (u16) + key tag (u16) + algorithm (u8) + certificate (base64); types PKIX(1)/SPKI(2)/PGP(3)/IPKIX(4)/ISPKI(5)/IPGP(6)/ACPKIX(7)/IACPKIX(8)/URI(253)/OID(254) |
| 38 | A6 | 2874/6563 | ⛔ obsolete — use AAAA |
| 39 | DNAME | 6672 | redirection for subtrees; synthesizes CNAME; NOT allowed at zone apex; see 05 §6.5 |
| 40 | SINK | — | 🧪 draft; parse-only |
| 41 | OPT | 3225/6891 | pseudo-RR (EDNS0) — see 01 §1.6 |
| 42 | APL | 3123 | 🧪 address prefix list (apdrec tuples); experimental |
| 43 | DS | 4034 | see 04 |
| 44 | SSHFP | 4255 | algorithm (u8) + fingerprint type (u8) + digest. Algorithms (IANA): 1 RSA, 2 DSA (RFC 4255), 3 ECDSA (RFC 6594), 4 Ed25519 (RFC 7479), 6 Ed448 (RFC 8709); fingerprint types: 1 SHA-1 (RFC 4255), 2 SHA-256 (RFC 6594) |
| 45 | IPSECKEY | 4025 | precedence (u8) + gateway type (u8: 0 none, 1 IPv4, 2 IPv6, 3 domain name) + algorithm (u8: 0 no key, 1 DSA, 2 RSA) + gateway + public key (base64) |
| 46 | RRSIG | 4034 | see 04 |
| 47 | NSEC | 4034 | see 04 |
| 48 | DNSKEY | 4034 | see 04 |
| 49 | DHCID | 4701 | identifier type (u8, 1 = DUID) + digest type (u8: 1 SHA-256 per IANA) + digest (base64) |
| 50 | NSEC3 | 5155 | see 04 |
| 51 | NSEC3PARAM | 5155 | see 04 |
| 52 | TLSA | 6698 | usage (u8 0-3) + selector (u8 0/1) + matching (u8 0-2) + data; DANE — updates: 7218 (acronyms), 7671 (ops), 7673 (SRV), 7672 (SMTP) |
| 53 | SMIMEA | 8162 | same RDATA layout as TLSA; S/MIME (DANE for mail certs) |
| 54 | DELEGPARAM | 🧪 | draft-ietf-deleg (temporary registration, expires 2027-10) — watch |
| 55 | HIP | 8005 | HIT + PK algorithm; obsoletes RFC 5205 |
| 56 | NINFO | — | 🧪 private; parse-only |
| 57 | RKEY | — | 🧪 private; parse-only |
| 58 | TALINK | — | 🧪 private; parse-only |
| 59 | CDS | 7344 | see 04 §4.17 |
| 60 | CDNSKEY | 7344 | see 04 §4.17 |
| 61 | OPENPGPKEY | 7929 | base64 OpenPGP transferable public key |
| 62 | CSYNC | 7477 | SOA serial (u32) + flags (u16: bit 0 "immediate", bit 1 "A/AAAA") + type list; see 04 §4.17 |
| 63 | ZONEMD | 8976 | scheme (u8: 1 Simple) + hash algorithm (u8: 1 SHA-384, 2 SHA-512) + digest; see 05 §5.5 |
| 64 | SVCB | 9460 | see §2.5 |
| 65 | HTTPS | 9460 | see §2.5 |
| 66 | DSYNC | 9859 | see 04 §4.17 and 05 §5.4 |
| 67 | HHIT | 9886 | 🧪 DRIP — parse-only unless targeted |
| 68 | BRID | 9886 | 🧪 DRIP — parse-only unless targeted |
| 69 | UNECE | 🧪 | draft (external registries) — parse-only |
| 70 | ISO | 🧪 | draft (external registries) — parse-only |
| 99 | SPF | 7208 | ⛔ as RR type: publish in TXT only; support type 99 as parse-only/optional legacy |
| 100-103 | UINFO/UID/GID/UNSPEC | — | ⛔ undefined; parse-only |
| 104-107 | NID/L32/L64/LP | 6742 | ILNP locators (experimental) |
| 108 | EUI48 | 7043 | 6-octet MAC (xx-xx-... presentation) |
| 109 | EUI64 | 7043 | 8-octet EUI |
| 128 | NXNAME | 9824 | compact denial indicator (see 04 §4.6) |
| 249 | TKEY | 2930 | TSIG key establishment |
| 250 | TSIG | 8945 | see 04 §4.14 |
| 251 | IXFR | 1995 | meta-QTYPE (see 05 §5.3) |
| 252 | AXFR | 1035/5936 | meta-QTYPE (see 05 §5.2) |
| 253 | MAILB | 1035 | ⛔ meta-QTYPE (MB/MG/MR) — obsolete |
| 254 | MAILA | 1035 | ⛔ meta-QTYPE — obsolete (use MX) |
| 255 | `*` (ANY) | 1035/6895/8482 | see §2.13 |
| 256 | URI | 7553 | priority (u16) + weight (u16) + target `<character-string>` |
| 257 | CAA | 8659 | see §2.6 |
| 258 | AVC | — | 🧪 private (Cisco) — TXT-like; parse-only |
| 259 | DOA | 🧪 | draft; parse-only |
| 260 | AMTRELAY | 8777 | AMT relay discovery: precedence + gateway-type/relay-type/alg + address/name |
| 261 | RESINFO | 9606 | key=value pairs (resolver information, e.g. `qnamemin`, `exterr`, `infourl`) |
| 262 | WALLET | — | 🧪 private; parse-only |
| 263/264 | CLA / IPN | 🧪 | drafts (BP/IPN); parse-only |
| 265/266 | AIDISCA / AIINDEX | 🧪 | drafts (AI discovery); parse-only |
| 32768 | TA | — | ⛔ never standardized (DNSSEC Trust Authorities); parse-only |
| 32769 | DLV | 4431 | ⛔ historic (RFC 8749) — do not implement validation for it |
| 61440 | DELEG | 🧪 | draft-ietf-deleg (temporary registration, expires 2027-10) — watch |

## 2.3 Semantics worth encoding in the API

- **CNAME (RFC 1034 §3.3.1, RFC 2181 §10.4):** CNAME must be exclusive — no other RR types at the
  same name (except DNSSEC SIGs/RRSIG). CNAME at a zone apex is prohibited (breaks SOA/NS). Chase
  loops: cap chain depth (commonly 8–16) → SERVFAIL. Follow CNAME during additional processing.
- **TXT:** character-strings are 1–255 octets each; API should expose the list and a "joined"
  convenience view. Escapes (`\DDD`, quotes) matter for SPF/verification use.
- **SRV (RFC 2782):** target `.` = "service not supported at this domain". Weight algorithm
  (RFC 2782 §3): zero-weight records get no traffic; implement selection per the RFC.
- **NAPTR (RFC 3403):** full DDDS semantics (RFC 3401–3404, ENUM RFC 3761 for e164.arpa) optional;
  wire/text fidelity is P0.
- **PTR:** reverse mapping only; never synthesized for A/AAAA in the normal namespace.
- **HINFO:** two strings; `ANY` responses may synthesize `HINFO "RFC8482"` (RFC 8482 §4.2).
- **MX:** preference 0 fine; MX to a name with CNAME is discouraged but must parse.
- **Additional-section processing (authoritative/recursive):** MX/SRV/NS/RT/KX targets → A/AAAA
  lookups when available (opportunistic; never required for correctness). A/AAAA lookups for
  glueless referrals = normal resolution.

## 2.4 DNSSEC record types (detail in 04-dnssec.md)

DS(43), RRSIG(46), NSEC(47), DNSKEY(48), NSEC3(50), NSEC3PARAM(51), CDS(59), CDNSKEY(60),
NXNAME(128), plus legacy SIG(24)/KEY(25) and DLV(32769, historic).

## 2.5 SVCB / HTTPS (RFC 9460) — P1

Wire: SvcPriority (u16) + TargetName (uncompressed) + SvcParams (repeating: key u16, len u16, value).

- **SvcParamKeys MUST appear in strictly increasing numeric order;** duplicates or out-of-order →
  the RR is malformed and MUST be rejected (RFC 9460 §2.2).
- **AliasMode (SvcPriority=0):** TargetName only; SvcParams MUST be ignored by receivers; loop
  limit required (MUST follow at least one alias; cap total alias following). Unlike CNAME,
  aliasing the zone apex is allowed and is the primary use case.
- **ServiceMode (SvcPriority>0):** lowest priority value wins; tie → client picks randomly
  (privacy). TargetName `.` = in-domain hints.
- Registered SvcParamKeys (IANA, Jan 2027):
  | Key | Name | RFC | Value |
  |---|---|---|---|
  | 0 | mandatory | 9460 | list of keys (as key names) the client must understand or skip the RR |
  | 1 | alpn | 9460 | comma/escape-separated protocol IDs; wire = length-prefixed strings |
  | 2 | no-default-alpn | 9460 | empty (present = signal) |
  | 3 | port | 9460 | u16 |
  | 4 | ipv4hint | 9460 | 4n octets (text: comma-separated dotted quads) |
  | 5 | ech | 9848 | ECHConfigList (RFC 9279) |
  | 6 | ipv6hint | 9460 | 16n octets |
  | 7 | dohpath | 9461 | URI template (with `{?dns}` variable for DoH) |
  | 8 | ohttp | 9540 | Oblivious HTTP gateway resource |
  | 9 | tls-supported-groups | draft | named-group list (in progress) |
  | 10 | docpath | 9953 | DNS-over-CoAP resource path |
  | 11 | pvd | 10088 | PvD well-known path |
  | 12 | oots | draft | transport load confidence (in progress) |
- Presentation format pitfalls: `key1=value1,key2` (value-less keys have no `=`), values contain
  their own separators (alpn comma-separated inside the value, so the param separator is only a
  comma *not followed by a valid key name*); `alpn="h2,h3"` quoting rules; escapes in alpn. The
  RFC 9460 presentation grammar must be followed exactly.
- `mandatory` semantics: if any listed key is unknown to the client, skip the entire RR (do not
  partially apply).
- API must expose: full param map (by key number and by name), unknown keys preserved for
  round-trip, and a "selected endpoint" resolution helper (priority ordering, port, alpn, hints).

## 2.6 CAA (RFC 8659; account/issuance extensions RFC 8657) — P1

- Wire: flags (u8; bit 7 = "issuer critical") + tag (`issue`, `issuewild`, `iodef`,
  `accounturi`, `validationmethods`) + value string.
- `issue`/`issuewild` value: domain + `;key="value"` parameters; empty value `""` = issue nothing.
- Issuer-critical bit: if set and the tag is unrecognized, CAs MUST NOT issue (libraries should
  preserve and expose the flag).
- `iodef`: `mailto:` / `http:` / `https:` URIs.

## 2.7 ZONEMD (RFC 8976) — P2

Zone apex RR: scheme(1=Simple) + hash algo(1=SHA-384, 2=SHA-512) + digest. Schemes/hashes are
IANA registries. Verification: canonical zone (sorted, no duplicates, DNSSEC records included
except that the ZONEMD RR itself is excluded depending on scheme — follow RFC 8976 §4.2.2
precisely: hash covers RRs in canonical order; the ZONEMD RRset being verified is skipped in the
Simple scheme; duplicate RRs rejected). Use cases: AXFR verification, root zone file verification,
catalog-zone member integrity.

## 2.8 Reverse/infrastructure types (PTR, NSAP-PTR, APL, DHCID, HIP, AMTRELAY, RESINFO, URI)

Parse/emit typed (P1 for PTR/URI; P2 for the rest). RESINFO (RFC 9606) is key=value pairs
(`qnamemin`, `exterr`, `infourl`) used for resolver discovery info; the key registry is IANA.

## 2.9 Meta-QTYPEs

- **ANY (`*`, 255):** RFC 1035/6895; minimal responses per RFC 8482 (see §2.13).
- **AXFR (252) / IXFR (251):** see 05 §5. These are QTYPEs only — never appear as RR data in normal
  messages.
- **MAILB/MAILA:** historic.

## 2.10 Deprecated set — parse-only, never emit

MD, MF, MB, MG, MR, MINFO, WKS, GPOS, NSAP, NSAP-PTR, A6, NXT, EID, NIMLOC, ATMA, SINK, TA, DLV,
SPF(99), UINFO/UID/GID/UNSPEC. The library must still round-trip them via the generic RFC 3597
representation.

## 2.11 Private/experimental — generic parse only

AVC, DOA, WALLET, CLA, IPN, AIDISCA, AIINDEX, UNECE, ISO, HHIT, BRID (unless the library targets
DRIP specifically).

## 2.12 Unknown types — RFC 3597 requirements (P0)

- Servers/clients MUST accept unknown types in messages and zones.
- Presentation: `TYPEnnn \# <rdlength> <hex bytes>`.
- Caches must key/store/serve them; AXFR must carry them; **no compression inside RDATA**; no
  additional-section synthesis.
- Zone-file parsers must accept `\#` form; serializers must emit it for unknown types.

## 2.13 QTYPE=ANY behavior (RFC 8482) — P1

A responder MAY (and is encouraged to) answer ANY with a minimal response: a single synthesized
`HINFO` RR with CPU = `"RFC8482"`, OS = empty, TTL per §6 of RFC 8482, or NOERROR with no data
(then the response "MUST NOT" contain other data — follow §4.1/4.2 exactly). A client must accept
such answers as valid (HINFO must not be interpreted as real host data). This defeats
`ANY`-style amplification.

## 2.14 Additional-section processing rules

- Recursive/authoritative MAY include A/AAAA for names referenced in answers (MX, SRV, NS, RT, KX,
  SOA MNAME, etc.). Not required; helps clients.
- Never include records that require out-of-zone work; glue rules in 05 §6.
- OPT/TSIG live in the additional section (EDNS/TSIG respectively).

---

## Acceptance tests (RR types)

1. For every type above: wire → struct → wire is byte-identical; text → struct → text is
   equivalent (run over RFC examples + root zone corpus).
2. Generic fallback: an RR of type 65534 with arbitrary RDATA round-trips via `\#` in both
   directions and survives a cache round-trip.
3. SVCB: params out of order → rejected as malformed; alias-mode params ignored; mandatory-key
   skipping works; unknown param keys preserved.
4. CAA: issuer-critical flag preserved; `issue` empty value distinct from absent.
5. ZONEMD: verify a known-good zone (RFC 8976 examples or root zone digest file) and detect a
   single-bit mutation.
6. ANY: server returns minimal RFC 8482 answer; client accepts it.
