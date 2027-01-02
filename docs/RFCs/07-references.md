# 07 — Verified Reference Index

Every RFC below was verified against the live RFC Editor index (January 2027). "current" marks
the document you should implement from; obsoleted predecessors are listed for context only.

## 1. Core protocol

| RFC | Title (abridged) | Status / relationship |
|---|---|---|
| 1034 | Domain names — concepts and facilities | Internet Standard (STD 13); still current |
| 1035 | Domain names — implementation and specification | Internet Standard (STD 13); updated by 2181, 2308, 3597, 4033–4035, 6891, 8482, 9619 … |
| 1123 §6.1 | Host requirements — DNS | Internet Standard; updated by 9210 |
| 2181 | Clarifications to the DNS Specification | PS; still current |
| 2308 | Negative Caching of DNS Queries (NCACHE) | PS; updated by 4033–4035, 6604, 8020, 8499/9499, 9520; defines `$TTL` |
| 3597 | Handling of Unknown DNS RR Types | PS; still current (the "unknown RR" rules) |
| 4343 | DNS Case Insensitivity Clarification | PS; still current |
| 6891 | EDNS(0) | **Internet Standard**; obsoletes 2671; moved binary labels (2673) to Historic |
| 6895 | DNS IANA Considerations | BCP 42; current registry-integrity rules |
| 9499 | DNS Terminology | BCP 219; obsoletes 8499 → 7719 |
| 9619 | In the DNS, QDCOUNT Is (Usually) One | PS; updates 1035 |
| 10029 | DNS Multiple QTYPEs | PS (2025); MQTYPE options |
| 8482 | Minimal Responses to QTYPE=ANY | PS |
| 8020 | NXDOMAIN Cut | PS |
| 9267 | Common Implementation Anti-Patterns (RR processing) | Informational (security) |
| 1536 | Common DNS Implementation Errors | Info; updated by 9210 |
| 8427 | Representing DNS Messages in JSON | Info |
| 8490 | DNS Stateful Operations (DSO) | PS; updates 1035, 7766 |
| 1982 | Serial Number Arithmetic | PS |

## 2. Transport

| RFC | Title | Status / relationship |
|---|---|---|
| 7766 | DNS Transport over TCP — Implementation Requirements | PS; obsoletes 5966; **current implementation BCP** (with 9210) |
| 9210 | DNS Transport over TCP — Operational Requirements | BCP; updates 1123, 1536 |
| 9715 | IP Fragmentation Avoidance in DNS over UDP | Info |
| 7858 | DNS over TLS (DoT) | PS; port 853 |
| 8310 | Usage Profiles for DoT and DTLS | PS; updates 7858 (Strict/Opportunistic) |
| 8094 | DNS over DTLS | Experimental (unused; skip) |
| 8484 | DNS Queries over HTTPS (DoH) | PS |
| 9250 | DNS over Dedicated QUIC Connections (DoQ) | PS |
| 9230 | Oblivious DNS over HTTPS (ODoH) | Experimental |
| 9953 | DNS over CoAP (DoC) | PS |
| 9103 | DNS Zone Transfer over TLS (XoT) | PS; updates 1995, 5936, 7766 |
| 9539 | Unilateral Opportunistic Encrypted Recursive-to-Authoritative DNS | Experimental |
| 9462 | Discovery of Designated Resolvers (DDR) | PS |
| 9463 | DHCP and RA Options for Discovery of Network-designated Resolvers (DDoD) | PS |
| 9464 | IKEv2 Configuration for Encrypted DNS | PS |
| 8598 | Split DNS Configuration for IKEv2 | PS |
| 9461 | Service Binding Mapping for DNS Servers | PS; defines `dohpath` |
| 5625 | DNS Proxy Implementation Guidelines | BCP |

## 3. EDNS options

NSID **5001** · DAU/DHU/N3U **6975** · ECS **7871** · EXPIRE **7314** · COOKIE **7873** (+ **9018**
construction) · TCP Keepalive **7828** · Padding **7830** (+ policy **8467**) · CHAIN **7901** ·
Key-Tag **8145** · EDE **8914** · Report-Channel **9567** · ZONEVERSION **9660** ·
Update-Lease **9664** · LLQ **8764** · MQTYPE **10029**.

## 4. DNSSEC

| RFC | Title | Status / relationship |
|---|---|---|
| 4033/4034/4035 | DNSSEC intro / records / protocol | PS; updated by 6014, 6840, 8198, 9077, 9520, 9824, 9905 |
| 6840 | DNSSEC Clarifications and Implementation Notes | PS — **read with 4033–4035** |
| 9364 | DNSSEC (overview BCP) | BCP; single entry point |
| 5155 | NSEC3 | PS; updated by 6840, 9077, 9157, 9276, 9905 |
| 9276 | NSEC3 Parameter Guidance | BCP; iterations=0, empty salt, EDE 27 |
| 9077 | NSEC and NSEC3: TTLs and Aggressive Use | PS |
| 8198 | Aggressive Use of DNSSEC-Validated Cache | PS |
| 9824 | Compact Denial of Existence (NXNAME) | PS (2025); updates 4034/4035 |
| 4470 | Minimally Covering NSEC / online signing | PS |
| 7129 | Authenticated Denial of Existence (explainer) | Info |
| 9904 | DNSSEC Algorithm Recommendation Update Process | PS; **obsoletes 8624**; IANA registry now canonical |
| 9905 | Deprecating SHA-1 in DNSSEC Signature Algorithms | PS; updates 4034/5155 |
| 9906 | Deprecate ECC-GOST | PS |
| 9157 | Revised IANA Considerations for DNSSEC | PS; updated by 9904 |
| 3110/5702/6605/8080 | RSA / RSA-SHA2 / ECDSA / EdDSA key & signature formats | PS |
| 9558 / 9563 | GOST-2012 / SM2-SM3 | Info (MAY) |
| 9718 | DNSSEC Trust Anchor Publication for the Root Zone | Info; obsoletes 7958; data.iana.org formats |
| 5011 | Automated Updates of DNSSEC Trust Anchors | **Internet Standard** |
| 9609 | Priming Queries | BCP; obsoletes 8109 |
| 8509 | Root Key Trust Anchor Sentinel | PS |
| 8145 | Signaling Trust Anchor Knowledge (key-tag) | PS |
| 7646 | Negative Trust Anchors | Info |
| 7344 / 8078 / 9615 / 9975 / 10026 | CDS/CDNSKEY automation chain (incl. RFC 9615 authenticated bootstrapping; 9975 consistency; 10026 parental-agent ops) | PS/BCP |
| 7583 | Key Rollover Timing | Info |
| 6781 | DNSSEC Operational Practices v2 | Info |
| 8901 | Multi-Signer DNSSEC Models | Info |
| 4431 / 5074 / 8749 | DLV (define/use/retire) | Historic — do not implement |
| 9102 | TLS DNSSEC Chain Extension | Experimental |

## 5. Authentication of messages

| RFC | Title | Status |
|---|---|---|
| 8945 | TSIG | **Internet Standard**; obsoletes 2845, 4635 |
| 4868 | HMAC-SHA truncated TSIG algorithm names | PS |
| 3645 | GSS-TSIG | PS |
| 2930 | TKEY | PS |
| 2931 | SIG(0) | PS (still the current SIG(0) spec) |
| 3007 | Secure Dynamic Update | PS |

## 6. Zone management & operations

| RFC | Title | Status |
|---|---|---|
| 5936 | AXFR | PS |
| 1995 | IXFR | PS; updated by 9103 |
| 1996 | NOTIFY | PS |
| 9859 | Generalized DNS Notifications (+DSYNC RR) | PS (2025) |
| 2136 | Dynamic Update | PS |
| 7477 | CSYNC (child-to-parent sync) | PS; updated by 9975 |
| 8976 | ZONEMD | PS |
| 9432 | Catalog Zones | PS |
| 9471 | Glue Requirements in Referral Responses | PS; updates 1034 |
| 2181 | (also) glue/RRset-TTL/delegation clarifications | PS |
| 4592 | Wildcards | PS |
| 6672 | DNAME | PS |
| 2317 | Classless IN-ADDR.ARPA delegation | BCP |
| 2182 | Selection/Operation of Secondary Servers | BCP |
| 9606 | DNS Resolver Information (RESINFO) | PS |
| 9567 | DNS Error Reporting | PS |
| 9664 | EDNS Leases on Updates | PS |
| 9704 | Local DNS Authority (split horizon) | PS |

## 7. Resolver behavior & privacy

| RFC | Title | Status |
|---|---|---|
| 9520 | Negative Caching of Resolution Failures | PS; updates 2308/4035/4697 |
| 8767 | Serving Stale Data | PS |
| 9156 | QNAME Minimisation | PS; obsoletes 7816 |
| 4697 | Observed DNS Resolution Misbehavior | BCP |
| 4074 | AAAA misbehavior against IPv4-only servers | Info |
| 9199 | Large Authoritative Server Operators | Info |
| 8906 | Failure to Communicate (server hygiene) | BCP |
| 8806 | Running a Root Server Local to a Resolver | Info |
| 7793 | 100.64/10 in locally-served zones | BCP |
| 10001 | DNS Transport in Mixed IPv4/IPv6 | BCP; obsoletes 3901 |
| 9076 | DNS Privacy Considerations | Info; obsoletes 7626 |
| 8932 | Recommendations for DNS Privacy Service Operators | BCP |
| 7871 | EDNS Client Subnet | Info |

## 8. Special namespaces & IDN

| RFC | Title | Status |
|---|---|---|
| 6761 | Special-Use Domain Names | PS |
| 6303 | Locally Served DNS Zones | BCP |
| 7686 | .onion | PS |
| 8375 | home.arpa | PS |
| 8880 | ipv4only.arpa | PS |
| 2606 | Reserved Top-Level DNS Names | BCP |
| 5890/5891/5892/5893/5895 | IDNA2008 framework/protocol/tables/bidi/mapping | PS/Info |
| 3492 | Punycode | PS |
| 9233 | IDNA2008 and Unicode 12.0.0 (derived-tables process) | PS |
| 8753 | IDNA review for new Unicode | PS |
| 6762 / 6763 | mDNS / DNS-SD | PS |
| 8552 / 8553 | Underscored node-name registry / attrleaf fixes | BCP |

## 9. Service binding & adjacent

| RFC | Title | Status |
|---|---|---|
| 9460 | SVCB and HTTPS | PS |
| 9848 | ECH bootstrap via SVCB `ech` | PS |
| 9540 | `ohttp` SvcParam (Oblivious HTTP) | PS |
| 10088 | `pvd` SvcParam (proxy configurations in PvDs) | PS |
| 8765 / 8766 / 8764 / 9665 | DNS Push / Discovery Proxy / Apple LLQ (historic context) / SRP | PS/Info |
| 6147 / 7050 | DNS64 / IPv4-only hosts discovery | PS |

## 10. IANA registries (canonical numbers — subscribe to updates)

- DNS parameters (classes, RR types, opcodes, RCODEs, label types, EDNS options, header flags,
  DSO types, EDE codes, ZONEMD schemes/hashes, cookie methods, catalog-zone properties,
  resolver-info keys, underscored names, CSYNC flags, ZONEVERSION types, DoQ error codes):
  <https://www.iana.org/assignments/dns-parameters/>
- DNSSEC algorithm numbers: <https://www.iana.org/assignments/dns-sec-alg-numbers/>
- DS RR digest algorithms: <https://www.iana.org/assignments/ds-rr-types/>
- TSIG algorithm names: <https://www.iana.org/assignments/tsig-algorithm-names/>
- SVCB SvcParamKeys: <https://www.iana.org/assignments/dns-svcb/>
- SSHFP parameters: <https://www.iana.org/assignments/dns-sshfp-rr-parameters/>

## 11. Non-RFC resources

- **UTS #46** (Unicode IDNA Compatibility Processing) — the mapping tables for lookup; needed for
  real-world IDNA: <https://unicode.org/reports/tr46/>
- **Root zone file** (test corpus): <https://www.internic.net/domain/root.zone>
- **Root trust anchors** (XML + text): <https://data.iana.org/root-anchors/>
- **DNS Flag Day** (EDNS/UDP operational consensus): <https://www.dnsflagday.net/>
- **Zonemaster** (domain/zone testing): <https://zonemaster.net/>
- **DNSViz** (DNSSEC analysis): <https://dnsviz.net/>
- **dnscheck.tools** (resolver/viewpoint checks): <https://dnscheck.tools/>
- **ICANN CZDS** (TLD zone data for corpora): <https://czds.icann.org/>
- Test zones worth embedding: `dnssec-failed.org` (known-bogus), `dnssec.works` (known-good);
  prefer building local fixtures from RFC examples and the root zone for reproducibility.
- **BIND ARM** (master-file `$GENERATE` etc. de-facto syntax), **NSD/Knot docs** — interop targets
  for zone files and XFR behavior.

## 12. Deprecated / historic — explicitly do NOT build on these

MD/MF/MB/MG/MR/MINFO (1035, obsolete) · WKS (1035, deprecated) · GPOS (1712, deprecated) ·
NSAP/NSAP-PTR (1348/1637/1706, historic) · A6/bitstring labels (2874/2673, historic) · NXT
(2535, obsoleted by NSEC) · old DNSSEC (2065/2535, obsoleted by 4033–4035) · IQUERY (3425,
historic) · DLV (4431/5074, historic via 8749) · LLMNR (4795, historic) · IDNA2003/nameprep
(3490/3491, obsoleted by IDNA2008) · DNSSEC Lookaside in any form.
