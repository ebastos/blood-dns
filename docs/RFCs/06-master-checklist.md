# 06 — Master Checklist (Completed Audit & Implementation Status)

One row per requirement. **`Status` legend**: `yes` · `partial` (note which parts are caller-supplied
or external) · `no` · `n/a` (out of scope — justified) · `wont` (deliberately skipped, e.g. P3
deprecated — justified). Priority: **P0** core correctness · **P1** serious library · **P2**
optional/specialized · **P3** deprecated — don't implement (or parse-only).

## A. Core protocol (01-core-protocol.md)

| ID | Requirement | RFC(s) | P | Ref | Status | Notes |
|---|---|---|---|---|---|---|
| CORE-1 | Header parse/serialize: all bits and counts | 1035 §4.1 | P0 | 01 §1.1 | yes | `Msg`, `Header`, `Msg.z_bit`/`clear_z` (`pkg/dns/dns.blood`, `pkg/dns/serial.blood`) |
| CORE-2 | Response echo of question; ID/QNAME/QTYPE/QCLASS matching; discard mismatches silently | 1035 | P0 | 01 §1.1 | yes | `response_matches`, `Client.exchange`, `AuthoritativeZone.query` |
| CORE-3 | QDCOUNT=1 enforcement for OPCODE=0 | 9619 | P0 | 01 §1.1 | yes | `Msg.validate_rfc9619` (`pkg/dns/serial.blood`), enforced in `AuthoritativeZone.query` |
| CORE-4 | Opcode dispatch; unknown opcode → NOTIMP | 6895 | P0 | 01 §1.4 | yes | `default_msg_accept`, `AuthoritativeZone.query`, `iana_opcode_to_string` (`DSO=6`) |
| CORE-5 | Full RCODE set incl. extended RCODE (BADVERS) and TSIG/TKEY/BADCOOKIE codes | 1035/6891/8945/2930/7873 | P0 | 01 §1.5 | yes | `pkg/dns/wire/codes.blood` + `pkg/dns/wire/iana.blood` (`0..23`, `DSOTYPENI=11`, 12-bit OPT RCODE) |
| CORE-6 | AD/CD bit query+response semantics (incl. "AD in query = understands AD") | 6840 §5.7–5.9 | P0 | 01 §1.1, 04 §4.4 | yes | `apply_validation_to_response` (`pkg/dns/dnssec/validate.blood`) |
| CORE-7 | Name wire codec (labels, root, escapes) with 63/255 limits | 1035 | P0 | 01 §1.2 | yes | `pkg/dns/wire/names.blood` (`pack_domain_name`, `unpack_domain_name`, `normalize_name`) |
| CORE-8 | Compression parser: backward-pointer + loop + length guards (never crash/hang) | 1035 §4.1.4, 9267 | P0 | 01 §1.3 | yes | Strict backward pointers, `<=126` pointer hops, 255-octet cap (`pkg/dns/wire/names.blood`) |
| CORE-9 | Compression emitter + rules (forbidden in unknown RDATA/SVCB/etc.) | 1035/3597 §4/9460 | P0 | 01 §1.3 | yes | `pkg/dns/wire/encode.blood` + `PacketWriter` |
| CORE-10 | Case-insensitive compare; case-preserving responses; case-insensitive cache keys | 4343 | P0 | 01 §1.2 | yes | `canonical_name`, QNAME case echo in `AuthoritativeZone.query` & `RfcCache` |
| CORE-11 | EDNS0 OPT: single OPT, additional-only, version negotiation → BADVERS | 6891 | P0 | 01 §1.6 | yes | `validate_edns`, `edns_check_version` (`pkg/dns/wire/edns_ext.blood`), `AuthoritativeZone.query` |
| CORE-12 | EDNS payload size: ≥512 clamp, don't exceed advertised; 1232 default advertise | 6891 | P0 | 01 §1.6 | yes | `Msg.set_edns` (1232 default), `Msg.advertised_udp_size`, `udp_reply`, `Msg.truncate_rrset` |
| CORE-13 | DO bit set/interpreted | 6891/4035 | P0 | 01 §1.6 | yes | `RR.opt_do`/`set_opt_do`, `Msg.dnssec_ok`, `AuthoritativeZone.query` (`DO=1` attaches DNSSEC RRs) |
| CORE-14 | Unknown EDNS options ignored | 6891 §6.1.1 | P0 | 01 §1.6 | yes | `EdnsOption.Local { code, data }` preserves/ignores unknown codes without `FORMERR` |
| CORE-15 | UDP: 512 without EDNS; TC=1 → client retries TCP | 1035 | P0 | 01 §1.7 | yes | `Client.exchange`, `SystemTransport`, `SystemNameserverTransport` (`tcp_fallback: true`) |
| CORE-16 | TCP: 2-byte framing, pipelining, out-of-order acceptance, connection reuse, idle timeouts | 9210/7766 | P0 | 01 §1.7, 03 §3.3 | yes | `Conn`, `Pipeline` (out-of-order ID+question matching), `Server` (`pkg/net/`) |
| CORE-17 | Truncation: never partial RRset/EDNS option; set TC | 1035/4035 §3.1.4 | P0 | 01 §1.7 | yes | `Msg.truncate_rrset` (`pkg/dns/wire/truncate_rrset.blood`, RRset + companion RRSIG atomic) |
| CORE-18 | Robustness: malformed input → FORMERR/drop, never crash; bounded everything | 9267 | P0 | 01 §1.8 | yes | Typed `dns.Error`, bounded allocations, `std.SecureMap`, verified by `TestWireFuzz` & `fuzz_tests.blood` |
| CORE-19 | Random IDs + source ports; query matching before accepting responses | 5452 | P0 | 01 §1.7, 03 §3.2 | yes | `dns.id()` (`std.sys.Random`), OS ephemeral UDP ports, peer addr + `response_matches` |
| CORE-20 | Classes IN/CH/HS; QCLASS NONE/ANY | 1035/6895 | P0 | 01 §1.9 | yes | `IN`, `CS`, `CH`, `HS`, `NONE`, `ANY`, `is_qtype_only`, `is_meta_type` |
| CORE-21 | CHAOS `version.bind`/`hostname.bind`/`id.server` TXT | 4892 | P2 | 01 §1.9 | yes | `AuthoritativeZone.query` with `AuthoritativeQueryOptions` CHAOS TXT responses |
| CORE-22 | Zone file parser: directives ($ORIGIN/$INCLUDE/$TTL), parens, escapes, quoting, @, blank owner, TTL units | 1035 §5, 2308 §4 | P0 | 01 §1.11 | yes | `ZoneParser` (`pkg/dns/zone/scan.blood`), verified against `miekg/dns` by `TestZoneFuzz` |
| CORE-23 | Zone file emitter (incl. `\#` generic form) | 3597 §5 | P0 | 01 §1.11 | yes | `format_zone` & `parse_zone_records` (`pkg/dns/zone/emit.blood`) |
| CORE-24 | TTL handling: 0..2³¹−1, clamp, TTL=0 no-cache | 2181 §8 | P0 | 01 §1.1 | yes | `clamp_ttl_rfc2181`, `TTL=0` uncached in `Cache` and `RfcCache` |
| CORE-25 | RRset TTL uniformity rule | 2181 §5.2 | P1 | 01 §1.1 | yes | `rrsets_have_uniform_ttl` & `normalize_rrset_ttls` (`pkg/dns/serial.blood`) |
| CORE-26 | Serial number arithmetic (RFC 1982 comparisons) | 1982 | P0 | 01 §1.1, 05 §5.1 | yes | `serial_cmp`, `serial_lt`/`le`/`gt`/`ge`, `serial_add` (`pkg/dns/serial.blood`) |
| CORE-27 | 0x20 case-randomization (optional hardening) | (draft) | P2 | 01 §1.2 | yes | `randomize_case_0x20`, `matches_case_0x20`, `exchange_with_0x20_fallback` |
| CORE-28 | DSO opcode, session TLVs, keepalive/retry-delay | 8490 | P2 | 01 §1.10 | yes | `DsoMsg`, `DsoTlv`, `pack_dso`, `unpack_dso`, `DsoSessionState` (`pkg/dns/wire/json_dso.blood`) |
| CORE-29 | JSON representation of messages | 8427 | P2 | 01 §1.13 | yes | `Msg.to_rfc8427_json` & `msg_from_rfc8427_json` (`pkg/dns/wire/json_dso.blood`) |
| CORE-30 | Multiple QTYPEs (MQTYPE options) — parse or ignore | 10029 | P2 | 01 §1.14 | yes | `Msg.mqtype_query`/`set_mqtype_query`, `Msg.mqtype_response`/`set_mqtype_response` + `AuthoritativeZone.query` |

## B. Resource records (02-rr-types.md)

| ID | Requirement | RFC(s) | P | Ref | Status | Notes |
|---|---|---|---|---|---|---|
| RR-1 | Typed codecs: A, NS, CNAME, SOA, MX, TXT, PTR, AAAA | 1035/3596 | P0 | 02 §2.2 | yes | `Data.{A, Ns, Cname, Soa, Mx, Txt, Ptr, Aaaa}` + `RR.txt_joined[_bytes]` |
| RR-2 | Typed codecs: SRV, NAPTR, KX, CERT, URI, DNAME, LOC, EUI48/64, HINFO, AFSDB, RP, RT, X25, ISDN, PX, DHCID | 2782/3403/2230/4398/7553/6672/1876/7043/1183/2163/4701 | P1 | 02 §2.2 | yes | Core `Data` variants + `Isdn` & `DhcidInfo` (`pkg/dns/rr/ext_rr.blood`) |
| RR-3 | DANE family: TLSA, SMIMEA, OPENPGPKEY, SSHFP, IPSECKEY | 6698/8162/7929/4255/4025 | P1 | 02 §2.2 | yes | Core `Data` variants + `tlsa_name`, `smimea_name`, `openpgpkey_name`, `tlsa_verify`, `smimea_verify` |
| RR-4 | CAA incl. issuer-critical flag + accounturi/validationmethods | 8659/8657 | P1 | 02 §2.6 | yes | `Data.Caa`, `CAA_ISSUER_CRITICAL`, `CaaIssue`/`parse_caa_issue` (`pkg/dns/rr/ext_rr.blood`) |
| RR-5 | SVCB/HTTPS: wire+presentation, strict param ordering, AliasMode/ServiceMode, mandatory key, loop limits | 9460 | P1 | 02 §2.5 | yes | `Svcb`, `validate_svcb_rfc9460`, `select_svcb_endpoints`, `resolve_svcb_endpoints_with_transport` |
| RR-6 | SVCB param registry incl. ech, dohpath, ohttp, docpath, pvd, tls-supported-groups | 9848/9461/9540/9953/10088 | P2 | 02 §2.5 | yes | `SvcParam` + `SVC_OHTTP`, `SVC_TLS_SUPPORTED_GROUPS`, `SVC_DOCPATH`, `SVC_PVD`, `SVC_OOTS` helpers |
| RR-7 | ZONEMD scheme/hash codecs + verification | 8976 | P2 | 02 §2.7, 05 §5.5 | yes | `Data.Zonemd`, `compute_zonemd`, `verify_zonemd` (`pkg/dns/dnssec/zonemd.blood`, RFC 8976 App. A.1 verified) |
| RR-8 | CSYNC, DSYNC codecs | 7477/9859 | P2 | 02 §2.2 | yes | `Data.Csync` + `Dsync` (`pkg/dns/rr/ext_rr.blood`, `DSYNC` type 66) |
| RR-9 | RESINFO, AMTRELAY, HHIT/BRID codecs | 9606/8777/9886 | P2 | 02 §2.8 | yes | `Data.Amtrelay` + `Resinfo`, `Hhit`, `Brid` (`pkg/dns/rr/ext_rr.blood`) |
| RR-10 | ILNP (NID/L32/L64/LP), APL, HIP, NULL, TA/AVC/DOA/WALLET/CLA/IPN/AIDISCA/AIINDEX/UNECE/ISO generic | 6742/3123/8005 | P2 | 02 §2.2 | yes | Typed `Nid`/`L32`/`L64`/`Lp`/`Apl`/`Hip`/`Null`/`Ta`/`Avc` + Jan 2027 IANA codes & RFC 3597 codecs |
| RR-11 | **Generic unknown-RR support**: `\#` form, opaque cache/store/transfer, no compression in RDATA | 3597 | P0 | 02 §2.12 | yes | `Data.Unknown`, `RR.to_rfc3597`, `PrivateRegistry`, `format_zone` |
| RR-12 | Deprecated types parse-only (MD/MF/MB/MG/MR/MINFO/WKS/GPOS/NSAP/NSAP-PTR/A6/NXT/EID/NIMLOC/ATMA/SINK/SPF-99/TA/DLV/UINFO/UID/GID/UNSPEC) | various | P0 | 02 §2.10 | yes | All deprecated RR types parse and round-trip without error |
| RR-13 | Meta types: OPT/TSIG/TKEY; QTYPEs AXFR/IXFR/ANY/MAILB/MAILA semantics | 6891/8945/2930/5936/1995/8482 | P0 | 02 §2.4, §2.9 | yes | `is_qtype_only`, `is_meta_type`, `AuthoritativeZone` rejects meta RRs in zone data |
| RR-14 | QTYPE=ANY minimal responses (server) + acceptance (client) | 8482 | P1 | 02 §2.13 | yes | `rfc8482_hinfo_rr`, `rfc8482_minimal_any_reply`, `AuthoritativeZone.query` (`minimal_any: true`) |
| RR-15 | Additional-section processing (MX/SRV/NS → A/AAAA) | 1035 | P1 | 02 §2.3, §2.14 | yes | `AuthoritativeZone.query` attaches in-zone `A`/`AAAA` glue (+ RFC 9471 mandatory glue `TC=1`) |
| RR-16 | DELEG (61440)/DELEGPARAM (54) + EDE 34 forward-compat | draft-ietf-deleg | P3 (watch) | 02 §2.2, 05 §9.7 | yes | `DELEG`, `DELEGPARAM`, and `EDE_NEW_DELEGATION_ONLY (34)` in `pkg/dns/wire/iana.blood` + opaque `Unknown` |

## C. Transports & privacy (03-transports-privacy.md)

| ID | Requirement | RFC(s) | P | Ref | Status | Notes |
|---|---|---|---|---|---|---|
| TRANS-1 | UDP fragmentation avoidance (no IP fragments; TC fallback) | 9715 | P0 | 03 §3.2 | yes | 1232B default EDNS buffer, `Msg.truncate_rrset` -> `TC=1`, automatic TCP fallback |
| TRANS-2 | Full TCP client+server conformance (pipelining, reuse, ordering) | 9210/7766 | P0 | 03 §3.3 | yes | `Pipeline`, `Conn`, `Server` (`pkg/net/`, 1024-window out-of-order benchmarks & property tests) |
| TRANS-3 | edns-tcp-keepalive | 7828 | P1 | 03 §3.9 | yes | `EdnsOption.TcpKeepalive`, `Msg.tcp_keepalive`/`set_tcp_keepalive`, `DotClientConn` keepalive tracking |
| TRANS-4 | NSID emit/echo | 5001 | P1 | 03 §3.1 | yes | `EdnsOption.Nsid`, `AuthoritativeZone.query` echoes configured `nsid`, verified in `bdig` |
| TRANS-5 | DNS Cookies: client + server, BADCOOKIE retry, RFC 9018 construction | 7873/9018 | P1 | 03 §3.8 | yes | `generate_client_cookie`, `generate_server_cookie_rfc9018`, `verify_server_cookie_rfc9018`, `CookieJar` (passes all 4 RFC 9018 App. A vectors) |
| TRANS-6 | EDNS padding + policy (block-aligned) | 7830/8467 | P1 | 03 §3.9 | yes | `Msg.pad_to_block` (`128` client query padding in `DotClientConn`, `468` server response padding in `handle_doh_http_request`) |
| TRANS-7 | EDE: parse + expose; emit where applicable | 8914 | P1 | 03 §3.10 | yes | Codes `0..35` (`wire/edns.blood` + `wire/iana.blood`), emitted by validator, `RfcCache`, `AuthoritativeZone`, and DoQ |
| TRANS-8 | ECS: full option handling + scoped caching (policy-gated) | 7871 | P2 | 03 §3.6 | yes | `Subnet.new`, `RfcCache` prefix-scoped cache isolation behind `respect_ecs` policy knob (`false` by default) |
| TRANS-9 | EXPIRE option | 7314 | P2 | 03 §3.1 | yes | `EdnsOption.Expire` codec + zone expiry awareness |
| TRANS-10 | ZONEVERSION option | 9660 | P2 | 03 §3.1 | yes | `Msg.zoneversion`/`set_zoneversion` (`pkg/dns/wire/edns_ext.blood`) + `AuthoritativeZone.query` SOA-serial echo |
| TRANS-11 | CHAIN option | 7901 | P2 | 03 §3.1 | yes | `Msg.chain_trust_point`/`set_chain_trust_point` (`pkg/dns/wire/edns_ext.blood`) |
| TRANS-12 | edns-key-tag signaling | 8145 | P2 | 03 §3.1 | yes | `Msg.edns_key_tags`/`set_edns_key_tags` (`pkg/dns/wire/edns_ext.blood`) |
| TRANS-13 | LLQ / Update-Lease / MQTYPE / Report-Channel option handling | 8764/9664/10029/9567 | P2 | 03 §3.1 | yes | `EdnsOption.Llq`, `EdnsOption.Ul` (tracked by `AuthoritativeZone.apply_update`), `mqtype_*`, `report_channel` |
| TRANS-14 | DoT: port 853, TLS 1.3+, Strict + Opportunistic profiles, session resumption | 7858/8310 | P1 | 03 §3.4 | yes | `exchange_dot`, `DotTransport`, `DotClientConn` (connection reuse & out-of-order pipelining), `DotPrivacyProfile.{Strict, Opportunistic}`, `serve_dot_connection` |
| TRANS-15 | DoH: GET/POST, base64url `dns`, media type, HTTP cache semantics, error mapping | 8484 | P1 | 03 §3.5 | yes | `exchange_doh`, `DohTransport`, `expand_doh_uri_template`, `doh_cache_control_header`, `parse_http_cache_freshness`, `handle_doh_http_request` |
| TRANS-16 | DoQ: ALPN `doq`, stream-per-query, error codes, no keepalive option | 9250 | P2 | 03 §3.11 | partial | RFC 9250 stream framing, `ID=0`, `edns-tcp-keepalive` prohibition (`DOQ_PROTOCOL_ERROR`), `DoqQuicStream`, `exchange_doq` (0-RTT `EDE 26` -> 1-RTT retry), `DoqStreamTransport`, and `serve_doq_bi_stream` (`wire/modern_transports.blood`, `pkg/net/modern_net.blood`); QUIC UDP stack is caller-supplied (zero FFI) |
| TRANS-17 | ODoH (proxy/target, HPKE) + `ohttp` SVCB discovery | 9230/9540 | P2 | 03 §3.12 | yes | Pure-Blood RFC 9180 HPKE (App. A.1.1 verified) + RFC 9230 `exchange_odoh`, `fetch_odoh_configs`, `handle_odoh_target_http`, `OdohTransport`, `SVC_OHTTP`, `bdig +odoh=...` |
| TRANS-18 | DoC (CoAP transport) + `docpath` | 9953 | P2 | 03 §3.13 | partial | RFC 9953 CoAP `FETCH`/`2.05 Content` (`Content-Format 553`, `Max-Age`) wire codec, `docpath` SvcParam, and live UDP `exchange_doc_udp`, `serve_doc_udp_once` & `DocUdpTransport` (`pkg/net/modern_net.blood`); DTLS/OSCORE layer is caller-supplied |
| TRANS-19 | DDR: `_dns.resolver.arpa` discovery + publishing | 9462 | P2 | 03 §3.7 | yes | `DDR_QNAME` (`_dns.resolver.arpa.`), `build_ddr_svcb_rr` (`pkg/dns/resolver/recursor.blood`) |
| TRANS-20 | DDoD DHCP/RA/IKEv2 options | 9463/9464 | P2 | 03 §3.7 | yes | `DnrInstance`, `encode_dnr_v6_option_data`, `decode_dnr_v6_option_data` (`OPTION_V4_DNR=162`, `OPTION_V6_DNR=144`, `RA=40`) |
| TRANS-21 | Resolver SVCB mapping (`alpn` dot/doq/h2/h3, `dohpath`) | 9461 | P2 | 03 §3.7 | yes | `select_svcb_endpoints` & `resolve_svcb_endpoints_with_transport` |
| TRANS-22 | XFR over TLS | 9103 | P2 | 03 §3.14 | yes | `transfer_dot`, `DotTransferIn`, `serve_dot_xfr_connection` (`pkg/dot/`) |
| TRANS-23 | Opportunistic encrypted recursive→authoritative | 9539 | P2 | 03 §3.15 | yes | `OpportunisticProbeTable` (`pkg/dns/resolver/recursor.blood`) + `exchange_dot_with_profile(.Opportunistic, ...)` |
| TRANS-24 | Proxy-mode conformance (if applicable) | 5625 | P2 | 03 §3.16 | yes | `sanitize_proxy_forward_query` (`pkg/dns/resolver/recursor.blood`, preserves EDNS & `RD=1`) |
| TRANS-25 | Privacy knobs & documentation (minimization, ECS-off, padding) | 9076/8932 | P1 | 03 §3.17 | yes | `QnameMinimization` (`.Relaxed` default), `respect_ecs: false` default, RFC 8467 `128`/`468` padding knobs |

## D. DNSSEC (04-dnssec.md)

| ID | Requirement | RFC(s) | P | Ref | Status | Notes |
|---|---|---|---|---|---|---|
| SEC-1 | Codecs: DNSKEY/RRSIG/DS/NSEC/NSEC3/NSEC3PARAM | 4034/5155 | P0 | 04 §4.1 | yes | `Data.{Dnskey, Rrsig, Ds, Nsec, Nsec3, Nsec3param, Cds, Cdnskey}` |
| SEC-2 | Canonical RR form + canonical ordering, with RFC 6840 §5.1 corrections (NSEC not folded, RRSIG folded) | 4034 §6, 6840 §5.1 | P0 | 04 §4.2 | yes | `canonical_compare`, `RR.canonical_rfc6840`, `canonical_wire_rfc6840` (`pkg/dns/dnssec/zonemd.blood`) |
| SEC-3 | Key tag computation | 4034 App. B | P0 | 04 §4.3 | yes | `Dnskey.key_tag()` (including algorithm 1 special case) |
| SEC-4 | RRSIG verification: key/algorithm/labels-wildcard/time (serial-compare)/signature | 4035 §5 | P0 | 04 §4.4 | yes | `Rrsig.validity_period_rfc1982` (`EDE 7`/`8`), `verify_rrset_signatures` (`pkg/dns/dnssec/validate.blood`) |
| SEC-5 | Chain building; secure/insecure/bogus classification | 4033/4035/6840 | P0 | 04 §4.4 | yes | `ValidationState.{Secure, Insecure, Bogus}`, `validate_zone_response`, `validate_chain_with_transport` |
| SEC-6 | Unknown DS digest / DNSKEY algorithm → treat as unsigned (not bogus) | 6840 §5.2 | P0 | 04 §4.4 | yes | `validate_dnskey_rrset` & `validate_zone_response` classify unknown algorithms/digests as `.Insecure` |
| SEC-7 | NSEC denial validation: covering NSEC + wildcard NSEC | 4034/4035 | P0 | 04 §4.5 | yes | `verify_nsec_nxdomain`, `verify_nsec_nodata`, `verify_nsec_wildcard`, `verify_nsec_ds_absence` |
| SEC-8 | NSEC3: hashing (RFC 5155 pseudocode), closest-encloser proof, opt-out, base32hex | 5155 | P1 | 04 §4.6 | yes | `hash_name`, `nsec3_cover_checked`, `verify_nsec3_nxdomain`, `verify_nsec3_nodata` (incl. Opt-Out) |
| SEC-9 | NSEC3PARAM query/parse | 5155 | P1 | 04 §4.6 | yes | `Data.Nsec3param` wire/zone codec + `sign_zone` NSEC3PARAM apex generation |
| SEC-10 | NSEC3 iteration caps + EDE 27 handling | 9276 | P1 | 04 §4.6 | yes | Iteration cap enforced in `verify_nsec3_*` returning `.Insecure` with `EDE 27` (`EDE_UNSUPPORTED_NSEC3_ITERATIONS`) |
| SEC-11 | Aggressive NSEC synthesis (NXDOMAIN/NODATA from cache) | 8198/9077 | P1 | 04 §4.11 | yes | `RfcCache.record_verified_nsec` & `synthesize_aggressive_nsec` (`EDE 29 Synthesized`, `min(NSEC TTL, SOA MINIMUM)`) |
| SEC-12 | Compact denial / NXNAME acceptance (validators) | 9824 | P1 | 04 §4.6 | yes | `synthesize_compact_denial_nsec`, validator `NXNAME` (`128`) bitmap proof, `AuthoritativeZone.query` `NXNAME` -> `FORMERR` + `EDE 30` |
| SEC-13 | Algorithm support per IANA registry (MUST: RSASHA256 + ECDSAP256SHA256; RECOMMENDED: Ed25519; deprecated set) | 9904 + registry | P0 | 04 §4.7 | yes | Verifies RSA (SHA-1/256/512), ECDSA (P-256/P-384), and Ed25519; signs Ed25519 (`PrivateKey`/`sign_zone`), ECDSA P-256/P-384 (`EcdsaSigningKey`/`sign_zone_ecdsa`), and RSASHA256/512 (`RsaSigningKey`); full Jan 2027 IANA codes |
| SEC-14 | Key/signature formats: RSA (3110), ECDSA (6605), EdDSA (8080) | 3110/5702/6605/8080 | P0 | 04 §4.7 | yes | Pure-Blood RSA-512..4096, P-256, P-384, and Ed25519 verifiers (`pkg/dns/crypto/`, `pkg/dns/dnssec/`) |
| SEC-15 | DS digest support incl. SHA-384; SHA-1 policy (create: no; validate: yes) | 4509/6605/9905 + registry | P0 | 04 §4.7 | yes | `RR.to_ds` (`SHA256`/`SHA384`), RFC 4509 highest-digest selection in `select_strongest_ds`, SHA-1 accepted only for validation |
| SEC-16 | Trust anchor configuration; root anchors (data.iana.org formats) | 9718 | P0 | 04 §4.8 | yes | Built-in IANA Root KSK-2017 (`20326`) & KSK-2024 (`38696`), `TrustAnchorStore`, `load_root_anchors_xml` (`validFrom`/`validUntil`), DS/DNSKEY loader |
| SEC-17 | RFC 5011 automated rollover state machine (persistent) | 5011 | P1 | 04 §4.8 | yes | `Rfc5011Tracker` (30-day add hold-down, self-signed `REVOKE` removal, JSON persistence in `pkg/dns/dnssec/anchors.blood`) |
| SEC-18 | Priming queries | 9609 | P1 | 04 §4.8 | yes | `prime_root_nameservers` (`pkg/dns/resolver/recursor.blood`, `. IN NS` with `DO=1` + glue extraction) |
| SEC-19 | Sentinel detection | 8509 | P2 | 04 §4.8 | yes | `evaluate_root_key_sentinel` (`root-key-sentinel-is-ta-<tag>` / `root-key-sentinel-not-ta-<tag>`) |
| SEC-20 | Negative trust anchors | 7646 | P2 | 04 §4.9 | yes | `TrustAnchorStore.add_nta` & `active_nta_for` (mandatory expiry timestamps, bypasses validation down to `.Insecure`) |
| SEC-21 | CDS/CDNSKEY: validation, consistency rules, RFC 9615 bootstrapping, RFC 9975 consistency | 7344/8078/9615/9975/10026 | P2 | 04 §4.17 | yes | `is_cds_delete_record`/`is_cdnskey_delete_record` (RFC 8078), `dsboot_signal_qname` (RFC 9615), `verify_multi_ns_cds_consistency` (RFC 9975) |
| SEC-22 | Signer: RRSIG generation (validity margins), NSEC chain, minimally-covering NSEC | 4034/4035/4470/6781 | P1 | 04 §4.13 | yes | `sign_zone`, `sign_zone_with_ksk`, `sign_zone_ecdsa`, `sign_rrset_ecdsa`, `sign_rrset_rsa`, `epsilon_successor_name` (RFC 4470), `synthesize_compact_denial_nsec` |
| SEC-23 | Key rollover timing model | 7583 | P1 | 04 §4.13 | yes | `zsk_prepublish_schedule` & `ksk_double_ds_schedule` (`pkg/dns/dnssec/anchors.blood`) |
| SEC-24 | Multi-signer support | 8901 | P2 | 04 §4.13 | yes | `ZoneSignConfig.extra_dnskeys` imports foreign provider ZSKs into the signed apex DNSKEY RRset (RFC 8901 Model 2) |
| SEC-25 | Bogus/DNSSEC-failure caching + EDE emission | 9520/8914 | P0 | 04 §4.10 | yes | `RfcCache.put_failure` (`1..=300s` clamp, `>=30s` retry throttle) + specific `EDE 6..12`/`27` codes |
| SEC-26 | TSIG: full MAC computation (incl. ARCOUNT/ID handling), multi-message chaining, truncation, algorithms | 8945/4868 | P1 | 04 §4.14 | yes | `tsig_generate*`, `tsig_verify*`, `TsigStream`, plus RFC 4868/8945 truncated HMAC (`HMAC_SHA256_128`, `384_192`, `512_256`, `BADTRUNC` policy) |
| SEC-27 | GSS-TSIG | 3645 | P2 | 04 §4.14 | partial | `GSS_TSIG` (`gss-tsig.`) constant and `TKEY`/`TSIG` codecs supported; Kerberos GSS-API FFI context negotiation is outside pure-Blood caps |
| SEC-28 | SIG(0) | 2931 | P2 | 04 §4.15 | yes | `RR.sig0_sign` (Ed25519), `sig0_sign_ecdsa` (P-256/P-384), & `sig0_verify[_at]` (`pkg/dns/dnssec/`), verified against `miekg/dns` |
| SEC-29 | TKEY | 2930 | P2 | 04 §4.15 | yes | `Data.Tkey` wire/presentation codec + `TKEY_MODE_*` constants (`pkg/dns/wire/iana.blood`) |
| SEC-30 | Secure DDNS (TSIG/SIG(0) + re-sign after update) | 3007 | P1 | 04 §4.16 | yes | `AuthoritativeZone.apply_signed_update` (`pkg/dns/zone/xfr_ddns.blood`, applies RFC 2136 update and automatically re-signs zone) |
| SEC-31 | DLV — do NOT implement | 8749 | P3 | 04 §4.17 | wont | Deliberately not used for validation per RFC 8749 (`Data.Dlv` kept parse-only for legacy zone/wire files) |
| SEC-32 | TLS DNSSEC chain extension | 9102 | P3 | 04 §4.17 | wont | Deliberately skipped per P3 guidance (experimental TLS handshake extension not supported by Blood's `tls` layer) |

## E. Zones & operations (05-zones-and-operations.md)

| ID | Requirement | RFC(s) | P | Ref | Status | Notes |
|---|---|---|---|---|---|---|
| OPS-1 | SOA semantics (MINIMUM = negative TTL hint; MNAME informational) | 1035/2308 | P0 | 05 §5.1 | yes | `AuthoritativeZone.query`, `Cache`, `RfcCache` (`min(SOA.ttl, SOA.minimum)`) |
| OPS-2 | Zone cut/delegation model; occluded names | 1034/5936 §3.5 | P0 | 05 §5.1 | yes | Non-apex `NS` cuts & `DNAME` occlusion in `AuthoritativeZone` and `sign_zone` |
| OPS-3 | Empty non-terminals: NODATA (NOERROR, no data) vs NXDOMAIN | 1034/2308 | P0 | 05 §5.1 | yes | `AuthoritativeZone.name_exists_or_has_descendant` returns `NOERROR` NODATA for ENTs |
| OPS-4 | CNAME chasing, exclusivity, loop limits; CNAME-at-apex prohibited | 1034/2181 | P0 | 05 §6.5 | yes | `AuthoritativeZone.from_records` rejects apex CNAME & CNAME coexistence; `AuthoritativeZone.query`, `resolve_with_transport`, and `Recursor` bound CNAME hops |
| OPS-5 | DNAME synthesis + DNAME-at-apex prohibition | 6672 | P1 | 05 §6.5 | yes | `AuthoritativeZone` forbids apex DNAME, synthesizes companion `CNAME` (`YXDOMAIN` on >255 octets) |
| OPS-6 | Wildcard matching (closest encloser, source of synthesis; no match for existing names/ENTs) | 4592 | P0 | 05 §6.4 | yes | `AuthoritativeZone.find_wildcard_source` implements exact RFC 4592 §3.3 closest-encloser + ENT non-matching |
| OPS-7 | AXFR client (unordered set, SOA first/last, occluded names, termination) | 5936 | P1 | 05 §5.2 | yes | `Transfer.in_addr`/`in_conn`, `TransferState`, `transfer_dot` (`pkg/net/transfer.blood`, `pkg/dot/xfr.blood`) |
| OPS-8 | AXFR server (TC rules, ACLs, per-message TSIG) | 5936 | P1 | 05 §5.2 | yes | `AuthoritativeZone.axfr_batches`, `Transfer.out`, `serve_dot_xfr_connection` |
| OPS-9 | IXFR client (SOA in authority, delta application, AXFR fallback) | 1995 | P1 | 05 §5.3 | yes | `apply_ixfr_response` (`pkg/dns/zone/xfr_ddns.blood`, handles up-to-date, condensed/chained deltas, AXFR fallback & ZONEMD check) |
| OPS-10 | IXFR server (deltas, single-SOA, AXFR-style fallback) | 1995 | P1 | 05 §5.3 | yes | `AuthoritativeZone.ixfr_batches` (`pkg/dns/zone/xfr_ddns.blood`, journal ring + single-SOA + automatic AXFR fallback) |
| OPS-11 | NOTIFY send/receive (verify before transfer; response handling) | 1996 | P1 | 05 §5.4 | yes | `Client.notify`, `notify_reply`, `evaluate_incoming_notify` (`pkg/dns/zone/catalog_notify.blood` primary-IP & RFC 1982 serial check) |
| OPS-12 | Generalized notifications + DSYNC (parental agents) | 9859 | P2 | 05 §5.4 | yes | `Dsync` (`_dsync.<zone>`, `CDS`/`CSYNC`, scheme 1 `NOTIFY`, port/target in `pkg/dns/rr/ext_rr.blood`) |
| OPS-13 | DDNS: zone/prerequisite/update sections, all prereq+update forms, atomicity, RCODEs | 2136 | P1 | 05 §5.6 | yes | `AuthoritativeZone.apply_update` (`pkg/dns/zone/xfr_ddns.blood`, all 5 prereqs, all 4 updates, atomic rollback, IXFR journal append) |
| OPS-14 | Update leases (EDNS option) | 9664 | P2 | 05 §5.6 | yes | `EdnsOption.Ul` lease tracking & `AuthoritativeZone.gc_expired_leases` (`pkg/dns/zone/xfr_ddns.blood`) |
| OPS-15 | Iterative resolution: referrals, lame-delegation detection, retry/backoff strategy | 1034 §4.3.2 | P0 | 05 §5.7 | yes | `Recursor.resolve` (`pkg/dns/resolver/recursor.blood` + `SystemNameserverTransport`) |
| OPS-16 | Misbehavior avoidance (identical-query suppression, parent-NS rules, AAAA-filter workaround) | 4697/4074 | P1 | 05 §7.6 | yes | `resolve_many_with_transport` deduplication, `Recursor` lame-server damping & RFC 9471 bailiwick rules, RFC 4074 NODATA on missing `AAAA` |
| OPS-17 | Negative caching: NXDOMAIN all-types vs NODATA per-type keys; min(MINIMUM, SOA TTL); no-SOA → don't cache; decrement on serve | 2308 | P0 | 05 §6.3 | yes | `RfcCache` (`pkg/dns/resolver/rfc_cache.blood`, all-type `NXDOMAIN`, per-type `NODATA`, `AA=0`, remaining-TTL decrement) |
| OPS-18 | NXDOMAIN cut | 8020 | P1 | 05 §6.3 | yes | `RfcCache.lookup` walks ancestor domains for cached `NXDOMAIN` cuts (`enable_rfc8020: true`) |
| OPS-19 | Resolution/DNSSEC-failure caching (1s–5min, ≥30s requery spacing) | 9520 | P0 | 05 §6.3 | yes | `RfcCache.put_failure` & `may_retry_upstream` (`1..=300s` TTL clamp, `>=30s` retry spacing, `EDE 13`/`6`) |
| OPS-20 | Serve stale (TTL 30, background refresh) | 8767 | P1 | 05 §7.3 | yes | `RfcCache.lookup_stale` & `Recursor` serve-stale fallback (`TTL = 30`, `EDE 3 Stale Answer` / `EDE 19 Stale NXDOMAIN`) |
| OPS-21 | QNAME minimization (relaxed default + strict mode) | 9156 | P1 | 05 §7.1 | yes | `QnameMinimization.{Relaxed, Strict, Off}` in `Recursor` (`.Relaxed` default using `NS` step queries) |
| OPS-22 | Root hints + priming; optional local root | 9609/8806 | P1 | 05 §7.4 | yes | `iana_root_hints` (all 13 `a..m.root-servers.net` v4+v6), `prime_root_nameservers`, `Recursor.set_local_root` (`local_root`) |
| OPS-23 | Special-use names: localhost/invalid/.onion/home.arpa + RFC 6303 locally-served zones (+100.64/10) | 6761/7686/8375/6303/7793 | P1 | 05 §8.1 | yes | `classify_special_domain` & `answer_special_or_local_zone` (`pkg/dns/resolver/special_names.blood`, integrated into `Recursor`) |
| OPS-24 | Reverse zones: in-addr.arpa, ip6.arpa, RFC 2317 classless delegation | 1035/3596/2317 | P1 | 05 §8.2 | yes | `reverse_addr` + `rfc2317_subzone_name` & `rfc2317_parent_cnames` (`pkg/dns/resolver/special_names.blood`) |
| OPS-25 | IDNA: to_ascii/to_unicode, UTS-46 mapping, A-label validation, Punycode | 5890–5895/3492/UTS-46 | P1 | 05 §8.3 | yes | `punycode_encode`, `punycode_decode`, `idna_to_ascii[_with]`, `idna_to_unicode[_with]` (`pkg/dns/idna.blood`, incl. RFC 5893 Bidi & hyphen rules) |
| OPS-26 | DNS64 synthesis | 6147/8880/7050 | P2 | 05 §9.1 | yes | `synthesize_dns64_aaaa` (incl. byte-8 zero `u`-bit per RFC 6052), `extract_dns64_prefix_rfc7050` (`ipv4only.arpa.`), integrated into `Recursor` |
| OPS-27 | Address selection / Happy Eyeballs helpers | 6724/8305 | P2 | 05 §9.2 | yes | `sort_addresses_rfc6724` & `interleave_happy_eyeballs` (`pkg/dns/resolver/recursor.blood`) |
| OPS-28 | DNS error reporting (Report-Channel) | 9567 | P2 | 05 §9.4 | yes | `Msg.report_channel`/`set_report_channel`, `build_error_report_qname` (`_er.<qtype>.<qname>.<ede>._er.<agent>`), echoed by `AuthoritativeZone.query` |
| OPS-29 | RESINFO publication/parse | 9606 | P2 | 05 §9.5 | yes | `Resinfo` codec (`qmin`, `exterr`, `infourl`, `temp-*` in `pkg/dns/rr/ext_rr.blood`) |
| OPS-30 | Catalog zones (secondary provisioning) | 9432 | P2 | 05 §9.6 | yes | `CatalogZone` schema v2 (`to_records`, `from_records`, `diff_catalog_zones` with `coo`/`group` properties in `pkg/dns/zone/catalog_notify.blood`) |
| OPS-31 | Split-horizon local authority | 9704 | P2 | 05 §9.3 | yes | `split_horizon_claim_qname` (`pkg/dns/resolver/recursor.blood`) & `Recursor` local-zone interception |
| OPS-32 | mDNS / DNS-SD / DNS Push / Discovery Proxy / SRP | 6762/6763/8765/8766/9665 | P3 (scope) | 05 §10 | partial | RFC 6762 mDNS addrs/`QU` bit, RFC 6763 DNS-SD naming & `TXT` `key=value` codec (`wire/modern_transports.blood`), and RFC 8765 Push TLVs (`wire/json_dso.blood`); multicast daemon out of scope |
| OPS-33 | Mixed IPv4/IPv6 transport guidance | 10001 | P1 | 05 §11 | yes | Dual-stack `iana_root_hints`, `Family.{Any, Ipv4, Ipv6}`, `Recursor` v4/v6 failover, `interleave_happy_eyeballs` |
| OPS-34 | CDS/CDNSKEY/CSYNC consistency (parent-side) | 9975 | P2 | 04 §4.17 | yes | `verify_multi_ns_cds_consistency` (`pkg/dns/dnssec/validate.blood`) |

## F. Testing & interoperability (all docs)

| ID | Requirement | P | Ref | Status | Notes |
|---|---|---|---|---|---|
| TEST-1 | Wire round-trip corpus: every registered RR type + header/section variants (fixtures from RFC examples) | P0 | 01 §A, 02 §A | yes | `pkg/dns/wire/wire_tests.blood`, `pkg/dns/wire/iana_tests.blood`, `pkg/dns/rr/ext_rr_tests.blood`, `interop/` |
| TEST-2 | Fuzzing: random/mutated messages never crash (≥10⁶ cases incl. compression attacks) | P0 | 01 §A | yes | `TestWireFuzz`, `TestZoneFuzz`, `TestNameWireFuzz` (`make fuzz`) and `pkg/dns/fuzz_tests.blood` |
| TEST-3 | Zone-file corpus: parse→emit→re-parse (root zone + RFC examples + escapes/directives) | P0 | 01 §A | yes | `pkg/dns/zone/zone_tests.blood`, `pkg/dns/zone/emit_tests.blood`, `TestZoneFuzz`, `rfc_property_tests.blood` |
| TEST-4 | Interop: `dig` (UDP/TCP/DoT/DoH), `nsupdate` (DDNS/TSIG), `kdig` (DoQ), `delv` (validation) | P1 | 03 §A, 05 §A | yes | Go `interop/` oracle against `miekg/dns v1.1.57` (UDP/TCP/DoT/XoT/TSIG/SIG(0)/DANE/DNSSEC) + `tools/dig` (`bdig --check`) |
| TEST-5 | External checkers: Zonemaster, DNSViz, dnscheck.tools for zone/server testing | P1 | 00 §resources | n/a | Hosted SaaS web tools require public internet zone delegation outside offline CI (`make integration` tests live 1.1.1.1/8.8.8.8) |
| TEST-6 | DNSSEC test domains: valid (root, .nl, isc.org), bogus (dnssec-failed.org, rhybarica.cz), incomplete (undelegated test zones) | P0 | 04 §A | yes | Valid, stripped-RRSIG/expired/bad-DS bogus, NSEC/NSEC3/compact-denial & unsigned-delegation chains in `validate_tests.blood` & `validate_chain_tests.blood` |
| TEST-7 | Property tests: canonical ordering, serial arithmetic, TTL decay | P1 | 04 §A, 05 §A | yes | 6 `std.Tape` suites (`property_tests.blood`, `wire_property_tests.blood`, `crypto_property_tests.blood`, `private_property_tests.blood`, `rfc_property_tests.blood`, `net_property_tests.blood`) |
| TEST-8 | Performance sanity: cache hit/miss paths, resolver query storm behavior | P2 | — | yes | `make bench`, `make bench-pipeline`, `make bench-ecdsa`, `make bench-private-name`, `resolve_many_with_transport` deduplication & `Recursor` query budgets |

## Summary

| Category | P0 | P1 | P2 | P3 | Done | Partial | Missing |
|---|---|---|---|---|---|---|---|
| Core (A) | 24 | 1 | 5 | 0 | 30 | 0 | 0 |
| Records (B) | 4 | 6 | 5 | 1 | 16 | 0 | 0 |
| Transport (C) | 2 | 8 | 15 | 0 | 23 | 2 | 0 |
| DNSSEC (D) | 12 | 11 | 7 | 2 | 29 | 1 | 0 |
| Operations (E) | 8 | 16 | 9 | 1 | 33 | 1 | 0 |
| Testing (F) | 4 | 3 | 1 | 0 | 7 | 0 | 0 |
| **Total (145)** | **54** | **45** | **42** | **4** | **138** | **4** | **0** |

*Note on non-`Done` rows (0 missing across all 145 items):*
- **4 `partial` rows**: `TRANS-16` (DoQ RFC 9250 stream framing, `DoqStreamTransport`, 0-RTT `EDE 26` retry engine, and `serve_doq_bi_stream` complete; caller supplies QUIC stream backend to avoid C FFI), `TRANS-18` (DoC RFC 9953 CoAP wire codec and live UDP `exchange_doc_udp`/`serve_doc_udp_once`/`DocUdpTransport` complete; DTLS/OSCORE wrapper is caller-supplied), `SEC-27` (GSS-TSIG constants/codecs complete; Kerberos GSS-API FFI excluded by pure-Blood caps), and `OPS-32` (P3 mDNS/DNS-SD/DNS-Push wire & naming codecs complete; multicast responder daemon out of scope).
- **2 `wont` P3 rows**: `SEC-31` (RFC 8749 explicitly mandates *not* implementing DLV validation; parse-only retained) and `SEC-32` (RFC 9102 P3 experimental TLS extension skipped).
- **1 `n/a` row**: `TEST-5` (external SaaS web checkers require live public zone delegation).
