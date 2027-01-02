# DNS Library RFC Compliance Plan

**Purpose:** This document bundle is a complete, RFC-grounded requirements catalog for a DNS library.
It is written to be handed to an AI coding agent (or used by humans) to:

1. Audit an existing feature list / codebase against everything the DNS specifications define.
2. Identify what is missing, partial, or wrong.
3. Implement the gaps, with acceptance criteria for each item.

**Date of research:** January 2027. All RFC numbers, statuses, obsoletion chains, and IANA registry
contents were verified against the live RFC Editor index and IANA registries at preparation time.

---

## 1. How to use this bundle

| File | Contents |
|---|---|
| [01-core-protocol.md](01-core-protocol.md) | Message wire format, names, compression, case, opcodes/rcodes, EDNS(0), UDP/TCP framing, limits, DSO, zone-file (master file) format, unknown-RR handling, classes. |
| [02-rr-types.md](02-rr-types.md) | The full IANA RR TYPE registry (verified Jan 2027) with per-type wire/presentation formats, semantics, and implementation notes. |
| [03-transports-privacy.md](03-transports-privacy.md) | EDNS options, UDP/TCP operational requirements, DNS Cookies, DoT, DoH, DoQ, ODoH, DoC, DDR/DDoD discovery, XFR-over-TLS, privacy guidance. |
| [04-dnssec.md](04-dnssec.md) | DNSSEC data model, canonical form, signing, validation, denial of existence (incl. compact denial / NXNAME), algorithms (current registry-driven guidance), trust anchors, CDS/CDNSKEY bootstrapping, TSIG/TKEY/SIG(0). |
| [05-zones-and-operations.md](05-zones-and-operations.md) | Zone semantics, SOA/serial, AXFR/IXFR/NOTIFY, Dynamic Update, resolver algorithm, caching & negative caching, glue, wildcards, special-use names, reverse zones, IDNA, resolver behavioral RFCs. |
| [06-master-checklist.md](06-master-checklist.md) | The machine-friendly master checklist: one row per requirement, with ID, RFC, priority, and a Status column to fill in. **Start here for the audit.** |
| [07-references.md](07-references.md) | Consolidated verified RFC index by topic (with status and what each obsoletes/updates), IANA registry links, and non-RFC resources. |

### Suggested audit workflow

1. Enumerate the library's current capabilities (modules, public APIs, RR structs, transport
   clients/servers, validators) into a feature inventory.
2. Walk [06-master-checklist.md](06-master-checklist.md) top to bottom. For each row, set **Status**
   to one of: `yes` (supported), `partial` (some aspects missing — note which), `no` (missing),
   `n/a` (explicitly out of scope for this library — justify), `wont` (deliberately not implementing,
   e.g. deprecated items — justify).
3. For every `no`/`partial` row, read the referenced section in docs 01–05 for the exact
   normative requirements, pitfalls, and acceptance tests.
4. Implement in priority order (see below), ticking off acceptance tests as you go.
5. Re-run the checklist as the source of truth for "what is done".

### Priority taxonomy

| Tag | Meaning |
|---|---|
| **P0** | Core protocol correctness. Any DNS library is broken without these (message format, common RRs, EDNS, TCP/UDP, zone files, caching semantics). |
| **P1** | Expected of a serious/mature DNS library (DNSSEC validation, TSIG, DDNS, AXFR/IXFR, DoT/DoH, EDE, IDNA, most well-known RR types). |
| **P2** | Specialized / optional (DoQ, ODoH, DDR, push notifications, catalog zones, ZONEMD, obscure RRs, ECS, mDNS/DNS-SD). Implement per the library's scope. |
| **P3** | Deprecated, historic, or experimental — do **not** implement, or implement parse-only for compatibility. Marked throughout. |

### Suggested implementation order for missing items

1. Wire-format completeness: every registered RR type round-trips (known types + unknown/generic RFC 3597 representation).
2. Robustness: compression edge cases, malformed input, truncation, TCP requirements (RFC 9210), fragmentation avoidance (RFC 9715).
3. Behavioral correctness: caching/negative caching (RFC 2308 + 9520), case handling, NXDOMAIN cut, wildcards, minimal ANY.
4. DNSSEC (validation first if the library resolves; signing if the library manages zones).
5. Operations: NOTIFY/AXFR/IXFR/DDNS + TSIG.
6. Encrypted & privacy transports (DoT/DoH, then DoQ/ODoH per scope).
7. Optional/exotic: everything tagged P2.

### Standing rules for the implementing agent

- **Normative language:** wherever this bundle says MUST/SHOULD/MAY, it is quoting (or faithfully
  summarizing) the cited RFC. Treat MUST as required for conformance.
- **Obsoleted RFCs:** this bundle cites the *current* RFC for each mechanism and lists what it
  obsoletes. Do not implement from obsoleted versions; where behavior changed (e.g. RFC 6840
  corrections to RFC 4034 canonical form), the correction is noted explicitly.
- **IANA registries are canonical** for numbers (RR types, EDNS options, RCODEs, algorithms,
  SvcParamKeys, EDE codes). The values in these docs are verified snapshots; code should still be
  written so that unknown numbers never crash (ignore-and-pass-through for unknown RR types, EDNS
  options, SvcParamKeys, EDE codes, algorithms).
- **Never crash on malformed input.** DNS libraries are exposed to hostile traffic; RFC 9267
  documents the CVE-class consequences of getting RR processing wrong.
- **Round-trip property:** for every RR type, `parse(wire) -> emit(wire)` must reproduce identical
  bytes, and `parse(text) -> emit(text)` must reproduce equivalent text (modulo equivalent escapes).

### Key external resources (see 07-references.md for the full list)

- IANA DNS parameters: <https://www.iana.org/assignments/dns-parameters/>
- DNSSEC algorithm numbers: <https://www.iana.org/assignments/dns-sec-alg-numbers/>
- DS digest algorithms: <https://www.iana.org/assignments/ds-rr-types/>
- SVCB SvcParamKeys: <https://www.iana.org/assignments/dns-svcb/>
- Root zone & trust anchors: <https://data.iana.org/root-anchors/> and <https://www.internic.net/domain/root.zone>
- DNS Flag Day (EDNS/UDP behavior): <https://www.dnsflagday.net/>
- Zonemaster: <https://zonemaster.net/> · DNSViz: <https://dnsviz.net/> · dnscheck.tools
