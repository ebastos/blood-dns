# Upstream review: miekg/dns v1.1.57 to v1.1.75

Decision: keep interop/go.mod and the API map on v1.1.57. The newer
tag requires Go 1.26.0. Moving the oracle module from Go 1.23 also
changes the compatibility defaults for the small-RSA fixtures. Test a
new oracle separately before changing the reference for existing cases.

Method: outside the workspace with GOWORK=off, download both tagged
modules, compare go doc -all for dns and dnsutil, then check the changed
implementations in the module cache. The inventory groups generated
record methods with their types. No public name removals or changed
function signatures were found; dnsutil was unchanged. This is a
source comparison, not a claim that the suite passes on v1.1.75.
Under the current map's counting rules the increment is 58 names:
16 constants, 8 types, 3 variables, 14 named fields and 17 declared
methods. Anonymous embeds and promoted methods are not counted separately.

## New public surface and disposition

| Area | Delta | Decision for the next oracle |
| --- | --- | --- |
| Records | ISDN (Address, SubAddress) and NXT (embedded NSEC) now typed; NXNAME (128) and RESINFO (261, Txt) with TypeNXNAME and TypeRESINFO | Add text, wire and empty-record cases per type. ISDN and NXT already had type codes. |
| EDNS | EDNS0REPORTING (18), EDNS0_REPORTING (AgentDomain); EDNS0ZONEVERSION (19), EDNS0_ZONEVERSION (LabelCount, Type, Version) | Test lossless unknown-option handling before promoting each to a typed option. |
| OPT | Co and SetCo use bit 14. Z and SetZ now mask 0x3fff instead of 0x7fff. | Keep the pinned 15-bit contract. Change Z and CO together, with adjacent-bit tests. |
| EDE | ExtendedErrorCode suffixes SignatureExpiredBeforeValid, TooEarly, UnsupportedNSEC3IterValue, UnableToConformToPolicy, Synthesized, InvalidQueryType (25 through 30) | Extend constants and both lookup directions together. |
| SVCB | SVCB_OHTTP (8), SVCBOhttp | Add empty-value and malformed-value tests before typing. |
| Stateful operations | OpcodeStateful (6), RcodeStatefulTypeNotImplemented (11), StatefulTypeKeepAlive, StatefulTypeRetryDelay, StatefulTypeEncryptionPadding (1 through 3), StatefulTypeToString and StringToStatefulType | Add table coverage separately from implementing sessions. Check the opcode lookup independently of its constant. |
| Server | MsgInvalidFunc, DefaultMsgInvalidFunc and Server.MsgInvalidFunc | Consider an explicit per-server callback for discarded input, not a global. |
| Transfers | Transfer.TLS selects TLS for a new connection | Prefer a separate encrypted transport in dns.dot. No cleartext retry. |
| Zone | ParseError.Unwrap and ZoneParser.SetIncludeFS | Retain typed errors and caller-provided filesystem access; check error causes and include policy in the new suite. |

## Behavior requiring a migration test

- Prioritize RRSIG.Verify policy: compare label count, RRset and
  signature owner equality, and signer ancestry. The pinned verifier
  leaves policy checks to callers. Preserve ASCII name folding and
  pin the legacy algorithm-1 key-tag behavior separately.
- Compare HIP's new ten-server wire decode limit and zone parsing of
  overflowing TTLs, missing RR targets, dangling escapes and TXT chunks at
  255 and 510 decoded octets. Check escaped and ordinary bytes.
- Transfer.ReadMsg now requires a TSIG whenever a provider is configured;
  an unsigned message returns ErrNoSig. Exercise first, intermediate and last
  frames separately; do not weaken the explicit Blood stream policy.
- Unpacking adds context to header, question and RR field errors. Compare error
  categories as well as golden strings before updating any fixtures.
- Recheck domain-name packing at the exact end of the destination and
  the final root label. Keep the existing typed bounds checks.
- Recheck server invalid-message dispatch and missing-certificate errors,
  plus the distinction between a supplied connection and a new dial.
  Check short UDP and malformed input separately from policy rejection.
  Exercise Darwin packet metadata and simultaneous address/port reuse
  on the target OS, not just through a simulated connection.

Upstream: [pinned API](https://pkg.go.dev/github.com/miekg/dns@v1.1.57)
and [candidate API](https://pkg.go.dev/github.com/miekg/dns@v1.1.75).
