# truncate-bounded-preserving — Truncation is bounded, preserving, and monotone

- **Source Evidence**: `encode.blood:250-301` (`fit`, `Msg.truncate`), `server.blood:7-21` (`udp_reply`), `docs/API.md` `msg.truncate(size)` section, `interop/dns_test.go` `TestTruncateAndLen`.
- **Oracle Strategy**:
  - Record counts per section before/after; OPT presence and last position; TC bit condition.
  - Packed byte length `<= max(size,512)` (excluding TSIG and the documented question/OPT-alone overflow).
  - Idempotence/monotonicity: truncating the result again with the same size must not change the message or add records.
- **Input / Action Space (Generator Menu)**:
  - Random replies with many small answer records plus a later oversized record, and non-empty authority/additional sections.
  - Sizes around 512, exact record boundaries, and >512; OPT present/absent.
- **Required Fault Conditions**: None (pure PBT).
- **Reachability Companion**: Test counts cases where records were dropped and where the message was untouched, and asserts both occurred.
- **Local Proof Boundary**: Single-call behavior is also compared byte-for-byte with miekg by `TestTruncateAndLen` on a 120-message corpus. Re-truncation is not covered by the miekg differential test; miekg's own `Truncate` shares the same section-walk structure (see `/Users/main/go/pkg/mod/github.com/miekg/dns@v1.1.57/msg_truncate.go`).
