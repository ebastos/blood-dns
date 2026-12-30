# name-normalization-laws — Name helpers obey algebraic laws

- **Source Evidence**: `names.blood:69` (`normalize_name`), `names.blood:103-115` (`is_fqdn`, `fqdn`), `names.blood:123-174` (`next_label`, `prev_label`), `util.blood` (`add_origin`, `trim_domain_name`), `docs/API.md` name-helper section.
- **Oracle Strategy**: Cross-check `split` offsets against repeated `next_label` steps and reverse `prev_label` recovery; `normalize_name(normalize_name(x)) == normalize_name(x)`; `fqdn(fqdn(x)) == fqdn(x)`.
- **Input / Action Space (Generator Menu)**:
  - Labels from a random alphabet including letters, digits, `-`, escaped `.`/`\`, and `\DDD` octets; 1..4 labels; optional trailing dot; mixed case; root.
  - Length boundaries near 63-octet label and 255-octet name limits.
- **Required Fault Conditions**: None (pure PBT).
- **Reachability Companion**: Generator asserts it produces both escaped and plain labels, and names with 1..4 labels; invalid names are rejected by `normalize_name` and skipped for the valid-name laws.
- **Additional Property Covered**: `reverse-addr-structure` checks IPv4 octet and IPv6 nibble reversal directly from address octets.
- **Local Proof Boundary**: `TestUtilNames` already compares 6000 random names/helpers against miekg; this property checks internal consistency laws instead.
