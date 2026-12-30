# resolv-conf-bounds — Config parser stays bounded and never traps

- **Source Evidence**: `clientconfig.blood:123-210` (`client_config_from_bytes`, `ClientConfig.name_list`), `docs/API.md` `ClientConfig` section, `interop/clientconfig_test.go`, `clientconfig_tests.blood`.
- **Oracle Strategy**: Bounds (`ndots <= 15`, `timeout >= 1`, `attempts >= 1`), 64 KiB line cutoff, `name_list` FQDN/ndots ordering, and differential against miekg on random config text.
- **Input / Action Space (Generator Menu)**:
  - Random lines mixing keywords, Go Unicode whitespace, non-space lookalikes, numeric edge strings, CRLF, and lines around 65534..65537 octets.
  - `name_list` names with varying label counts and search suffixes.
- **Required Fault Conditions**: None (pure PBT).
- **Reachability Companion**: Existing interop generator asserts coverage of long lines, unicode separators, and malformed UTF-8; new native property asserts bounds/ordering and non-vacuity.
- **Local Proof Boundary**: Differential behavior is pinned by `interop/clientconfig_test.go`; no network needed.
