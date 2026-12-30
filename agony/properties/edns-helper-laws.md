# edns-helper-laws — EDNS option helpers are idempotent and round-trip

- **Source Evidence**: `edns.blood:380-520` (`edns_options`, `edns_option`, `remove_edns_option`, `add_edns_option`, `set_edns_option`, `client_subnet`/`set_client_subnet`, `cookie`/`set_cookie`, `nsid`/`request_nsid`, `extended_errors`), `docs/API.md` EDNS helpers section, `wire_tests.blood:1637-1700`.
- **Oracle Strategy**: Repeated helper calls must yield equal messages; accessors must return the value set; after `remove_edns_option(c)` no option of code `c` remains; a trailing Padding stays last after `set_edns_option` for a non-padding code.
- **Input / Action Space (Generator Menu)**:
  - Random messages with/without OPT, random option sequences (Nsid, Cookie, Local, Ede, Subnet, Ul, TcpKeepalive, Padding).
  - Random IPv4/IPv6 addresses and valid netmasks for `set_client_subnet`.
- **Required Fault Conditions**: None (pure PBT).
- **Reachability Companion**: Test asserts it exercises both "no OPT initially" and "OPT with duplicate options / trailing Padding" cases.
- **Local Proof Boundary**: Existing `wire_tests.blood` pins miekg-matching behavior on fixed cases; this property checks algebraic/idempotence laws.
