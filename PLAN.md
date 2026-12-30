# Feature-parity plan: blood-dns vs miekg/dns v1.1.57

## Where we are (about 1,000 lines)

- Message pack/unpack with name compression, header flags, EDNS OPT and the DO bit.
- Typed records: A, AAAA, NS, CNAME, PTR, DNAME, MX, SOA, TXT, SRV, CAA, OPT. Others decode as Unknown.
- Client: UDP with TCP fallback on truncation, timeout, `exchange` and `lookup`.
- Server: one-shot UDP/TCP helpers and `udp_reply` truncation.
- Go interop tests against miekg/dns.

## Gaps, in build order

Each item lands with unit tests in `wire_tests.blood` and a round-trip case in `interop/dns_test.go`.

1. Core wire completeness
   - Full constant tables: every RR type, class (CH, HS, NONE, ANY), opcode (QUERY, NOTIFY, UPDATE) and rcode, including extended rcodes through OPT. Add name maps (`TypeToString`, `StringToType`, and the same for rcodes).
   - Strict name handling: label/length limits, escaped `\DDD` and `\.` text form, case-insensitive compare, canonical lowercase, and pointer-loop protection.
   - Helpers matching miekg: `IsFqdn`, `Fqdn`, `SplitDomainName`, `CountLabel`, `CompareDomainName`, `IsSubDomain`, `IsDomainName`, `ReverseAddr`.
   - `Msg` helpers: `SetQuestion`, `SetReply`, `SetRcode`, `SetEdns0`, `IsEdns0`, `Copy`, `Len`, `Truncate(size)` with miekg's RRset-aware rules, and `Compress` toggle.
   - `RR.String()` in presentation format and `Msg.String()` in dig style.

2. More RR types (typed encode/decode/String)
   - Common: HINFO, NAPTR, SSHFP, TLSA, SMIMEA, OPENPGPKEY, URI, SVCB, HTTPS (with SvcParams), LOC, CERT, RP, AFSDB, NULL, SPF.
   - DNSSEC: DS, DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS, CDNSKEY, CSYNC, ZONEMD, with type-bitmap codec.
   - Transaction/meta: TSIG, TKEY, plus RFC 3597 generic `\# len hex` form for unknown types.
   - EDNS options as typed values: NSID, client subnet (ECS), cookie, padding, TCP keepalive, expire, extended DNS error (EDE), UL, DAU/DHU/N3U, local options.

3. Text parsing
   - `NewRR(str)` for a single record.
   - Zone file parser (`ZoneParser`): `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`, parentheses, comments, quoted strings, relative names and owner inheritance.

4. DNSSEC
   - Key tag, DS digest (SHA-1/256/384), canonical RRset ordering and wire form.
   - Sign and verify RRSIG for RSA/SHA-256/512, ECDSA P-256/P-384 and Ed25519. This depends on what Blood's stdlib offers for crypto; check first and record any gap.
   - Key generation and private-key file read/write (BIND format).
   - Scope note: signing, key generation and private-key files are Ed25519 only. RSA and ECDSA verify, but signing them waits for constant-time std primitives. Until then `sign`, `generate` and reading their BIND files return "dns: unsupported algorithm for signing".
   - NSEC/NSEC3 hashing and denial-of-existence checks: miekg's `HashName`, `NSEC3.Cover` and `NSEC3.Match`, an opt-in RFC 9276 iteration cap, and (beyond miekg) RFC 4034 canonical order with NSEC cover and match.

5. Transaction security
   - TSIG sign/verify (HMAC-SHA1/224/256/384/512) for client, server and multi-message transfers.
     - Done: single messages (`Msg.tsig_generate`, `tsig_verify`, miekg's request MAC chaining, timers-only, fudge and BADKEY/BADSIG/BADTIME rules; SHA-224 and HMAC-SHA224 ported, HMAC-MD5 unsupported as in miekg).
     - Done: multi-message (AXFR/IXFR) chaining (`TsigStream`, miekg's laxer unsigned-message rules) and the `TsigProvider` service (`Hmac` key layer, `None` default).
     - Done: the key-by-name provider (`TsigKeyring` and `TsigProvider.Keyring`, miekg's `TsigSecret` map, each key for one algorithm, `BadKey` otherwise) and `TsigProvider.Pinned`, which pins the request's key name and algorithm across its response or stream, refusing another key or algorithm even if held. Used by `Conn` and `Client`; the server and `Transfer` work (items 7 and 8) will use them too.
   - Done: SIG(0) sign/verify (`RR.sig0_sign`, `sig0_verify`), reusing the DNSSEC verifiers and Ed25519 signing. The KEY lookup and the policy on which keys may sign are the caller's.

6. Client parity
   - Done: `Conn` (`dial`, `Conn.new`, `read_msg`, `read_packet`, `verify_msg`, `write_msg`, `write`, deadlines, `udp_size`, `compress`). No `Conn.Read(p)` counterpart: `read_packet` returns the message.
   - Done: `Client` options (`parse_net`, `family`, `udp_size`, `timeout_ms` over the dial, read and write timeouts), `Client.dial`, `exchange_with_conn` and `exchange_once` (miekg `Exchange`). `exchange` and `lookup` stay as Blood extras. `SingleInflight` (a no-op in v1.1.57) is not ported.
   - Done: contexts (`Client.dial_context`, `exchange_context`, `exchange_with_conn_context`): a deadline, the earlier of it and each timeout, and the `std.tasks` scope's cancellation (`ConnError.Canceled`; stricter than miekg, which ignores cancellation once dialed).
   - Done: TSIG secrets on `Conn` and `Client` (the ambient `TsigProvider`; `write_msg` signs, `read_msg` verifies against the request MAC and pin, `read_stream_msg` for multi-message answers).
   - Done (a Blood extra; miekg has none): TCP pipelining (`Pipeline`), with replies matched by ID, QR, opcode and question (RFC 7766 section 7), refused replies dropped and reported at the deadline, reads while a write waits (no write/read deadlock with a one-at-a-time server), a deadline per query, IDs chosen around those outstanding or retired, TSIG per query, a bound on queries in flight, and every waiter failed when the connection fails or closes. It is a single-owner event loop, not a reader task, because a linear `Conn` cannot be shared with forks.
   - DNS over TLS: blocked. Blood 0.0.26 std has root certificates (`std.sys.TlsRoots`) and kTLS record helpers, but no TLS handshake, X.509 verification, SNI or ALPN.
   - Done: `ClientConfigFromReader`/`ClientConfigFromFile` (`client_config_from_bytes`, `client_config_from_file`) and `NameList` (`ClientConfig.name_list`).
   - Done (a Blood extra; miekg has none): a stub resolver over a `ClientConfig` (`Client.resolve`, `ClientConfig.server_addrs`), after glibc's res_search and res_send: `attempts` rounds of the servers per name, `timeout` per try, SERVFAIL, REFUSED, NOTIMP and failed tries to the next server; the name as is first goes on after anything, search names on NXDOMAIN, NODATA and SERVFAIL, and glibc's `h_errno` precedence at the end. `Client.lookup_host` looks up A and AAAA per name as Go's resolver does. README maps item 6's miekg names to Blood names.
   - Item 6 is done but for DNS over TLS (`tcp-tls`), blocked as above.

7. Server parity
   - Long-running `Server` with `ListenAndServe`, `ActivateAndServe`, graceful `Shutdown`, worker pool, read/write timeouts.
   - `ServeMux` with `HandleFunc` and longest-suffix zone matching; `ResponseWriter` with `WriteMsg`, `LocalAddr`, `RemoteAddr`, `Hijack`.
   - `MsgAcceptFunc` filtering, TSIG secret maps, TCP idle timeouts and multiple queries per connection.
   - Done: `MsgAcceptFunc`, `DefaultMsgAcceptFunc`, `MsgAcceptAction` and `Header`, applied by `serve_udp_once` and `serve_tcp_once` as miekg's `serveDNS` applies them (no reply under 12 octets, miekg's FORMERR and NOTIMP replies, questions kept from a failed unpack). They return the action taken. One bucket: OPT outside the additional section, two OPTs, or OPT with a name other than the root fails `unpack` (RFC 6891 section 6.1.1), so it gets FORMERR where miekg's handler gets it. `MsgInvalidFunc` is not in v1.1.57.
   - Done: `ServeMux` (`dns.ServeMux<H>`, with `handle`, `handle_func`, `handle_remove`, `match_handler`, `serve` and `serve_func`) and `HandlerFunc`, matching miekg's longest-zone, DS-to-parent and root-fallback rules and its REFUSED reply. Handlers are values the caller dispatches on, because Blood stores only capture-free closures. `DefaultServeMux` and the package-level `Handle` functions are not ported (no package-level mutable state).
   - Done: `ResponseWriter` (`write_msg`, `write`, `close`, `hijack`, `local_addr`, `remote_addr`, miekg's after-close errors as `WriterError`) and miekg-style handlers on `respond_udp_once` and `respond_tcp_once`, which return `Served` (action, closed, hijacked). Writes are queued (capped at `max_queued`, 4 MiB by default; a large AXFR streams on a TCP `Server`) and sent when the handler returns, a failed handler's before its failure is raised; addresses come from the caller and the UDP sender (no `getsockname` or `getpeername` in std). `TsigStatus` and `TsigTimersOnly` came with server TSIG (below).
   - Done: the long-running `Server` (`listen`, `serve`, `listen_and_serve`; miekg's `ListenAndServe` and `ActivateAndServe`) as a poll loop that owns every socket, and `ServerControl` (`wait_started` for `NotifyStartedFunc`, `shutdown(timeout_ms)` for `Shutdown`/`ShutdownContext`, miekg's errors). miekg's read, idle and (applied, unlike miekg) write timeouts, `MaxTCPQueries`, `UDPSize`, `ReusePort`/`ReuseAddr` over TCP, and a Blood cap of 512 open TCP connections. A `hijack` closes the connection. The handler returns a `Result`; a failure closes its connection or drops its datagram and is counted (`handler_failures`, `last_handler_failure`), or stops `serve` with `stop_on_handler_failure` (`HandlerFailed`). Accept and UDP read errors miekg's `Temporary()` retries are served past. Answers over `max_queued` (a large AXFR) stream over TCP (below).
   - Done: the worker pool. `Server.workers` tasks (`WORKERS`, 8, if 0) run the handler; the loop keeps every socket, as streaming with backpressure needs the handler and the socket's owner in different tasks and a `ResponseWriter` cannot hold a linear `Fd`. The `accept` check and its reject replies run in the loop (a function value is not `Shareable`), and only decoded requests go to the workers. Over TCP each request's writes stream through a `STREAM_DEPTH` (4) channel to the loop, which takes them while under 64 KiB waits unsent, so an AXFR goes past `max_queued` (not applied to streams) and a slow reader holds up only its handler's worker (`ConnError.Closed` once the loop has let the connection go); each frame must go out within the write timeout of being taken, and the whole answer within `answer_timeout_ms` (`ANSWER_TIMEOUT_MS`, 60 s), so slow readers hold a worker for a bounded time. `workers` is capped at `MAX_WORKERS` (64), the forks being nested. Over UDP datagrams wait for a worker in a `UDP_BACKLOG` (256) queue, dropped past it, and the replies come back to the loop. A shutdown stops reading and keeps the UDP socket open until the requests read are answered, or its deadline; at the deadline `shutdown` returns at once, `serve` once its handlers do. With `stop_on_handler_failure` the server stops once the failed answer has been sent or cut off. Caps, timeouts, the shutdown deadline, handler-failure isolation and per-connection memory (about 512 KiB) hold as before. Interop: `TestServerLoopConcurrent` (8 clients, a slow handler beside quick ones, a 4 MB streamed answer) against miekg.
   - Done: TSIG on the server. `serve`, `listen_and_serve`, `respond_udp_once` and `respond_tcp_once` need the `dns.TsigProvider` in scope (`Keyring` for miekg's `TsigSecret`); a request with TSIG last is verified before the handler, which always runs and reads `w.tsig_status()` (miekg's `TsigStatus`); the request MAC, key and algorithm are kept only for `.None` or `.Time`. A `write_msg` with TSIG last is signed as it is sent, chained on the request MAC and then each reply's, under the request's key and algorithm only (pinned), timers-only over TCP after the first message of an answer (RFC 8945 5.3.1, miekg's `Transfer.Out` with `TsigTimersOnly(true)`; UDP datagrams keep the full variables); BADKEY and BADSIG go out without a MAC (skipping the request MAC, so a 1-octet one does not fail), only as an answer's first message; BADTIME with time 0 gets the request's time and fudge and the server's 48-bit time as other data (5.2.3); raw `write` unsigned. RFC 8945 5.3, stricter than miekg: the loop refuses (`TsigError.Refused`) a MAC for a request that did not verify, so a handler cannot make it a signing oracle. Workers pack the body and the TSIG record and the loop only runs the HMAC and appends the record (keys stay in the loop; a worker cannot reach a linear key); the pack is tried in `write_msg` so its errors are the handler's, and over TCP a message with no room for a 64-octet MAC fails `MessageTooLarge` (as miekg). A signing failure drops the rest of the answer and counts as a handler failure (never stopping a server with `stop_on_handler_failure`); TCP only: the connection closes and the handler's later writes fail `Closed`. MACs compare in constant time, truncated MACs fail `.Sig` (BADSIG, as miekg; RFC 8945 5.2.2.1 asks for FORMERR or BADTRUNC), the time is checked after the MAC, and there is no replay cache (as miekg); 5.2 FORMERR cases (TSIG not last) reach the handler unsigned, as in miekg. Differences: `TsigProvider.None` reports `.Secret` for a signed request (miekg nil), the keyring pins algorithms (`.BadKey` where miekg verifies under the request's) and compares names case-insensitively (miekg's map exactly), the refusals above, no `TsigTimersOnly` setter. Interop: `TestServeTsig` (good, fudge, late, early with BADTIME's time, fudge and 6-octet other data checked, unknown key, bad and truncated MAC, unsigned; narrow buckets for other algorithm, hmac-md5, `KEY.` and a forged reply to a bad MAC, each sent twice, UDP and TCP) and `TestServeTsigAxfr` (signed AXFR via miekg's `Transfer.In` and frame by frame) against miekg's server.
   - Done: TCP idle timeouts and multiple queries per connection, with the `Server` loop (7d): `idle_timeout_ms` (miekg's `IdleTimeout`, 8 s by default) and `max_tcp_queries` (`MaxTCPQueries`, 128 by default, -1 unlimited, below -1 reads none).

8. Zone transfers, NOTIFY and UPDATE
   - `Transfer` for AXFR/IXFR, both inbound (`In`) and outbound (`Out`), with TSIG on each envelope.
   - Dynamic update builders: `Insert`, `Remove`, `RemoveRRset`, `RemoveName`, `NameUsed`, `NameNotUsed`, `RRsetUsed`, `RRsetNotUsed`.
   - Done: the dynamic update builders (miekg's update.go and `SetUpdate`): `set_update` (ID kept, QR clear, opcode UPDATE, the zone's SOA in IN), `name_used`, `name_not_used`, `used`, `rrset_used`, `rrset_not_used` (prerequisites, answer section), `insert`, `remove`, `remove_rrset`, `remove_name` (authority section), with miekg's class, TTL and RDATA rules (RDATA dropped as `empty_data`, RDLENGTH 0). They append copies, where miekg rewrites the records passed; `used` and `insert` trap without a question, where miekg panics. `Conn.write_msg`, `Pipeline` and `Client.exchange` pack an UPDATE uncompressed whatever their `compress` (miekg's `SetUpdate` turns compression off; BIND 9 rejects it). Buckets: a relative zone packs as absolute (miekg fails "domain must be fully qualified") and an empty zone fails `InvalidName` (miekg packs the root). Interop: `TestUpdateBuilders` (300 random builder sequences over random messages and records, byte for byte against miekg).
   - NOTIFY send and receive.

9. Utilities and polish
   - `dnsutil`-style helpers (`AddOrigin`, `TrimDomainName`), RR `Header()` and `Copy`, `IsDuplicate`, `Dedup`.
   - Fuzz-style tests for unpack and the zone parser, plus benchmarks.
   - Update the README with an API map from miekg names to Blood names (item 6's is done).

## Risks to check first

- Crypto and TLS support in Blood's stdlib. Items 4 and 5 are done; DoT is blocked on a TLS handshake (Blood 0.0.26).
- Concurrency primitives for a multi-worker server. The pipelined client avoids needing them; see item 6.

## Definition of done

Every miekg/dns public type and function either has a Blood equivalent listed in the README API map, or is marked as not applicable with a reason. The interop suite round-trips every RR type and every message feature against miekg/dns v1.1.57.
