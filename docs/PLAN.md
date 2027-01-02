# Feature-parity plan: blood-dns vs miekg/dns v1.1.57

For work after 0.4.1 see the [remaining parity backlog](plans/2026-12-31-remaining-parity.md).
The original milestones below are retained as history.

## Where we are (about 1,000 lines)

- Message pack/unpack with name compression, header flags, EDNS OPT and the DO bit.
- Typed records: A, AAAA, NS, CNAME, PTR, DNAME, MX, SOA, TXT, SRV, CAA, OPT. Others decode as Unknown.
- Client: UDP with TCP fallback on truncation, timeout, `exchange` and `lookup`.
- Server: one-shot UDP/TCP helpers and `udp_reply` truncation.
- Go interop tests against miekg/dns.

## Gaps, in build order

Each item lands with unit tests in `wire/wire_tests.blood` and a round-trip case in `interop/dns_test.go`.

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
   - Done: the transfer client (miekg's `Transfer.In`, `SetAxfr`, `SetIxfr`): `msg.set_axfr`, `msg.set_ixfr` (ID kept), `dns.Transfer` (miekg's dial, read and write timeouts, 0 for `DNS_TIMEOUT_MS`), `t.in_addr(q,addr)` (TCP dial) and `t.in_conn(conn,q)`, which write the query (signed as `Conn.write_msg` signs it) and return a `TransferIn` whose `next()` gives miekg's `Envelope`s (records, or the `TransferFailure` that ended it, with the answer for an ID, rcode or SOA failure, as miekg) until `.None`; `close` closes the connection. miekg's `inAxfr` and `inIxfr` rules (the ID on every message, an AXFR's first SOA on its first message only, its end at a last SOA not matched to the opening one, the first SOA alone; an IXFR's rcode on every message, up to date when the server's serial is not above the query's as plain numbers, the end at the server's SOA twice in AXFR form or three times) and error strings (`unsupported question type`, `no SOA`, `bad xfr rcode: %d`, `id mismatch`). Every message is verified as a `TsigStream` (chained, timers-only after the first, under the query's key and algorithm: `.BadKey` for another, held or not). Signed replies to an unsigned query fail `.Secret` under `TsigProvider.None`. Stricter than miekg: an error rcode in any AXFR message ends it (`.Rcode`, RFC 5936 section 2.2; miekg checks the first only), after a signed query an unsigned message ends the transfer (`.NoSig`; miekg takes it, RFC 8945 section 5.3.1 allows 99 in a row), a transfer has a whole-transfer timeout (`timeout_ms`, `TRANSFER_TIMEOUT_MS`, an hour; deadlines saturate) besides the per-message read timeout, and bounds on messages and answer records (`TRANSFER_MAX_MESSAGES`, 2^20, `TRANSFER_MAX_RECORDS`, 2^26); a query with no question (`.UnsupportedType`), an IXFR without its SOA (`.NoIxfrSoa`) and an IXFR whose first SOA has no RDATA (`.Soa`) fail where miekg panics. Interop: `TestTransferIn` (300 random AXFRs and IXFRs, incremental, AXFR form and up to date, split into messages, signed under each HMAC or not, from a miekg server's `Transfer.Out` or frame by frame with ID, rcode, missing SOA, close, stall and TSIG faults, against miekg's `Transfer.In`; narrow buckets for an unsigned message, another key, a later AXFR rcode and the two bounds), `TestTransferInEdges` (types A, MX and SOA, the SOA alone, serials as numbers, later AXFR rcodes, exactly `max_records`), `TestXfrBuilders` (the `SetAxfr`/`SetIxfr` packs byte for byte, 300 random messages) and `TestTransferInBloodServer` (signed and unsigned AXFRs from Blood's server and miekg's, with both clients; bucket: a wrong secret gets an unsigned answer, which Blood refuses).
   - Done: the transfer server (miekg's `Transfer.Out`, 8c): `t.out(mut w, q, ch)` sends a message per `dns.Envelope` from a `std.sync.Channel` until it is closed, `t.out_all(mut w, q, envs)` from a list; each a reply to `q` with AA and the envelope's records, signed under the query's key, algorithm and fudge when it verified (chained, timers-only after the first, through the 7f writer) and unsigned otherwise, streamed over TCP through the 7e path; stricter than miekg: an envelope error ends the transfer unsent, `max_messages`, `max_records` and `timeout_ms` bound it, and the channel is closed on failure so the producer's sends fail rather than block; refused over UDP (RFC 5936 4.2); a cancelled wait fails; `timeout_ms` 0 waits the server's answer timeout, and `answer_timeout_ms` caps the whole transfer once its first frame goes out. Interop `TestTransferOut`: Blood's and miekg's servers to Blood's and miekg's clients, signed and not, zones up to 200000 records, frame-by-frame comparison, wrong secret; Blood-only buckets, by `out_all` and a channel: envelope error, `max_messages`, `max_records`, a stalled producer past `timeout_ms`, each failure's reason checked.
   - Done: NOTIFY (RFC 1996, 8d): `msg.set_notify(zone)` (miekg's `SetNotify`, ID and other fields kept: opcode NOTIFY, AA, the question zone SOA IN), `Client.notify(addr, zone, soa, key)` with a random ID (RFC 1996 4.5) and `notify_id` with a given one (sent as `exchange_once` sends, the SOA hint required to be the zone's SOA, signed under `key` with the ambient provider and the reply verified; stricter than miekg, the reply must have QR, opcode NOTIFY and the question, or no question with an error rcode, as a NOTIMP, else skipped over UDP and `.Mismatch` over TCP), `notify_reply(request)` (`set_reply` with AA) for a handler or `ServeMux` dispatch, the README handler trusting a NOTIFY only from a primary or under a verified key (3.10, 5); `default_msg_accept` passes NOTIFY as miekg's. Interop: `TestNotify`, miekg's client to Blood's and miekg's servers (replies compared) and `notify_id` to both (what miekg read compared with `SetNotify`), UDP and TCP, SOA or not, signed, unsigned, wrong secret, a refused zone; `TestNotifyChecked`, miekg servers answering NOTIMP without a question and another question; `set_notify` byte for byte in `TestXfrBuilders`.

9. Utilities and polish
   - `dnsutil`-style helpers (`AddOrigin`, `TrimDomainName`), RR `Header()` and `Copy`, `IsDuplicate`, `Dedup`.
   - Done: the helpers (9a): `split`, `next_label` (an end offset wraps as miekg's int, no trap), `prev_label` (miekg's labels.go), dnsutil's `add_origin` and `trim_domain_name` (in package `dns`; an empty origin, where miekg panics, keeps the name), `is_duplicate` (miekg's generated comparisons: names ASCII case-folded, SVCB parameters by key and mandatory keys sorted, an unpackable ALPN ID never, OPT never; divergence: hex, base64 and base32 fields compare as octets, where miekg compares the text it was given) and `dedup` (miekg's `normalizedString` key, the lowest TTL; new records where miekg rewrites its argument), `id`; `Copy` and `Header()` are `.clone()` and the `RR` fields. Interop: `TestUtilNames` (6000 random names and origins: every label and name helper, `canonical_name`; bucket: the empty-origin panic, asserted to be the only one), `TestUtilDuplicates` (1500 random record sets with case and TTL variation over 44 types, TSIG, TKEY, OPT and empty RDATA, from the same wire: every pair's `IsDuplicate` and the `Dedup` result) and `TestUtilCodes` (every type, class, rcode and opcode and each map's names, cased and not; bucket: `RCODEn`/`OPCODEn` for unnamed codes).
   - Fuzz-style tests for unpack and the zone parser, plus benchmarks.
   - Done: fuzz-style tests (9b). Interop `TestWireFuzz` (random bytes, random typed records and mutated packed messages through the oracle's `present` mode: repacks and texts compared where both accept, one-sided accepts traced to a record by prefixes; buckets, each checked for its cause: a pointer Blood refuses (`BadPointer`/`ShortPacket`, in the question, the owner or an RDATA name), OPT placement (`InvalidRecord`; retyped to 65280 the message must pass and match), an OPT option miekg refuses alone (printed as exactly that `LOCAL OPT`, the rest matched with its code made unknown), RDATA cut off where miekg reads zeros (judged first), AMTRELAY discovery gateway, a CAA tag that is not UTF-8; an edge frame per pointer and OPT bucket) and `TestZoneFuzz` (token soup and mutated zone lines, mostly after `$TTL`, with `$INCLUDE` lines and new_rr corpus records mixed in, through the new `zone-fuzz` mode: record wire and text and error text compared, corpus records judged by `TestNewRR`'s checks (now `judgeNewRR`) and held to Blood's `new_rr` rows; buckets: empty owner, empty RDATA (same octets to an RDLENGTH of 0), canonical text, name escape (miekg's record or error must come from the token), and a relative name the origin, or a `$GENERATE` chain of `$ORIGIN`s, makes over 255 octets (the chain followed to the step past 255, miekg shown to take the name), pinned by `TestZoneLongName`; `TestZeroedLike` pins the zero-RDATA check through embedded structs). Any case outside a bucket fails; an oracle trap or hang keeps its batch in a logged temporary file and is bisected to one input at 5 s a run. `make check` runs 6000 wire and 3000 zone cases; `make fuzz` `DNS_FUZZ_N` each, 300000 by default, about 12 s (`DNS_FUZZ_SEED`). Blood-only fuzz_tests.blood: 3000 frames (a tenth random bytes, the rest mutated) through `unpack` (what packs unpacks to the same message and text) and 1500 zones through `ZoneParser` and `new_rr`. No trap or hang was found in several million wire frames and zones over many seeds.
   - Done: benchmarks (9c). `make bench`: bench/bench.blood (workspace member `dns_bench`, `blood bench bench`: pack compressed and not, unpack, zone parse, Ed25519 sign, Ed25519, ECDSA P-256 and P-384 and RSA 2048 verify), then interop/bench_test.go, miekg's on the same inputs read from the Blood source; no thresholds. bench_tests.blood and `TestBenchInputs` (in `make check`) check the inputs succeed in each (the response repacks to the same octets, 86 records, every RRSIG verifies, and both sign to the pinned `ED25519_SIG`), as a bench cannot fail and would otherwise time an error path. README table from one M4 run; ECDSA P-256 verify is about 14 times miekg's time, the rest within about 2x either way.
   - Follow-up from 9c: ECDSA P-256 verify was about 14 times miekg's time (530 µs against 37.5 µs on the M4). Done: p256.blood, a fixed four-limb Montgomery P-256 verifier (Straus over width-9 and width-5 non-adjacent forms, a precomputed table of odd multiples of G, 1/s by a binary Euclid, no field inversion), takes about 25 µs, two thirds of miekg's time; `make bench-ecdsa` fails over 0.90 of it. `ecdsa_check` uses it for algorithm 13; p256_tests.blood checks it against the `std.bigint` verifier.
   - Follow-up, P-384: it was on `std.bigint`, 1.2 ms against Go's 0.33 ms. Done: p384.blood, p256.blood's method on six limbs (a general Montgomery reduction for p and n, width-8 table of 64 odd multiples of G), takes about 90 µs, under 0.3 of miekg's time; `ecdsa_check` uses it for algorithm 14, the bench and `make bench-ecdsa` cover both curves, and p384_tests.blood checks it against the `std.bigint` verifier, which is now test-only (ecdsa_bigint_tests.blood).
   - Lesson from the P-384 work: once `p384_check` was reachable, P-256 verify went from 25 to 55 µs under `blood bench` (an ordinary `blood build` was unaffected). The compiler builds in shards and inlines only bodies it has copied into the caller's shard; in the large bench shard it stopped copying the helpers of helpers, so each P-256 multiplication made nine calls (four row products, four reduction steps, one final subtraction). Both files now keep each field operation whole in one function written on the `carrying_add`, `borrowing_sub` and `mul_hi` intrinsics, with the multiplication and squaring out of line, so a missing copy costs at most one call for a whole operation. Found by disassembling the bench binary and the shard objects (`nm` shows a forced-inline helper as an undefined symbol); `make bench-ecdsa` catches it.
   - Done: README API map (9d). Twelve tables (message, record, error, zone file, EDNS0, SVCB, DNSSEC, TSIG and SIG(0), client, server, transfer and UPDATE, utility), 255 rows, cover all 1182 exports of miekg v1.1.57 (1180 in `dns`, 2 in `dnsutil`: 127 types, 11 interfaces, 63 functions, 324 methods, 386 fields, 228 constants, 43 variables): 1064 have a Blood name, 98 are not ported, 12 blocked (TLS, X.509) and 8 not applicable, each with its reason. Interop `TestApiMap` (in `make check`) reads miekg with go/ast and the README tables, and fails on an uncovered export, a miekg name that does not exist, a `dns.` name the Blood source does not declare (declarations and enum variants read from the .blood files), a constant whose Blood value differs (miekg's values printed by a generated program; `X*` globs mapped through `dns.P<NAME>` templates, explicit rows by `dns.<SAME>` or in order), a record, EDNS0 option or SVCB key type without its `Data`, `EdnsOption` or `SvcParam` variant, or a not-ported row without a reason. The old tables' unqualified names (`ReadMsg`, `Net`, `Shutdown`, `SetUpdate`...) are now `T.M`, and `MsgInvalidFunc` (not in v1.1.57) is gone.

## Tools

- Done: `tools/dig` (`bdig`), a Blood extra CLI built on the client: a
  dig-like query tool (`[options] [@server] name [type]`, default type
  `A`, resolv.conf default server) and a `--check <file>` runner for
  live-resolver integration checks (1.1.1.1, 8.8.8.8). The parser and
  expectation matcher are pure and unit-tested in
  `tools/dig/dig_tests.blood`; `make check` builds `bin/dig` and
  `make integration` runs `tools/dig/checks.txt` (not in `make check`:
  needs outbound network). Design and implementation notes:
  `docs/plans/2026-12-30-dig-tool-design.md`.

## Risks to check first

- Crypto and TLS support in Blood's stdlib. Items 4 and 5 are done; DoT
  landed in 0.4.0 on Blood's own `tls`/`tls.io` packages (pre-alpha,
  unaudited) as the `dns.dot` tier — `Client.Net = "tcp-tls"` stays
  unported, a TLS stream being no socket. DoH is the `dns.doh` tier on
  `http`.
- Concurrency primitives for a multi-worker server. The pipelined client avoids needing them; see item 6.

## History

- 0.6.1: hardening, algorithmic indexing, and modular architecture release
  — canonically sorted `AuthoritativeZone` owner/cut/DNAME/NSEC/NSEC3
  index (`pkg/dns/zone/denial_index.blood`) emitting minimal targeted RFC
  4035 `NSEC` and RFC 5155 `NSEC3` denial proofs ($O(\log N)$ lookups and
  single-hash NSEC3 queries capped by `max_nsec3_iterations`); enforced
  `RfcCache.config.max_entries` (`len`, `evict_expired`, expired-first and
  soonest-expiring eviction) over NUL-framed binary keys; eliminated all
  unseeded `std.Map` usage on untrusted wire/cache/zone inputs (`CookieJar`
  and bounded `OpportunisticProbeTable` on `std.SecureMap`, deterministic
  `group_rrset_indices` across `serial`, `truncate_rrset`, `validate`,
  `catalog_notify`, and `zone_signer`); redacted `Show` and added `.wipe()`
  + `defer`/error-path secret zeroization across HPKE and ODoH; unified
  Ed25519/ECDSA/RSA signing behind `SigningKey` (`sign_zone_with`,
  `sign_zone_with_ksk_key`) with direct 64-bit limb `BigInt` shifts and
  shared `rsa_build_em`; enforced uncompressed wire names in DSO Subscribe,
  EDNS CHAIN/Report-Channel, `DSYNC`, and DNR ADN; streamed `ZONEMD`
  digests in one lazy sort pass; promoted `RR.soa_serial`; fixed
  `PrivateRegistry` short-name table isolation; and split modules so every
  0.6.x source file sits below 750 lines.
- 0.6.0: full RFC feature-completeness release (`docs/RFCs/`) — January
  2027 IANA registries, RFC 1982/2181/9619 invariants, IDNA2008 /
  Punycode, RFC 8427 DNS-in-JSON, RFC 8490/8765 DSO, RFC 9018 DNS
  Cookies, deterministic zone emitter, `AuthoritativeZone` (wildcards,
  ENTs, DNAME, RFC 2136/3007/9664 DDNS & leases, IXFR journal & deltas,
  RFC 9432 catalog zones), DNSSEC chain-of-trust validator, RFC 8976
  ZONEMD, built-in IANA root KSK-2017/2024 & RFC 5011 rollover,
  pure-Blood RFC 6979 ECDSA P-256/P-384 & RSA-SHA256/512 signing,
  `RfcCache` (RFC 2308/8020/9520/8767/8198), iterative `Recursor`
  (QNAME minimization, RFC 9471 bailiwick glue, DNS64, DDR), pooled
  `DotClientConn`, DoH server, pure-Blood RFC 9180 HPKE + RFC 9230 ODoH,
  live UDP RFC 9953 DoC (`DocUdpTransport`), zero-FFI RFC 9250 DoQ
  stream/0-RTT engine (`DoqStreamTransport`), `rfc_property_tests.blood`,
  and `bdig` `+trace`, `+validate`, `+odoh`, `+idna`, and `+json`.
- 0.5.2: bug fixes from `std.Tape` property-based fuzzing — drain
  pre-buffered `Conn.rx` frames in `Pipeline.next` and `Pipeline.read`
  across `Pipeline.new` handoff, remove replaced `PrivateRegistry`
  entries before inserting a renamed mnemonic (with single-probe lookup),
  add four new property test suites (wire codecs, crypto/`TsigStream`,
  `PrivateRegistry`/DANE, `Conn`/`Pipeline`) wired into
  `make property-fuzz`, and add Hickory DNS v0.26.4 comparison columns
  to `docs/BENCHMARKS.md`.
- 0.5.1: pure-Blood performance release — stack-buffered LUT domain
  decoding and bounded RR pre-allocation, 3-level Karatsuba + 16-limb
  block Montgomery RSA-2048 verification, constant-time Ed25519 signing
  (5-bit signed comb + 10×62 Bernstein-Yang `safegcd` inversion + cached
  expanded key in `PrivateKey`), buffered zero-copy TCP framing with
  `send_vectored2` and lazy `Poller`, refreshed `v0.5.1` baseline
  (`docs/BENCHMARKS.md`), and comparative audit/benchmarks against Rust
  Hickory DNS v0.26.4 (`docs/HICKORY_COMPARISON.md`).
- 0.5.0: Blood 0.0.30, standalone wire codecs and `PacketWriter`,
  direct zero-allocation `RR.len` and uncompressed `Msg.len`, opt-in
  `PrivateRegistry` with open-addressed mnemonic indexing, DANE TLSA
  and SMIMEA helpers, DoT server adapters, encrypted AXFR/IXFR over
  TLS, and the 280-row comparative benchmark baseline (`docs/BENCHMARKS.md`).
- 0.4.0: the capability split (four packages, one `namespace dns`, the
  pure root at `caps: [.Clock, .Fs, .Random, .Scheduler]`), the resolver core (`QueryTransport`,
  `Config`, CNAME chasing, the RFC 2308 cache, RFC 2782 SRV discovery,
  deduplicated batches), the encrypted transports (`dns.dot`, RFC 7858,
  over tls/tls.io; `dns.doh`, RFC 8484, over http), DoT interop against
  a Go TLS server, and `bdig` `+dot`/`+doh` with live checks. Design:
  `docs/plans/2026-12-30-capability-tiers-and-transports.md`.

## Definition of done

Every miekg/dns public type and function either has a Blood equivalent listed in the README API map, or is marked as not applicable with a reason. Interop `TestApiMap` enforces this over every export of miekg v1.1.57, `dnsutil` included (1182: 1064 mapped, 118 not ported, blocked or not applicable), with Blood names and constant values checked against the source. The interop suite round-trips every RR type and every message feature against miekg/dns v1.1.57.
