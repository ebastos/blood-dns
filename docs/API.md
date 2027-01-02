# blood-dns API reference

The complete API of the `dns` library: how each part works, every
divergence from [miekg/dns](https://github.com/miekg/dns) v1.1.57, and
the API map that holds every miekg/dns export to a Blood name or a
reason it is not ported.

One API, four capability tiers: the workspace is the pure `dns` package
(the codec, zone parser, DNSSEC, crypto, `ClientConfig` and the resolver
core; `caps: [.Clock, .Fs, .Random, .Scheduler]`, all caller-provided services — it
opens no socket, runs no process, spawns nothing), `dns.net` (`net/`:
the client and server), `dns.dot` (`dot/`: DNS over TLS) and `dns.doh`
(`doh/`: DNS over HTTPS).
Every file declares `namespace dns`, so the names below are the same
whatever the tier declares them; a consumer depends on the tiers it
uses and grants only their caps. Methods live in the package of their
type (a split made in 0.4.0; see docs/PLAN.md).

The interop test `TestApiMap` (run by `make check`) enforces the map
tables in this file against miekg/dns v1.1.57 and the Blood source: a
miekg export missing from the map, a Blood name the source does not
declare, or a not-ported row without a reason fails the suite. See
[TESTING.md](TESTING.md) for how the library is verified.

## API

- `dns.Msg.query(id, name, qtype)` creates a recursive IN query. Use
  `client.exchange_once(addr, msg)` for miekg's `Client.Exchange`, or the
  Blood extras: `client.lookup` for a random ID, or
  `client.exchange(addr, msg)` for a caller-built message. The latter
  preserves your ID and flags. Its reply must match the request's ID,
  opcode and question: a header-only reply (as 9.9.9.9 sends REFUSED) is
  `Mismatch` over TCP and ignored over UDP, where miekg's `Client`
  returns it, matching by ID alone.
- `msg.pack()` returns a compressed wire packet. Use `msg.pack(false)` to
  disable compression and `dns.unpack(packet.view_of())` to parse it. As in
  miekg, names that may not be compressed (SRV and DNAME targets) can still
  be pointed to by later names. `msg.len(compress)` is the exact packed size,
  like miekg `Msg.Len`, and is not capped at 64 KiB; `msg.len(false)` sizes
  without storing the packet. miekg's `Len` overcounts
  an OPENPGPKEY, DNSKEY, KEY or RKEY key, CERT certificate, RRSIG or SIG
  signature, DHCID digest or HIP or IPSECKEY public key whose length is not a
  multiple of 3 octets (it uses the base64 decoded-length bound), an NSEC3
  (it counts the base32 text of the next hashed owner and 2 octets more), an
  empty NSEC, NSEC3 or CSYNC type bitmap (counted as 2 octets), an APL prefix
  whose masked address ends in zero octets (counted before they are dropped),
  an IPSECKEY or AMTRELAY gateway host that is the root or has escapes (it
  counts the text and 1 octet), and TXT, SPF, HINFO, NAPTR, X25, UINFO, GPOS,
  AVC and NINFO strings and CAA tags with escapes (it counts the escaped
  text), so its `Truncate` can drop a record Blood keeps. `msg.clone()` is a
  deep copy (miekg `Msg.Copy`). `dns.MIN_MSG_SIZE` (in `dns.net`, 512),
  `dns.DEFAULT_MSG_SIZE` (4096) and `dns.MAX_MSG_SIZE` (65535) are
  `MinMsgSize`, `DefaultMsgSize` and `MaxMsgSize`. The codec checks bounds,
  RDLENGTH and the
  63-octet label and 255-octet name limits, and rejects reserved label types.
  Bytes after the last record are ignored, as in miekg's `Unpack`. A
  message that ends before its header counts do keeps what is there, as
  miekg's does: a header alone has no sections, a question cut after its
  name or type has type or class 0 (one octet of class is dropped), and
  a section stops at the end with fewer records. A missing question
  name, a cut type and a record cut short are errors. A
  compression pointer must lead strictly backwards and the name it reaches
  must end before it, with at most 126 pointers per name (miekg's cap; miekg
  also follows forward pointers). Decoded names use miekg's escapes: `\.`,
  `\ `, `\"`, `\\` and the other specials, `\DDD` for other bytes outside
  printable ASCII. Packing accepts `\X` and `\DDD` (at most 255). It is
  stricter than miekg here: a backslash followed by one or two digits (`\1x`,
  `\12`) and `\256` and above are errors, where miekg takes the digits
  literally or wraps the value modulo 256. Escaped output changed with this
  release: a space is now `\ ` rather than `\032` (`a\032b.` normalizes to
  `a\ b.`), and `"`, `'`, `@`, `;`, `(`, `)` are escaped too. TCP length
  framing is handled separately. `dns.is_msg(packet)` ports miekg `IsMsg`:
  it is true exactly when `packet` is at least the 12-octet header, even
  when the message is malformed or over 65535 octets; use `dns.unpack` to
  decode the message.
- Private RR codecs are an opt-in, caller-owned `dns.PrivateRegistry`
  (Blood extra): there is no package-global type table, and two registries
  decode the same type code independently. A `dns.PrivateCodec` has a
  `name`, nonzero bounds `max_rdata` (u16), `max_text` (u32) and
  `max_tokens` (u32), and the callbacks `from_wire`, `from_text` and
  `to_text`. `PrivateRegistry.new(duplicate)` defaults to `.Reject`;
  `add(code, codec)` accepts only the RFC 6895 private-use range 65280
  through 65534 and a canonical upper-case name of at most 63 octets that
  is not a standard type or class mnemonic or any `TYPE` or `CLASS`
  prefix, rejects zero bounds and invalid names with `.InvalidRecord`,
  and returns false on a
  duplicate code under `.Reject` (keeping the first codec) or replaces it
  under `.Replace`. `remove`, `contains`, `len`, `codec` and
  `code_for_name` inspect the registry. `dns.unpack_with(wire, reg)` and
  `dns.unpack_into_with(wire, question, reg)` (Blood extras) apply a
  registry to answer, authority and additional records; they keep each
  registered record as `dns.Data.Unknown` (the canonical RDATA codec
  output, no new `Data` variant) and leave unregistered private codes and
  unknown non-private types as `Unknown`; ordinary modeled types keep
  their typed variants, and the no-registry `dns.unpack`/`dns.unpack_into`
  paths never consult codecs. Packing needs no registry because the
  canonical bytes are already in the record. The wire path bounds each
  input and output by `max_rdata` and rejects a codec error or oversize
  value with `.InvalidRecord`, and caps cumulative canonical output across
  all three sections at 65535 octets (the 257th 255-octet record fits; a
  258th or the same total split across sections fails). It skips codecs
  for RDLENGTH 0, as miekg's `noRdata` does, so dynamic UPDATE deletes and
  prerequisites keep their empty record; miekg's global
  `PrivateHandle`/`PrivateHandleRemove` overwrite by default, skip the
  private-range and name checks and have no cumulative output cap. Blood's
  range/name validation is covered by unit tests, and its stricter wire
  behavior is pinned in interop.
- Private zone text is opt-in through
  `dns.new_rr_with_registry(text, reg)` and
  `dns.ZoneParser.new_with_registry(text, origin, file, reg)` (Blood extras):
  registered mnemonics and numeric `TYPEnnn` records route to the codec,
  `\#` uses `from_wire` (except RDLENGTH 0 skips the callback) and any
  other RDATA tokenizes into string tokens for `from_text`. A registered
  private record has no dynamic-update empty shortcut: `a. ISBN\n` (an
  immediate newline) fails `unexpected newline`, while `a. ISBN   \n`
  (only blanks before the newline) calls `from_text` with an empty list, as
  miekg's private records do. The parser snapshots the caller's registry by
  value, and `$INCLUDE` and `$GENERATE` inherit that snapshot. `from_text`
  receives at most `max_tokens` tokens totaling at most `max_text` octets,
  and both text parsers check their canonical output against `max_rdata`
  before returning it. In RFC 3597 form a declared length over
  `max_rdata` is refused before its hex is read or decoded, and hex
  accumulation is bounded by the declared length. Blood refuses over-bound
  records with a `ParseError` naming the bound (`private RDATA exceeds
  max_rdata`, `max_text` or `max_tokens`) where miekg accepts them; codec
  errors keep the codec's message with miekg's locations.
- Private record presentation is opt-in through
  `dns.RR.to_string_with(rr, reg)` and
  `dns.Msg.to_string_with(msg, reg)` (Blood extras): registered `Unknown`
  records print the codec's `to_text` with the registered mnemonic and
  class mnemonic, questions use the registered mnemonic, and the ordinary
  `RR.to_string`/`Msg.to_string` never consult a codec. `to_text` output is
  used only when the record's canonical bytes fit `max_rdata`, the text
  fits `max_text`, and the text contains no CR or LF; otherwise that record
  falls back to RFC 3597 (`CLASSn TYPEn \# ...`). A standalone
  `RR.to_string_with` also enforces that 65535-octet cap on its record. The
  message shares one 65535-octet presentation budget across the OPT
  pseudo-section and all sections, counting only successful private text, so
  records that do not fit fall back without consuming the remaining
  budget. Empty canonical RDATA still calls `to_text`. Registered
  question types keep their mnemonic even when records fall back.
- `msg.truncate(size)` ports miekg `Msg.Truncate`. It works per record, not
  per RRset, with a 512-octet floor, and returns whether to pack compressed:
  false if the message already fits uncompressed, which leaves it unchanged.
  Otherwise it keeps records in order while they fit compressed and stops at
  the first that does not. OPT is kept and moved last, TC is set if any
  record (additional included) was dropped, and a message ending in TSIG (now
  a typed `Tsig` record, no longer `Unknown`) is left alone.
- `rr.to_string()` and `msg.to_string()` print miekg's `RR.String()` and
  dig-like `Msg.String()` text, including the OPT pseudo-section, and are
  checked against miekg on random messages. Types Blood does not model print
  in RFC 3597 form (`TYPE35 \# 2 abcd`) even where miekg has a typed struct.
  An EDNS0 option miekg's option unpack refuses (a bad length, say) prints as
  `LOCAL OPT`; miekg rejects such a message. Known divergence: EDE or ESU
  text that is not UTF-8 also prints as `LOCAL OPT`, where miekg prints the
  raw bytes (a Blood `str` must be UTF-8); likewise NULL data that is not
  UTF-8 prints in RFC 3597 form after miekg's `;` comment prefix. The
  pseudo-section is the first OPT; unpack allows only one. Not covered,
  because `unpack` rejects messages miekg accepts and prints: more than one
  OPT, OPT outside the additional section, OPT with an owner other than the
  root (see the server notes below), and a CAA tag that is not UTF-8.
- `rr.header_string()` ports miekg `RR_Header.String`: the owner, TTL,
  class and type with a trailing tab, using miekg's class and type text
  (`CLASS<n>` and `TYPE<n>` for unnamed values), and a leading `;` for
  OPT. It does not print the RDATA; `rr.to_string()` prints the whole
  record.
- `rr.to_rfc3597()` ports miekg `RFC3597.ToRFC3597`: it returns the record
  with the same owner, class, TTL and type code and its RDATA replaced by
  the generic octets of uncompressed `rr.pack(false)` (`.Unknown { code,
  bytes }`, whose `to_string()` is the RFC 3597 `\# len hex` text with
  numeric `CLASS<n>` and `TYPE<n>`). Names in the RDATA are uncompressed,
  a record with no RDATA gives empty bytes, and packing errors propagate
  as `dns.Error` (an invalid owner or RDATA name is `InvalidName`, RDATA
  over 65535 octets `TooLarge`). An existing `.Unknown` record is returned
  with its code and octets unchanged after its owner name and RDATA length
  are checked, so conversion is idempotent; unknown RDATA is opaque. Known
  divergences: CAA values and URI targets keep backslash octets as received
  in the generic bytes, where miekg's repack can reinterpret them (see the
  record notes below); and for an empty TXT, SPF, AVC or NINFO record (no
  character strings), miekg's `ToRFC3597` fails with `dns: buffer size too
  small` (its pack writes a zero byte outside the counted length), while
  Blood returns empty generic octets. The result for a typed record is only
  its generic representation: `pack` still refuses `.Unknown` with a typed
  code (keep the original typed record, or with `g = rr.to_rfc3597()?` use
  `dns.new_rr(g.to_string())` to decode the generic text back to a typed
  record).
- `dns.new_rr(text)` ports miekg `NewRR` for one record: owner, TTL and
  class in either order (`TYPEnnn`, `CLASSnnn`, TTL units such as `1h30m`),
  comments, parentheses and quoted strings, with origin `.` and a default
  TTL of 3600. It returns `.None` for blank or comment-only text and fails
  with a `dns.ParseError` whose `to_string()` is miekg's error text,
  positions included. Every type miekg parses from text takes miekg's
  syntax (CERT with miekg's mnemonics): all the typed types below but OPT,
  NULL, TSIG and ANY, which fail as in miekg with
  `<TYPE> records do not have a presentation format`; RRSIG and SIG times
  are `YYYYMMDDHHMMSS` (as Go's `time.Parse` reads it, a fraction of a
  second ignored) or seconds, and type bitmaps are kept in the order
  written, repeats included, as in miekg; SVCB and HTTPS take miekg's
  SvcParam syntax, with pairs and mandatory keys kept in the order written
  and a repeated key refused at pack, as in miekg; LOC numbers follow Go's
  `ParseFloat` (an altitude below -100000m wraps, as in miekg); GPOS fields
  are kept as written once `ParseFloat` reads them; X25 reads its token
  unquoted and UINFO only its first string, as in miekg; L32 takes an IPv4
  or IPv4-mapped address; APL fails with miekg's errors, Go's `strconv` and
  `net` text included; TKEY key and other-data lengths are read and
  ignored. miekg's altitude depends on the platform: arm64, ppc64 and s390x
  fuse its multiply and add into one rounding, and arm64 saturates a value
  of 2^63 or more where amd64 gives 0; Blood always gives amd64's result;
  every type takes RFC 3597 `\# len hex`, and a typed one unpacks it (extra
  octets ignored, as miekg does). No RDATA at all gives the RFC 2136 empty
  value. `$TTL` and `$ORIGIN` apply to the records after them, as in
  miekg (a lone `$TTL` or `$ORIGIN` line gives no record); `$INCLUDE`
  fails with `$INCLUDE directive not allowed`, where miekg's `NewRR` reads
  the file. `$GENERATE` gives its first record, as in miekg's `NewRR`,
  and fails if reading it reached a bad `${...}` modifier.
  `dns.string_to_ttl` ports `stringToTTL`. `dns.new_rr_with_registry(text,
  reg)` is a Blood extra that also recognizes `reg`'s private mnemonics and
  parses their RDATA with its codecs (see the private RR bullet). For every
  type it parses
  `new_rr(rr.to_string()) == rr`, except with empty RDATA, a TKEY (it
  prints as a comment), an X25 address with a blank, `;`, `(` or `)` (it
  prints unescaped, as in miekg), a CAA value or URI target octet `\` (its
  text is ambiguous, as in miekg), an unknown or reserved key name in SVCB
  mandatory (it is key 65535, which prints as nothing), type 0 or 65535 in
  a type bitmap or as an RRSIG or SIG type covered (they print as `None`
  and `Reserved`, which do not parse) or an NSEC3 with types and an empty
  next hashed owner (from the wire, or from text of 1, 3 or 6 base32
  characters, which decodes to no octets: its first type reads back as the
  owner, where miekg keeps and prints the text), and interop
  checks new_rr against miekg on random record text, edge cases and
  mutations: same accept/reject, errors, wire and text. Known divergences:
  names get canonical escapes, and a name escape the packer refuses (`\1x`,
  `\256`, a final lone backslash) fails to parse; hex (RFC 3597 bodies of
  untyped types, SSHFP, TLSA, SMIMEA, DS and its kin, ZONEMD, NSEC3 and
  NSEC3PARAM salts, EID, NIMLOC, the HIP HIT and the TKEY key and other
  data), base64 (OPENPGPKEY, CERT, DNSKEY and its kin, RRSIG, SIG, DHCID,
  the HIP and IPSECKEY keys) and base32hex (the NSEC3 next hashed owner)
  are decoded at parse time, where miekg fails at pack with the same Go
  error text; a typed RFC 3597 body Blood cannot unpack fails as
  `bad RFC3597 Rdata for <TYPE>`, not with miekg's unpack error; a CAA tag
  that is not UTF-8 is refused; miekg packs an NSEC3 hash length of 20
  whatever the hash decodes to, an NSEC3 salt of 128 octets or more and an
  NSEC3PARAM salt over 255 octets with a wrapped length, where Blood packs
  the decoded lengths and refuses to pack a salt or next hashed owner over
  255 octets. Likewise miekg packs TKEY key and other-data lengths as
  written, Blood the decoded ones. An L32 locator that is IPv6 but not
  IPv4-mapped is refused, where miekg packs 0.0.0.0. miekg packs an
  AMTRELAY with the D bit and gateway type 1-3 without its gateway; Blood
  refuses to pack it. A TKEY algorithm is kept as written, as in miekg: a
  relative one, which miekg cannot pack, packs as absolute, and one with a
  name escape the packer refuses parses but does not pack. A non-ASCII APL
  family is quoted with `\u` escapes in `failed to parse APL family`, where
  Go's `strconv.Quote` keeps printable Unicode. With no RDATA miekg packs
  zero fields (20 octets for SOA); Blood packs an empty RDATA, and prints
  HINFO as `"" ""`. RDATA that ends before a name, which miekg leaves
  empty, counts as this case. A line that starts with a blank has the empty
  owner, as in miekg, which packs it as the root; Blood's pack refuses it.
- `dns.ZoneParser.new(text, origin, file)` ports miekg `ZoneParser`:
  `next()` returns each record of a zone (`.None` at the end), with owner,
  TTL and class carried over from earlier lines, `@` and relative names
  taking the origin, and `comment()` giving the comment on the last
  record's line, as miekg's `Comment()`. `$TTL` sets the TTL for records
  that omit one, else the last explicit TTL is used, else
  `set_default_ttl(ttl)`'s value, else the record fails with
  `missing TTL with no previous value`; as in miekg there is no SOA minimum
  fallback. `$ORIGIN` changes the origin. Errors are miekg's, the file name
  prefix included, and the first one sticks. `$INCLUDE file [origin]` is
  refused unless `set_include_allowed(true)`, as in miekg; a relative file
  name is joined to the directory of the including file's name as Go's
  `filepath.Join` and `Dir` do, includes nest at most 7 deep, and an
  included file inherits the whole default-TTL state (the `$TTL` value,
  else the last explicit TTL, else the `set_default_ttl` value) but not the
  owner, and its own `$TTL`, explicit TTLs and `$ORIGIN` end with it.
  `$GENERATE start-stop[/step] text` repeats the text once per value with
  `$` replaced, as miekg's generate.go does: `${offset,width,base}` with
  base `d`, `o`, `x` or `X` (no `n`, as in miekg v1.1.57), `$$` and `\$`
  for a `$`, its range and modifier errors, and modifier errors raised
  where its reader meets them, after the records before. The generated
  lines are parsed with the directive's origin, file and `$INCLUDE` state,
  but with a default TTL of 3600, no owner and no nested `$GENERATE`; their
  errors count lines from 1 of the generated text.
  Interop compares random zone files, mutated or not, with includes
  (nested, absolute, relative with `..`, missing, recursive) and
  `$GENERATE` lines, against miekg's `ZoneParser`: records, wire, text,
  comments and errors with file:line:col. `dns.ZoneParser.new_with_registry(
  text, origin, file, reg)` is a Blood extra for private RR text: it
  snapshots `reg` by value and inherits it through `$INCLUDE` and
  `$GENERATE` subparsers (see the private RR bullet). Known divergence: an `$INCLUDE`
  of a directory fails to open with `is a directory`, where miekg opens it
  and fails with Go's bare `read` error.
- A relative name that the origin makes longer than 255 octets (an owner, a
  name in RDATA, an `$ORIGIN` or an `$INCLUDE` origin) is refused with its
  field's bad-name error, where miekg's `toAbsoluteName` does not check the
  length and takes it, failing only when it is packed. That includes a
  `$GENERATE` of relative `$ORIGIN`s, each relative to the last.
- Reading an `$INCLUDE` file is host access, which this package does not
  take (its `caps` stay `.Net`, `.Clock` and `.Random`). `next()` needs
  nothing and fails such an include with miekg's open error and
  `operation not permitted`. `next_including()` reads files through the
  `dns.ZoneFiles` service: a program provides `dns.ZoneFiles.Fs`, which
  reads with `std.sys.Fs` from its own capabilities, or its own layer (an
  in-memory map, a sandboxed directory), for example
  `provide { std.sys.Host, dns.ZoneFiles.Fs } { zp.next_including()? }`.
  The default layer, `dns.ZoneFiles.Denied`, refuses every read. A file
  that is not UTF-8 fails with `invalid argument`. A callback field would
  need to be a closure the parser stores; a service keeps the access
  visible in the caller's `needs` and lets a test provide `std.sys.MemFs`.
  Likewise an OPT record parses with any owner, but Blood packs OPT only
  with the root as owner.
- DNSSEC hashing (RFC 4034): `Dnskey.key_tag(k)` with the algorithm 1
  special case, `rr.to_ds(digest_type)` for a DNSKEY, CDNSKEY or KEY
  (`dns.SHA1`, `dns.SHA256` or `dns.SHA384`, else `.None`),
  `dns.canonical_name(s)` (absolute, ASCII lowercase), `rr.canonical()`
  (the owner and the RDATA names on miekg's list lowercased) and
  `dns.canonical_rrset(rrset,orig_ttl,labels)`, the signed RRset wire of
  miekg's `rawSignatureData`: wildcard owner, original TTL, sorted by
  RDATA, duplicates dropped. `dns.algorithm_to_string` and
  `dns.string_to_algorithm` port miekg's `AlgorithmToString` and
  `StringToAlgorithm`; `dns.hash_to_string` and `dns.string_to_hash` port
  `HashToString` and `StringToHash`. Names match case-sensitively and
  unknown codes or names give `.None`, where miekg's map lookups give
  `""` or 0. Interop compares tags, DS records and RRset wire
  (`TestDNSSECHashing`) with miekg's `KeyTag`, `ToDS` and a copy of
  `rawSignatureData` over random records and keys, and the lookup tables
  (`TestTableApiAlgorithmAndHash`) with `AlgorithmToString`,
  `StringToAlgorithm`, `HashToString` and `StringToHash` across all byte
  codes.
  Deliberate divergence: digest type 5 is GOST R 34.11-2012 in the IANA
  registry ([RFC 9558](https://www.rfc-editor.org/rfc/rfc9558)), but
  miekg names it `SHA512` and `ToDS` digests it with SHA-512. Blood has
  no `SHA512` and `to_ds(5)` gives `.None`, so no DS that claims GOST but
  carries SHA-512 is published. For the same reason `dns.hash_to_string(5)`
  and `dns.string_to_hash("SHA512")` give `.None`; DHU and N3U
  presentation still prints miekg's `SHA512` for hash code 5.
  Known divergences:
  - A 2-octet RSAMD5 key has tag 0 (and DS records with tag 0), where
    miekg panics.
  - A name-only record with empty RDATA (wire MG with RDLENGTH 0) packs no
    RDATA, where miekg packs the root.
  - Key RDATA over 4096 octets gives tag 0 (except for algorithm 1) and no
    DS.
  - The parser canonicalizes escapes, so the text `\065b.` is hashed as
    `ab.`, where miekg hashes `Ab.`.
  - More than 12 records with equal RDATA but other wire (class, type) may
    sort differently, as Go's sort is unstable there.
  - miekg's list is RFC 4034 section 6.2 without HINFO, RRSIG and NSEC
    (NXT and A6 are not modelled). RFC 6840 section 5.1 lowercases the
    RRSIG signer name and drops only NSEC; like miekg, Blood does not
    lowercase RRSIG.
- RRSIG verification: `sig.verify(key,rrset)` ports miekg's
  `RRSIG.Verify` with its checks, order and errors (`dns.DnssecError`,
  printed as miekg's `bad rrset`, `bad key`, `bad algorithm` and `bad
  signature`; `no signature found` if `sig` is not an RRSIG). The signed
  data is the RRSIG RDATA without the signature and `canonical_rrset`.
  Ed25519 (algorithm 15, RFC 8080), RSA (5, 7, 8 and 10: RSASHA1,
  RSASHA1NSEC3SHA1, RSASHA256 and RSASHA512, RFC 3110 and RFC 5702) and
  ECDSA (13 and 14: P-256 with SHA-256 and P-384 with SHA-384, RFC 6605)
  have verifiers, as in miekg; other algorithms give `bad algorithm`. An
  RSA key is decoded as miekg's `publicKeyRSA` does
  (`bad key` for a key under 66 octets, an exponent length of 0 or over
  4, a leading zero octet in the exponent or modulus, a modulus under 64
  or over 512 octets, or an exponent over 2^31-1); the signature is then
  checked as Go's `rsa.VerifyPKCS1v15` does, whose errors miekg passes
  on and Blood prints the same: `crypto/rsa: public modulus is even`,
  `public exponent too small or negative` (an exponent of 1), `public
  exponent is even`, in that order, then `crypto/rsa: verification
  error` for a signature that is not the modulus length, not under the
  modulus or not the PKCS #1 v1.5 encoding of the hash. RSA verification
  runs on `std.bigint`, in variable time (the inputs are public); a
  4096-bit verify takes about 0.1 ms, as in Go (measured on Apple
  M-series). RSA does not sign (see below). Keys of 64 octets (about
  512 bits) up are taken, as RFC 3110 and miekg take them; those under
  1024 bits are weak, so enforce a minimum with `key.rsa_bits()` (the
  modulus bit length of an RSA `Dnskey`, `.None` for other keys). An
  ECDSA key is decoded as miekg's `publicKeyECDSA` does: X || Y, `bad key`
  unless it is 64 or 96 octets. The rest is Go's `ecdsa.Verify`, so the
  outcome is `bad signature` for a key off the curve or with a coordinate not
  under p, for r or s not in [1, n-1], and for a signature that does not
  verify; the signature is split in half whatever its length (r first), so
  zero-padded halves verify, and a high s (n - s) verifies. ECDSA also runs
  in variable time, in Jacobian coordinates with the point at infinity
  handled. P-256 (crypto/p256.blood) and P-384 (crypto/p384.blood) are on four and six
  64-bit limbs in Montgomery form: u1 G + u2 Q in one pass over both
  scalars' non-adjacent forms, with the odd multiples of G precomputed,
  1/s by a binary Euclid, and the final x compared without a division. A
  P-256 verify takes about 0.026 ms against Go's 0.037, a P-384 one about
  0.09 ms against Go's 0.33 (measured on Apple M-series). crypto/p256_tests.blood
  and crypto/p384_tests.blood hold them to a `std.bigint` verifier
  (crypto/ecdsa_bigint_tests.blood, compiled for tests only) on edge cases and
  seeded random values. ECDSA does not sign (see below).
  As in miekg, the caller checks the rest: that the RRSIG's owner is the
  RRset's, and the validity period. The label count is not checked
  against the owner: a count over the owner's is not rejected, though RFC
  4035 section 5.3.1 calls it bogus, and an `ok` with a count under it
  (`Rrsig.is_wildcard_expansion(owner)`) only proves a
  wildcard-synthesized answer, so the caller must check the NSEC or NSEC3
  denial of a closer match (RFC 4035 section 5.3.4).
  `Rrsig.validity_period(utc)` is miekg's `ValidityPeriod`: its serial
  arithmetic always gives the plain inception <= utc <= expiration, so a
  period across the 2^32 wrap is not valid; `Rrsig.valid_now()` uses the
  wall clock. Interop (`TestVerify`) signs random RRsets with miekg and
  Ed25519, RSA (512 to 4096 bits, odd sizes, exponents 3 to 2^31-1, both
  RFC 3110 exponent length forms) or ECDSA keys (P-256 and P-384, Q = G
  and Q = -G, and a key d whose signatures have r = -e / d mod n, so
  u1 G + u2 Q is the point at infinity and must fail), tampers with most
  (the signature, every RRSIG and key field, the RRset), signs wildcards
  and verifies their expansions, and compares the errors and validity
  with miekg's. Known divergences:
  - A wildcard of no labels fails as a `dns.Error`, not miekg's `bad
    rdata` (miekg cannot sign the root wildcard `*.` for this reason).
  - Go 1.24 and later refuse RSA keys under 1024 bits with an error of
    their own unless the main module's `go` line is older than 1.24 or
    `GODEBUG=rsa1024min=0` is set; Blood keeps miekg's 512-bit minimum
    (RFC 3110), as miekg does under the interop module's `go 1.23`.
  - std's Ed25519 verify is stricter than Go's: it rejects small-order
    public keys, in canonical and non-canonical encodings, which Go
    accepts. The identity key (`AQAA...AA=` or `7v//...38=`, y = p + 1)
    with the signature R = identity, S = 0 verifies any message in Go and
    miekg, and is `bad signature` here.
- RRSIG signing, Ed25519 only: `sig.sign(key,rrset)` ports miekg's
  `RRSIG.Sign`. As in miekg the caller sets the RRSIG's key tag, signer
  name and algorithm (`bad key` if any is zero or empty) and its
  validity; `sign` fills in the owner and class of the first record, the
  type covered, the label count (less one if the owner starts with `*`,
  so `*x.` counts too) and the original TTL unless it is set, before
  anything else can fail. Ed25519 is deterministic, so the signature is
  miekg's byte for byte. RSA and ECDSA (5, 7, 8, 10, 13 and 14) give
  `dns: unsupported algorithm for signing`: their signing needs
  constant-time arithmetic that `std.bigint` does not offer. Other
  algorithms give `bad algorithm`. `key.generate(bits)` is miekg's
  `DNSKEY.Generate` for Ed25519 (256 bits, `bad key size` otherwise),
  from the system's random source; it returns a `dns.PrivateKey` and
  puts its public key in the `Dnskey`. RSA and ECDSA take miekg's sizes
  and then give the same unsupported error. `key.private_key_string(p)`
  writes miekg's BIND file (`Private-key-format: v1.3`, `Algorithm: 15
  (ED25519)`, `PrivateKey:` the base64 seed); the result is a plain
  `str` holding the secret, which nothing wipes.
  The seed is kept in a `std.crypto.Secret`, so a `dns.PrivateKey` is
  linear: consume each one with `p.wipe()`, which zeroes it (a `defer
  p.wipe()` covers every exit). `PrivateKey.from_seed(mut seed)` zeroes
  the caller's array; `p.expose_seed()` is a view of the secret itself,
  and anything made from it is not wiped. The key reader wipes its own
  copies (the parsed fields and the decoded seed), error or not.
  `key.new_private_key(text)` and `key.read_private_key(bytes,file)`
  read one as miekg's key lexer does: keys without case (Go's
  `strings.ToLower`), the byte after a `:` skipped, `;` comments, the
  last of a key winning, and miekg's `no private key seen` parse error.
  The format must be v1.2 or v1.3 (`bad private key` otherwise). RSA and
  ECDSA files are refused with the unsupported error. Interop
  (`TestSign`, `TestPrivateKey`, `TestGenerate`) signs random RRsets and
  templates with Blood and miekg from the same seeds and compares every
  field. Blood's signatures verify in miekg. It also reads random and
  mutated key files with both, and reads Blood's new keys back in miekg.
  Known divergences:
  - An empty RRset is `bad rrset`, and the RRSIG is left as it was;
    miekg panics.
  - A file without `PrivateKey` is `bad private key`; miekg returns no
    key and no error.
  - A token in a `no private key seen` error that is not UTF-8 is shown
    lossily, a U+FFFD for each maximal invalid sequence (`\ufffd`);
    miekg shows each byte (`\xff`). A colon's skipped byte can split a
    rune and leave such a token.
  - With an Ed25519 key, miekg's RSA and ECDSA algorithms fail in Go's
    signers (or sign Ed25519ph for RSASHA512); Blood fails as above.
- Denial of existence: `dns.hash_name(name,SHA1,iterations,salt)` ports
  miekg's `HashName` (RFC 5155 section 5: upper-case base32hex, `.None`
  where miekg gives ""), and `rr.nsec3_cover(name)` and
  `rr.nsec3_match(name)` its `NSEC3.Cover` and `NSEC3.Match`, quirks
  included. `nsec3_cover` is miekg-compatible and NOT safe for
  validation: the owner's own hash counts as covered, except when
  owner > next, so an existing name's own NSEC3 "denies" it; a name that
  does not hash compares as the empty text; nothing is capped or checked.
  Validators use `rr.nsec3_cover_checked(name,max)` and
  `nsec3_match_checked`: RFC 5155 section 8.3's strict interval (the
  owner's hash never covered), and `.None`, RFC 9276's insecure answer,
  above `max` iterations (`dns.NSEC3_RFC9276_ITERATIONS` is RFC 9276's
  0), for another algorithm, an owner label that is not a base32hex SHA-1
  hash, a next hash not of 20 octets, or a name that does not hash.
  miekg has no NSEC equivalents: `dns.canonical_compare(a,b)` is RFC 4034
  section 6.1's order (a `std.Ordering`, `Error.InvalidName` if a name
  does not pack), and `rr.nsec_cover(name)` and `rr.nsec_match(name)` use
  it (RFC 4035 section 5.4; the last record wraps round to the apex;
  nothing below a delegation or DNAME owner, per RFC 6840 section 4.1).
  None of these knows the zone: the caller checks that the owner is in
  the RRSIG signer's zone and that the name is below the signer. They
  are checked against the RFC 5155 Appendix A and B.1 hashes and RFC
  4034's example order. Interop: `TestNSEC3` compares random names,
  owners, salts and iteration counts with miekg, and the checked pair
  with the RFC 5155 interval over the hash octets; `TestNSEC` builds
  random zones with delegations and DNAMEs, sorts their NSEC chains and
  expects each name covered by its predecessor only, outside cuts.
  Known divergences:
  - A name with an escape the packer refuses (`\1x`, `\256`) does not
    hash, where miekg hashes it; a name of 256 octets does not hash,
    where miekg panics.
  - NSEC3 records hold the next hash as octets, so a lower-case next hash
    in zone text compares as upper case; miekg keeps the text, and covers
    names it should not.
- TSIG (RFC 8945), ported from miekg tsig.go: `m.set_tsig(name,alg,
  fudge,time)` adds the stub record (class ANY, original ID `m.id`) and
  `m.tsig()` returns it if last. `TsigKey.from_base64(secret)` holds the
  key as a `Secret` (wiped by `key.wipe()`). `m.tsig_generate(key,
  request_mac,timers_only)` returns the signed wire and its MAC;
  `dns.tsig_verify(wire,key,request_mac,timers_only)` the TSIG record.
  The `_at` forms take the time. Algorithms: `HMAC_SHA1`, `HMAC_SHA224`,
  `HMAC_SHA256`, `HMAC_SHA384`, `HMAC_SHA512`, by canonical name;
  `HMAC_MD5` and others are `TsigError.KeyAlg` (miekg no longer supports
  MD5). Errors are miekg's text: `.Sig`, `.Time`, `.KeyAlg`, `.NoSig`,
  `.Auth`, `.HexOverflow`; a bad secret gives Go's base64 error, an
  empty one `.EmptyKey`, and a message that does not decode a
  `dns.Error`. MACs compare in constant
  time, and the time is checked after the MAC. As in miekg:
  - The signed message's ID is the TSIG original ID.
  - A time signed of 0 is now and a fudge of 0 is 300.
  - BADKEY and BADSIG records go unsigned: no MAC, time 0.
  - A 1-octet request MAC and TSIG variables over 4096 octets are
    `.HexOverflow`.
  - No TSIG in additional is `.KeyAlg` (an empty record is checked);
    no additional records are `.NoSig`, a NOTAUTH rcode is `.Auth`.
    `.Auth` and `.NoSig` are unauthenticated: anyone can cause them.
  - A MAC shorter or longer than the HMAC's is `.Sig`. RFC 8945
    section 5.2.2.1 wants FORMERR for a long or overly short MAC and
    allows a truncated one, or BADTRUNC under local policy (5.2.4).
  - Names are lowered as text for the MAC, so an escaped capital in the
    key name (`\065.key.`) signs a message that does not verify.
  Callers must check what verify does not:
  - The algorithm and key name come from the record. Check both against
    the key expected, or a peer can choose a weaker algorithm for it
    (RFC 8945 sections 5.2.1 and 10: one algorithm per key name).
  - The TSIG error: treat a nonzero one (BADTIME, say) as failure.
  - The record's class and TTL are not checked.
  - There is no replay protection: a message verifies again and again
    inside the fudge window. RFC 8945 section 5.2.3 discusses caching
    the last time signed and rejecting earlier ones (which can refuse
    reordered UDP); doing so is the caller's job.
  Differences: `m` is not changed, nor is the wire (miekg drops the
  TSIG and rewrites the ID and count in place); the request MAC is
  octets, not hex; the key decodes up front, so a bad secret fails even
  where miekg skips the MAC; the packed message is uncompressed (miekg's
  default); a time past 48 bits is refused (miekg drops the high bits);
  `.NotLast` where miekg panics; verify is `.NotLast` (RFC 8945
  sections 5.1 and 5.2, FORMERR) unless the first TSIG in additional is
  the last record and the last octets, so all of the message is under
  the MAC and the record returned is the one checked (miekg cuts at the
  first TSIG: records after it fail its MAC by the count, but octets
  after it are ignored and verify; `unpack` still ignores octets after
  the last record); an empty secret (`TsigKey.new([])`,
  `from_base64("")`) is `.EmptyKey`, where miekg signs with it and so
  anyone can forge its MACs. A TSIG ending between fields and a name
  with a refused escape are errors (above). Records counted past the end
  of the message are none, so none is a TSIG and verify fails `.KeyAlg`,
  as in miekg.
  Interop: `TestTsigSign` compares random stubs, keys and messages with
  miekg's wire and MAC, and `TestTsigVerify` checks miekg- and
  Blood-signed messages, tampered, both ways. SHA-224 is ported (std has
  none) and checked against FIPS 180 and RFC 4231.
- TSIG keys can come from a `dns.TsigProvider` service (miekg's
  `TsigProvider`): `generate(rr,data)` and `verify(rr,data)` get the TSIG
  record, so a server or transfer can pick the key by the record's owner
  and algorithm. `m.tsig_generate_with(request_mac,timers_only,now)` and
  `dns.tsig_verify_with(wire,request_mac,timers_only,now)` use it (miekg
  `TsigGenerateWithProvider`, `TsigVerifyWithProvider`); the key forms
  above provide `dns.TsigProvider.Hmac(key)`, miekg's HMAC provider. The
  default, `dns.TsigProvider.None`, has no secrets: `TsigError.Secret`
  ("dns: no secrets defined", miekg's `ErrSecret`). A `verify` that
  returns normally accepts the MAC: only the time is checked after it.
- `dns.TsigKeyring` holds keys by name, each for one algorithm (miekg's
  `TsigSecret` map), and `dns.TsigProvider.Keyring(ring)` serves them:
  `ring.add(name,alg,move key)` (replacing and wiping a key held under
  that name; `.KeyAlg` without an HMAC, a `dns.Error` for a bad name,
  the key wiped either way), `ring.len()`, `ring.algorithm(name)` and
  `ring.wipe()`. Names and algorithms compare in canonical form. The
  provider fails `.Secret` for a name not held, as miekg does, and
  `.BadKey` ("dns: bad key", miekg's `ErrKey`) for a key held for
  another algorithm, where miekg computes that HMAC with it.
  `dns.TsigProvider.Pinned(pin)` forwards to the provider outside it
  after checking the record's name and algorithm against a `TsigPin`
  (`TsigPin.of(rr)`): another key, even one held, is `.BadKey`.
  - Keys are linear `Secret`s, so a keyring is a linear struct owning
    them in a linear `Vec`; `wipe` drains it, zeroing each. A provider
    layer only borrows its parameter, so `provide { ...Keyring(ring) }`
    lends the keys for the block, and the owner wipes the ring after
    (`defer ring.wipe()`). No key is copied: the layer indexes the
    `Vec` through a view and passes the HMAC a borrowed key. A provider
    has no state between records, so the pin of a request is a
    forwarding layer, and the request MAC and pin live in the `Conn`.
- `dns.TsigStream` signs or verifies a multi-message answer (AXFR, IXFR;
  RFC 8945 section 5.3.1) as miekg's `Transfer` and server chain it:
  `TsigStream.new(request_mac)`, then `s.sign(m,now)` or
  `s.verify(wire,now)` for each message in order, with the provider.
  Each message's MAC is the request MAC of the next; the first signs the
  full TSIG variables and the rest the timers only. `s.mac()` is the
  running MAC, `s.unsigned_run()` the unsigned messages since the last
  signed one. On failure the stream is unchanged; the caller ends the
  transfer, as miekg's does. The MAC chained is that of the record
  verified (`.NotLast` otherwise, above).
  Safe policy: for peers that sign every message (BIND, NSD 4.3 and
  later, miekg), require `s.unsigned_run() == 0` after every message,
  which also refuses an unsigned first or last message. Unsigned
  messages are not authenticated, as miekg takes them (laxer than RFC
  8945):
  - A message without a TSIG record last is taken unsigned (sign packs
    it so), any number in a row, first or last, where the RFC allows 99
    and wants the first and last signed. `unsigned_run()` under 100 and
    0 at the end gives the RFC's shape only, not its protection.
  - Unsigned messages are not in the next MAC (the RFC puts them there),
    so they can be changed or inserted unnoticed, and a peer that leaves
    messages unsigned the RFC's way does not verify. A TSIG stripped
    from a message is noticed only at the next signed one.
  - Nothing tells a stream cut short: a transfer ends at its closing
    SOA, which the caller checks.
  Interop: `TestTsigStreamMiekg` verifies AXFR streams from miekg's
  server (`Transfer.Out`), and `TestTsigStreamBlood` compares Blood's
  signed streams, some messages unsigned, with miekg's chained
  `TsigGenerate` and passes them through `Transfer.In`. Both tamper
  with streams (drop, swap, replace, strip a TSIG, flip a bit, insert an
  unsigned copy, drop the last, records after a TSIG with or without a
  copy of it, trailing octets) and compare with miekg's `ReadMsg`
  chaining, which `Transfer.In` is checked to match. Blood's `.NotLast`
  is bucketed where miekg's MAC fails on the count or it ignores
  trailing octets.
- SIG(0) (RFC 2931), ported from miekg sig0.go. `sig.sig0_sign(key,m)`
  (miekg `SIG.Sign`, Ed25519 only, as for RRSIGs) returns `m` packed
  uncompressed with the SIG record `sig` appended and counted. The
  caller sets the key tag, signer name, algorithm, inception and
  expiration; `sig` takes owner `.`, class ANY, TTL 0 and a zero type
  covered, labels and original TTL, then the signature. The signed data
  is the SIG RDATA (signer name as given) and the packed message.
  `dns.sig0_verify(wire,key)` or `sig0_verify_at(wire,key,now)` (miekg
  `SIG.Verify`) checks the SIG that ends `wire` with a KEY record the
  caller looked up, and returns the SIG. Errors, in miekg's order, are
  `dns.DnssecError`: `bad key`, `bad algorithm`, `bad time`
  (inception <= now <= expiration, 32-bit, no serial arithmetic),
  `signer name doesn't match key name` (ASCII case-insensitive), then
  Go's crypto/rsa errors or `bad signature`, and `bad key algorithm`
  for keys with no verifier (not RSASHA1NSEC3SHA1, as in miekg) or that
  do not decode. As in miekg, the SIG's owner, class, TTL and RDLENGTH
  are not signed, the KEY's flags, protocol and tag are not checked,
  octets after the SIG are signature octets, and signing fails `buffer
  size too small` over 65535 octets (`sig` keeps the signature). The
  caller checks that the key may sign for the message, and must not
  trust the SIG's owner, class or TTL or the KEY's flags or protocol.
  ECDSA signatures are malleable (zero-padded halves, a high s), so
  detect replays by the signed data, not a hash of the whole message. A
  compressed signer name is accepted as in miekg; it is not exploitable,
  as the signature must still verify with the key the name must own.
  - The message must decode and end in a SIG (`no signature found`);
    miekg takes the record from the caller. A message that ends before
    its counts do has no SIG and fails to decode, where miekg's walk
    gives `no signature found` or `overflowing unpacking signed
    message`.
  - A KEY of another algorithm than the SIG's is `bad key`; miekg
    hashes by the SIG's and verifies by the KEY's.
  - miekg drops the high octet of ARCOUNT less one, so it cannot verify
    a message with 257 or more additional records; Blood can.
  - A signature already in the template is dropped before signing;
    miekg signs it in and appends the new one after it.
  - A DNSKEY or CDNSKEY key is `bad key` (miekg takes a KEY).
  - With an RDLENGTH shorter than the rest of the message, the returned
    SIG's signature is every octet verified, to the end; miekg's record
    has only the RDATA's.
  - RSAMD5 and DSA, which miekg hashes for but does not sign, are `bad
    algorithm`.
  Interop: `TestSig0Sign` compares Blood's signed messages with miekg's
  byte for byte (up to 65536 octets) and verifies them in miekg;
  `TestSig0Verify` checks miekg's (Ed25519, RSA, ECDSA) with tampers
  (bits, header, ID, octets after, truncation, a forged record after,
  other keys, owners and algorithms, zero key tags, truncated keys,
  DNSKEY keys, unsigned fields, the validity period's ends, 257 or more
  records).
- DANE (RFC 6698, RFC 8162): `dns.tlsa_name(name, service, network)` and
  `dns.smimea_name(email, domain)` (miekg `TLSAName`, `SMIMEAName`), in
  the `dns` tier. `tlsa_name` requires a fully qualified `name`
  (`.Fqdn`) and a decimal port `0`..`65535` (`.Port`), preserving the
  case of `name` and the `network` string verbatim in
  `_<port>._<network>.<name>`. Leading `+`, leading zeros, a sign alone
  and an empty service follow Go's `net.LookupPort` numeric parser. Named
  services are not looked up and fail `.Port`, where Go reads the system
  service database; `network` is not validated on the numeric path, as
  in Go. `smimea_name` is the first 28 octets of SHA-256 of `email` in
  lower-case hex, then `._smimecert.<domain>`, with `domain` kept verbatim
  and no FQDN check. Callers following RFC 8162 pass only the mailbox
  local-part as `email`; like miekg's `SMIMEAName`, `smimea_name` hashes
  the whole supplied argument verbatim.
  `dns.certificate_to_dane(selector, matching_type, der)` (miekg
  `CertificateToDANE`, in the `dns.dot` tier) parses the DER certificate
  with `tls.Cert.parse` and returns the association in lower-case hex:
  selector 0 is the whole DER certificate and selector 1 its
  SubjectPublicKeyInfo (`tls.Cert`'s `spki` span); matching type 0 copies
  the bytes, 1 hashes them with SHA-256 and 2 with SHA-512. Any other
  selector or matching type fails `dns.DaneError.Selector` with miekg's
  error text before the DER is parsed. Malformed DER and certificates
  `tls.Cert.parse` refuses fail `tls.CertRejected`: its webpki profile is
  stricter than Go's `x509.ParseCertificate`, so (for example) an unknown
  critical extension, an X.509 v1 certificate or a SHA-1 signature is
  refused where Go and miekg's `CertificateToDANE` (which takes an
  already parsed `*x509.Certificate`) accept it; `TestDaneCertificates`
  pins the unknown-critical-extension case and its cause. No chain
  validation, validity-period check, key-usage or name check is implied.
  `dns.tlsa_from_cert(usage, selector, matching_type, der)` (miekg
  `TLSA.Sign`, in the `dns.dot` tier) returns a `dns.Tlsa` whose `usage`
  is stored verbatim and whose `certificate` holds the association bytes
  from `certificate_to_dane`; the record type is the caller's `Data.Tlsa`
  wrapper, not a field. `dns.tlsa_verify(rr, der)` (miekg `TLSA.Verify`)
  parses `der`, recomputes the association from `rr.selector` and
  `rr.matching_type`, and succeeds only on a byte-for-byte match; a
  mismatch fails `.Sig` (`ErrSig`), bad selector/matching fails
  `.Selector`, and a refused certificate fails `tls.CertRejected`.
  `usage` is ignored and no chain, validity-period, key-usage or name
  check is done. Blood stores the association as bytes while miekg
  compares its `Certificate` hex string verbatim, so an association
  supplied in upper- or mixed-case hex verifies in Blood where miekg's
  `Verify` returns `ErrSig`; `TestDaneTLSA` pins that divergence and its
  cause. Sign errors return no partially filled record in Blood.
  `dns.smimea_from_cert(usage, selector, matching_type, der)` (miekg
  `SMIMEA.Sign`, in the `dns.dot` tier) returns the same `dns.Tlsa` value
  for SMIMEA RDATA, wrapped by the caller in `Data.Smimea`; the record
  type is not a field. `dns.smimea_verify(rr, der)` (miekg
  `SMIMEA.Verify`) follows `tlsa_verify`'s byte-for-byte matching,
  `.Sig`/`.Selector`/`tls.CertRejected` failures, ignored `usage` and
  absence of chain, expiry, key-usage or name checks; `TestDaneSMIMEA`
  pins its comparison and the same uppercase-hex divergence and its
  cause. For both creation functions Blood takes `u8` parameters, so
  out-of-range usage, selector and matching types are refused at compile
  time where miekg's `int` arguments are truncated to `uint8`.
  `dns.DaneError` prints miekg's wording, including `ErrFqdn` and
  `ErrSig`.
- `dns.normalize_name(name)` validates a presentation name and returns its
  canonical escaped absolute form without changing case. Use ASCII or
  preconverted IDNA names for ordinary hostnames. `dns.reverse_addr(ip)`
  accepts a `std.sys.IpAddr` and returns the corresponding PTR owner name.
  `dns.unpack_domain_name(packet, offset)` decodes one wire name at
  `offset` and returns its presentation form and the offset after it
  (after its first pointer, if any), using the same parser as `unpack`.
  A pointer must lead strictly backwards, a name is at most 255 octets
  with at most 126 pointers, and an offset at or past the packet,
  including `u64::MAX`, fails `ShortPacket` before any arithmetic.
  miekg's `UnpackDomainName` also follows forward pointers and returns
  its own error values.
  `dns.pack_domain_name(name)` returns one uncompressed wire name at
  offset zero. The empty string produces no bytes; the root produces
  one zero byte. The next offset is the returned length. Unlike
  `normalize_name`, this helper requires nonempty names to be absolute.
  Bad dots, incomplete or overflowing decimal escapes, labels over 63
  octets and names over 255 wire octets fail `InvalidName`. miekg can
  take incomplete escapes literally, truncate a decimal escape or pack
  an overlong name. This helper allocates its own buffer, so it cannot
  report miekg's short-destination error. See `TestPackDomainName`.
  `rr.pack(false)` returns one record at offset zero without compression.
  Unlike miekg's `PackRR` it allocates its own buffer and accepts a
  relative owner as absolute, like `msg.pack`. With `rr.pack(true)`, an
  RDATA name can point to the owner at offset zero: an NS record for
  `example.org.` with target `ns.example.org.` ends in `02 6e 73 c0 00`.
  Compression compares decoded label bytes, while miekg compares literal
  presentation strings. Equivalent spellings such as `a.` and `\097.`
  can therefore take different amounts of space. `rr.len()`
  returns exactly the size of `rr.pack(false)`, with the same validation
  errors, including `TooLarge` for RDATA over 65535 octets, without storing
  the bytes or allocating a buffer. miekg's
  `Len(rr)` can return a size for unencodable records and overestimate
  NSEC3. See `TestRRPackAndLen` and `TestRRPackDivergences`.
- `dns.PacketWriter.new(prefix, compress = true)` (Blood extra) copies
  the prefix without parsing it. Its length sets the starting offset;
  the compression table starts empty. `writer.pack_domain_name(name)`
  and `writer.pack_rr(rr)` share compression across appends and return
  the new absolute offset, also available as `writer.len()`. Consume
  the writer with `writer.into_vec()` to take the packet bytes.
  A failed append restores the bytes, length and compression state,
  unlike miekg's potentially partial writes to caller-owned buffers.
  The writer returns `TooLarge` above 65535 octets. The same spelling
  and relative-name rules as the standalone helpers apply. See
  `TestPacketWriterMatchesMiekg` and `TestPacketWriterDivergences`.
  `dns.unpack_rr(packet, offset)` decodes one resource record at `offset`
  and returns it and the offset after its RDATA, with the same parser as
  `unpack`. Compression pointers are resolved against `packet` at its
  original offsets, and RDATA is bounded by RDLENGTH: a pointer target
  must end before the RDATA end. Unknown types decode as `Unknown`,
  RDLENGTH 0 as the empty form above, RDATA that leaves octets before
  RDLENGTH fails `InvalidRecord`, and a too-short RDATA can fail
  `ShortPacket`. An offset at or past the packet fails `ShortPacket`
  before any arithmetic; miekg's `UnpackRR` returns a zero-header RFC 3597
  record for an offset equal to the packet length. It keeps the other
  divergences above: a forward owner pointer is `BadPointer` where miekg
  follows it, and RDATA cut between fields fails where miekg keeps the
  fields read so far. Interop: `TestUnpackRR` compares parsed text, next
  offsets and those buckets with miekg.
  `dns.unpack_rr_with_header(packet, offset, header)` decodes RDATA at
  `offset` for an already-read `dns.RRHeader` (`name`, `rtype`, `class`,
  `ttl`, `rdlength`) and returns the record and offset after its RDATA.
  The name, class and TTL are copied verbatim; `header.name` is not
  validated or resolved. RDATA is bounded by `header.rdlength` (which only
  bounds parsing and is not stored in the record) with the same parse and
  error rules as `unpack_rr`: unknown types decode as `Unknown`,
  RDLENGTH 0 as the empty form above, an offset past the packet or RDATA
  past the packet fails `ShortPacket`, and an offset at the packet end
  is accepted when `header.rdlength` is 0. Because the RDATA reader ends
  at RDLENGTH, an RDATA
  name pointer past the RDATA end fails `BadPointer` where miekg's
  `UnpackRRWithHeader` passes the whole message and follows it, a record
  cut between fields fails `ShortPacket` where miekg can keep zeroed
  trailing fields at the message end, and RDATA that leaves octets
  before RDLENGTH fails `InvalidRecord` where miekg reports bad rdlength.
  Interop: `TestUnpackRRWithHeader` compares parsed text, next offsets
  and those buckets with miekg.
- Name helpers follow miekg on presentation text: `is_fqdn`, `fqdn` (adds
  a dot, no validation), `split_domain_name`, `count_label`,
  `compare_domain_name`, `is_sub_domain` (ASCII case-insensitive) and
  `is_domain_name`, which returns the label count or `.None`; `split`
  gives the label start offsets, `next_label` and `prev_label` step
  through them. dnsutil's `add_origin` and `trim_domain_name` are in
  package `dns` (`trim_domain_name` keeps the name where miekg panics, an
  empty origin). `is_duplicate(r1, r2)` compares records but for the TTL,
  names in any ASCII case and SVCB parameters (and mandatory keys) in any
  order; `dedup(rrs)` returns new records, the first of each with the
  lowest TTL, matching on the text (RDATA names keep their case), as
  miekg. `dns.id()` is a random message ID. Known divergence: miekg keeps
  hex, base64 and base32 fields given as text as that text, so its
  `IsDuplicate` finds `DS 1 8 2 ABCD` and `DS 1 8 2 abcd` different;
  Blood compares the octets, so they are duplicates. Records from the
  wire agree.
- `msg.question`, `answer`, `authority` and `additional` are ordered vectors.
  Each RR holds a name, class, TTL and tagged `dns.Data`. Supported types: A,
  AAAA, NS, CNAME, DNAME, PTR, MX, SOA, TXT, SRV, CAA, OPT, NULL, HINFO, RP,
  AFSDB, SSHFP, TLSA, SMIMEA, OPENPGPKEY, URI, SPF, NAPTR, CERT, LOC (in wire
  units: `dns.Loc` keeps the encoded size, precision, coordinate and altitude
  values), SVCB, HTTPS, DS, CDS, DNSKEY, CDNSKEY, RRSIG, NSEC, NSEC3,
  NSEC3PARAM, KEY, SIG, DLV, TA, CSYNC, ZONEMD, MB, MD, MF, MG, MR, MINFO,
  NSAP-PTR, TALINK, KX, PX, RT, LP, L32, L64, NID, EUI48, EUI64, UID, GID,
  X25, UINFO, GPOS, AVC, NINFO, EID, NIMLOC, DHCID, APL, HIP, IPSECKEY,
  AMTRELAY, RKEY, TKEY and TSIG (KEY, SIG, DLV, TA and RKEY share the DNSKEY,
  RRSIG and DS layouts and Data structs). `dns.TYPE_NONE` and
  `dns.TYPE_RESERVED` are type codes 0 and 65535 (`TypeNone` and
  `TypeReserved`), while class `dns.NONE` is 254. `dns.CERT_PKIX` through
  `dns.CERT_OID` are miekg's `CertPKIX` through `CertOID`;
  `dns.cert_type_to_string` and `dns.string_to_cert_type` are
  `CertTypeToString` and `StringToCertType`, returning `.None` for unknown
  or differently cased values instead of miekg's empty string/zero.
  `dns.LOC_EQUATOR` and `dns.LOC_PRIMEMERIDIAN` (2^31), `dns.LOC_HOURS`
  (60000), `dns.LOC_DEGREES` (3600000) and `dns.LOC_ALTITUDEBASE` (100000)
  are miekg's LOC constants. `dns.ZONEMD_SCHEME_SIMPLE`,
  `dns.ZONEMD_HASH_ALG_SHA384` and `dns.ZONEMD_HASH_ALG_SHA512` are
  miekg's `ZoneMDSchemeSimple`, `ZoneMDHashAlgSHA384` and
  `ZoneMDHashAlgSHA512`. As in miekg, MB, MD, MF, MG, MR and
  MINFO names are compressed; L64 locators print in upper-case and NID node
  IDs in lower-case hex groups, EUI48 and EUI64 as lower-case hex pairs
  joined by `-`, EID and NIMLOC in upper-case hex and DHCID in base64; X25
  and GPOS strings print unquoted (UINFO, AVC and NINFO quoted). Pack is
  stricter than miekg in refusing an EUI48 address above 48 bits (miekg drops
  the high bits). APL items are `dns.AplPrefix` values; as in miekg, unpack
  keeps address bits past the prefix (they print) and pack masks them off and
  drops trailing zero octets. IPSECKEY and AMTRELAY gateways are
  `dns.Gateway` values (`Other` for a gateway type miekg reads nothing for,
  printed `.`), and an IPv4-mapped IPv6 gateway prints dotted, as Go's
  `net.IP` does. miekg reads no AMTRELAY gateway when the D bit is set, so
  Blood rejects D with gateway type 1-3 on unpack (miekg rejects the gateway
  octets, or keeps an empty gateway without them) and refuses it on pack. The
  HIP, TKEY and TSIG length fields come from the vectors. TKEY prints as a
  `;` comment and TSIG as miekg's `;; TSIG PSEUDOSECTION` text, each with an
  extra space after the header; TSIG times print as the full 48-bit UTC date,
  and pack refuses higher bits (miekg drops them). Gateway hosts and TKEY and
  TSIG algorithm names print as stored, as in miekg, while HIP servers are
  escaped. TKEY and TSIG are records only: there is no signing or
  verification. As in miekg, RP and AFSDB names, the NAPTR replacement, the
  SVCB target, the RRSIG and SIG signer, the NSEC next name, the NSAP-PTR,
  TALINK, KX, PX, RT and LP names, the HIP rendezvous servers, the IPSECKEY
  and AMTRELAY gateway hosts and the TKEY and TSIG algorithm names are packed
  uncompressed but later names may point into them, and a URI target is raw
  octets like a CAA value. SVCB params are typed `dns.SvcParam` values for
  keys 0-7 (mandatory, alpn, no-default-alpn, port, ipv4hint, ech, ipv6hint,
  dohpath) and `Local { key, value }` for the rest; they print in stored
  order, as miekg's `String` does. Unpack enforces miekg's rules (keys
  strictly increasing, key 65535 refused, per-key value lengths, no
  IPv4-mapped ipv6hint). Like miekg, it accepts some RDATA that RFC 9460
  calls malformed: a mandatory list that is unsorted, repeats a key, or names
  key 0, key 65535 or a key not present; an empty alpn value or empty ALPN
  IDs (which then do not repack, on either side); no-default-alpn without
  alpn; an empty ech; a dohpath that is not UTF-8 or lacks `{?dns}`; and
  params on a priority 0 (AliasMode) record. Pack sorts copies of the params
  and of the mandatory list and refuses repeated keys and empty or overlong
  ALPN IDs, as miekg does. It is stricter in also refusing empty ipv4hint and
  ipv6hint lists, a `Local` key of 0-7, and key 65535 wherever it sorts
  (miekg refuses 65535 only when no lower key precedes it). miekg packs all
  of these, and its own unpack then rejects the empty lists and 65535. NSEC,
  NSEC3 and CSYNC `types` is a list of type codes. Pack follows miekg's
  packDataNsec: types sharing an octet may come in any order or repeat, but a
  type in an earlier octet or window than the one before it fails. Unpack
  follows miekg: windows strictly increasing, each 1-32 octets; all-zero
  blocks are accepted and dropped on repack. An NSEC3 or NSEC3PARAM salt and
  an NSEC3 next hashed owner are each at most 255 octets. RRSIG times print
  with `dns.time_to_string` as plain UTC `YYYYMMDDHHMMSS` (miekg's RFC 1982
  adjustment is always zero for a 32-bit time), so `0xffffffff` prints as
  `21060207062815`, not a 1970s date. `dns.string_to_time(s)` is miekg's
  `StringToTime`: it parses UTC `YYYYMMDDHHMMSS` (exactly fourteen digits,
  then an optional `.` or `,` and fractional digits, which are ignored),
  validates the calendar date and time including leap years, applies the RFC
  1982 year-68 adjustment and returns the low 32 bits, so
  `"21060207062816"` returns `0x80000000` and `"19691231235959"` returns
  `0xffffffff`. It does not accept a bare epoch-seconds number; the zone
  parser's RRSIG fields fall back to seconds after it returns `.None`. DS,
  CDS, DLV and TA digests print in
  upper-case hex and ZONEMD digests in lower case, as in miekg. Known
  divergence: miekg's repack reads escapes in a CAA value or URI target (so
  `\065` becomes `A`); Blood repacks the octets as received. Unknown RDATA is
  opaque; only re-emit it if it contains no packet-relative pointers. A
  record with RDLENGTH 0, which miekg accepts for every type (RFC 2136
  deletes send them), decodes as `.Empty { code }` for A, AAAA, NS, CNAME,
  PTR, DNAME, MX, SOA, SRV, CAA, HINFO, RP, AFSDB, SSHFP, TLSA, SMIMEA, URI,
  NAPTR, CERT, LOC, SVCB, HTTPS, DS, CDS, DNSKEY, CDNSKEY, RRSIG, NSEC,
  NSEC3, NSEC3PARAM, KEY, SIG, DLV, TA, CSYNC, ZONEMD, MB, MD, MF, MG, MR,
  MINFO, NSAP-PTR, TALINK, KX, PX, RT, LP, L32, L64, NID, EUI48, EUI64, UID,
  GID, X25, UINFO, GPOS, HIP, IPSECKEY, AMTRELAY, RKEY, TKEY, TSIG and ANY,
  packs back with no RDATA, and prints as miekg prints its zero-valued struct
  (`MX\t0 `, `SOA\t  0 0 0 0 0`). Type ANY never has RDATA, as with miekg's
  ANY struct ("delete all RRsets" records), and RDATA on it is an error. An
  RRset delete is `RR { name, class: dns.ANY, data: dns.empty_data(dns.A) }`.
  Empty TXT, SPF, OPT, NULL, OPENPGPKEY, AVC, NINFO, EID, NIMLOC, DHCID, APL
  and unknown types stay `Txt([])`, `Spf([])`, `Opt([])`, `Null([])`,
  `Openpgpkey([])`, `Avc([])`, `Ninfo([])`, `Eid([])`, `Nimloc([])`,
  `Dhcid([])`, `Apl([])` and `Unknown` with no bytes, and packing `Empty` for
  those codes fails. miekg itself repacks the other empty typed records with
  zero-valued fields (MX as 2 octets, SOA as 20); Blood keeps them empty.
  `dns.empty_data(code)` returns the canonical empty value for any type, the
  one `unpack` gives for RDLENGTH 0. A CAA with only the flag byte decodes
  with an empty tag and value and, like miekg, repacks as 2 octets (flag, 0).
  Known divergence: RDATA that ends between two fields of MX, SRV, SOA,
  HINFO, RP, AFSDB, SSHFP, TLSA, SMIMEA, URI, NAPTR, CERT, LOC, SVCB, HTTPS,
  DS, CDS, DNSKEY, CDNSKEY, RRSIG, NSEC3, NSEC3PARAM, KEY, SIG, DLV, TA,
  CSYNC, ZONEMD, MINFO, TALINK, KX, PX, RT, LP, L32, L64, NID, GPOS, HIP,
  IPSECKEY, AMTRELAY, RKEY, TKEY or TSIG (say an AFSDB with only its subtype,
  an RP with only the mailbox, an SVCB with only its priority, a DS, DNSKEY,
  DLV, TA or KEY that stops after its first fields, an RRSIG or SIG that
  stops between header fields, a CSYNC with only its serial, a ZONEMD that
  stops before its hash, a MINFO or TALINK with only its first name, a KX,
  PX, RT, LP, L32, L64 or NID with only its preference, a PX with only two
  fields, a GPOS with fewer than three strings, a HIP, IPSECKEY or AMTRELAY
  that stops before its HIT, key or gateway, an RKEY that stops after its
  first fields, a TKEY or TSIG that stops between fields, or an NSEC3 that
  stops after a header field or its hash length, except right after the salt,
  which miekg rejects too) is an error, where miekg keeps the fields read so
  far and zeroes the rest.
- `msg.opcode()`/`msg.set_opcode(op)` read and write the header opcode.
  `msg.set_rcode(rcode)` takes a 12-bit rcode, putting the upper 8 bits in
  OPT and adding one (`set_edns()` defaults) for extended rcodes such as
  `dns.BADCOOKIE`. `msg.set_question(name, qtype)` and `msg.set_reply(req)`
  follow miekg's `SetQuestion` (without the random ID) and `SetReply`.
  `set_rcode`, `Msg.reply` and `set_opcode` trap on out-of-range codes
  (rcode above 0xfff, opcode above 15) rather than failing.
- Dynamic UPDATE (RFC 2136, miekg's update.go): `msg.set_update(zone)`
  is miekg's `SetUpdate` without the random ID (QR clear, opcode
  UPDATE, the zone's SOA in IN as the question). The builders append
  copies of the records given, where miekg rewrites them:
  prerequisites in the answer section (`name_used`, `name_not_used`,
  `used`, `rrset_used`, `rrset_not_used`), updates in the authority
  section (`insert`, `remove`, `remove_rrset`, `remove_name`). `used`
  and `insert` take the class of the first question, the zone (`used`
  with TTL 0, `insert` with the record's), and keep the RDATA, and
  `remove` keeps it in class NONE with TTL 0. The rest drop the RDATA
  (`empty_data` of the type, or of ANY for the name forms; RDLENGTH 0)
  with TTL 0 and class ANY or NONE. `used` and `insert` need a
  question: miekg panics without one, Blood traps (a `requires`).
  miekg's `SetUpdate` turns compression off (BIND 9 rejects it in
  updates), so `Conn.write_msg`, `Pipeline` and `Client.exchange`
  pack an UPDATE uncompressed whatever their `compress`; pack one
  yourself with `pack(false)`. Differences: Blood packs a relative
  zone (`example.org`) as absolute, where miekg fails "dns: domain
  must be fully qualified", and fails `InvalidName` on an empty zone
  (`""`), where miekg packs the root. `TestUpdateBuilders` applies 300
  random sequences of them to random records and messages and
  compares the packs with miekg's byte for byte, those two zones as
  narrow buckets.
- Zone transfers in (miekg's xfr.go `Transfer.In`): `msg.set_axfr(zone)` and
  `msg.set_ixfr(zone, serial, ns, mbox)` build the queries (miekg's `SetAxfr`
  and `SetIxfr` without the random ID; `TestXfrBuilders` compares their packs
  with miekg's byte for byte). A `dns.Transfer` holds the timeouts;
  `t.in_addr(q, addr)` dials TCP and `t.in_conn(conn, q)` uses a `Conn`. Both
  write the query (signed if its last record is TSIG) and return a
  `TransferIn`; `next()` gives each `Envelope` (records, or the error that
  ended it) until `.None`, then `close()`. As miekg: every message needs the
  query's ID, an AXFR ends at a message whose last record is a SOA (after the
  first if that is the SOA alone; the closing SOA is not matched to the
  opening one), an IXFR ends when the server's serial is not above the
  query's (as numbers), at the server's SOA twice in AXFR form, or three
  times; miekg's error strings (`dns: no SOA`, `dns: id mismatch` and
  `dns: bad xfr rcode: N`). Each message is verified as a TSIG stream,
  chained, timers-only after the first; signed replies to an unsigned query
  fail `dns: no secrets defined` (`.Secret`) under the default provider
  (`.None`). Stricter than miekg: an error rcode in any AXFR message ends it
  (RFC 5936 section 2.2), where miekg checks the first only; after a signed
  query every message must be signed (`dns: no signature found`), where RFC
  8945 section 5.3.1 allows up to 99 unsigned between signed ones and miekg
  takes any, so a server that signs only every few messages interoperates
  with miekg but not with Blood; messages must be under the query's key and
  algorithm, even if another key is held (`dns: bad key`); a transfer has a
  time limit (an hour by default, besides the read timeout; a huge one
  saturates), and limits on messages and records (`max_messages`,
  `max_records`); a query with no question or an IXFR without its SOA fails,
  and an IXFR whose first SOA has no RDATA fails `dns: no SOA`, where miekg
  panics. `TestTransferIn` reads 300 random AXFRs and IXFRs (split, faulted,
  signed or not) from a miekg server's `Transfer.Out` and frame by frame with
  miekg's `Transfer.In` and Blood's, those differences as narrow buckets;
  `TestTransferInEdges` adds fixed cases (MX, SOA and A queries, later AXFR
  rcodes, exactly `max_records`). `TestTransferInBloodServer` reads signed
  and unsigned AXFRs of 1 to 40 messages from Blood's server and from miekg's
  running the same handler, with both clients. The endings, bounds and TSIG
  chain live in `dns.TransferState` (a Blood extra in dns.net), which
  `TransferIn` uses: `check(q)` validates an AXFR or IXFR query without
  opening anything, `new(t, q, pin, request_mac)` starts the deadlines and
  bounds, `begin()` is called before a message read (`TooManyMessages` when
  the message bound is reached without reading), `read_deadline()` and
  `write_deadline()` are the next read and write deadlines, and
  `accept_wire(wire, now)` decodes and verifies one message, enforces the
  required signature and applies the rules; `fail_read(error)` ends a pending
  read as a transport failure without counting a message; `is_done()` and
  `messages()` report its state. A transport supplies only dialing, reading
  and writing, so another transport shares the same AXFR and IXFR behavior.
- Zone transfers over TLS (miekg's xfr.go `Transfer.In` and `ReadMsg` with a
  `tcp-tls` `Conn`): `dns.transfer_dot(addr, server_name, roots, t, q)`
  starts an AXFR or IXFR client transfer over TLS 1.3 (RFC 9103) to `addr`
  and returns a `dns.DotTransferIn` (Blood extras in dns.dot). It validates
  the query with `TransferState.check(q)` before dialing, accepts only a DNS
  `server_name` (`.BadServerName` for an unparsable name and for IPv4/IPv6
  literals, which would send no SNI and are not an authentication domain
  name, RFC 9103 section 7.5), verifies the server certificate path against
  `roots` with SNI, and requires the server to select ALPN "dot" (RFC 9103
  section 7.1; a missing ALPN selection fails `.Protocol` after closing the
  stream, before the query is written; an unsupported selection may fail
  the handshake `.Tls`). There is no plaintext fallback.
  If the query's last additional record is TSIG it is signed after the
  authenticated handshake; over the RFC 7858 section 3.4 2-octet length
  framing `DotTransferIn.next()` reads each message within
  `read_timeout_ms` and the whole-transfer deadline and passes it to
  `TransferState.accept_wire`, so AXFR and IXFR endings, rcode, TSIG chain,
  required signatures, key pin, `max_messages` and `max_records` are the
  same as `TransferIn` over TCP. `timeout_ms` runs from the query write,
  after the authenticated handshake and packing; dialing uses
  `dial_timeout_ms` and the query write `write_timeout_ms`. A clean TLS
  close at a frame boundary is `.Conn(.Eof)`, a close inside a frame
  `.Conn(.UnexpectedEof)`, a read deadline `.Conn(.Timeout)`, other TLS
  session failures `.Conn(.Closed)`, and a socket failure `.Io`; the failed
  read is the final envelope. `is_done()` and `messages()` report state;
  `close()` drains `close_notify` within a bounded wait and `close_quiet()`
  closes without it. This is a single-transfer client, not a full XoT
  authorization policy: the server must apply RFC 9103 section 7.5
  authorization (mTLS, or an ACL combined with TSIG or SIG(0)); unsigned
  TLS-only is not sufficient. `TestTransferDotAXFR` compares 200 random
  signed and unsigned AXFRs over TLS against miekg with narrow buckets for
  Blood's stricter ALPN, required-signature, key-pin and bound behavior;
  `TestTransferDotIXFR` compares 120 random signed and unsigned IXFRs
  (incremental, AXFR-form and up-to-date) the same way;
  `TestTransferDotFailures` checks bad names, wrong SNI, missing ALPN and
  dial timeouts.
- Zone transfers out (miekg's `Transfer.Out`): in a handler,
  `t.out(mut w, q, ch)` answers the query `q` with a message per
  `dns.Envelope` taken from a `std.sync.Channel` until it is closed and empty
  (a producer forked in the handler's scope fills it, with `defer ch.close()`
  so it is closed however it ends, as miekg's goroutine closes its channel),
  and `t.out_all(mut w, q, envs)` with envelopes at hand. Each message is
  miekg's: a reply to `q` with AA set and the envelope's records,
  uncompressed (the handler makes them fit: over 65535 octets fails, and an
  envelope of more records than any message holds fails before it is copied).
  If `q` was signed and verified (`w.tsig_status()` `.None`) each message is
  signed under its key, algorithm and fudge, chained and timers-only after
  the first; otherwise none is, as miekg's. Over TCP from `Server.serve` the
  messages stream as they are written, so a zone of any size goes out a few
  messages ahead of the client, but within `Server.answer_timeout_ms` (60 s
  by default) of the first frame, as any answer: past it the server closes
  the connection, so a server of large zones or slow clients raises it.
  Stricter than miekg: over UDP `out` fails `TransferError.UdpRefused` (RFC
  5936 section 4.2; a transfer over UDP would amplify a spoofed query); an
  envelope with an error ends the transfer with that error, nothing of it
  sent (miekg sends its records), and with `stop_on_handler_failure` stops
  the server; `max_messages` and `max_records` bound it as they do `in_*`,
  and `timeout_ms` bounds the waits between envelopes (from the start, as
  `in_*` does its reads; the writes have the server's timeouts), the answer
  timeout if 0 on a writer from `Server.serve`; a cancelled wait fails
  `std.tasks.Cancelled`; on any failure `ch` is closed, so the producer's
  sends fail rather than block. `TestTransferOut` serves zones of 1 to 200000
  records in 1 to 400 messages from Blood's server and from miekg's
  (`Transfer.Out`), signed and not, reads them with both clients, and
  compares the two servers' answers frame by frame (byte for byte unsigned;
  TSIG MAC and time aside signed); a wrong secret gets unsigned answers,
  which Blood's client refuses. Blood's only, as narrow buckets, through
  `out_all` and a channel: envelope errors, `max_messages` (one with the
  producer blocked on 46 KB envelopes), `max_records` and a producer that
  stalls past `timeout_ms`, each failure's reason checked from the server's
  log.
- NOTIFY (RFC 1996; miekg's `SetNotify`): `msg.set_notify(zone)` makes a
  NOTIFY of `zone` (opcode NOTIFY, AA, the question `zone` SOA IN; the ID
  and other fields kept, as miekg keeps them, but RFC 1996 section 3.2 has
  the rest zero, so start from a new `Msg`).
  - `c.notify(addr, zone, soa, key)` sends one with a random ID, as miekg's
    `SetNotify` and section 4.5 have it (a predictable ID lets an off-path
    attacker forge the acknowledgment); `c.notify_id(addr, id, ...)` takes
    the ID. It is sent as `exchange_once` sends: `soa`, if any, is the hint
    in the answer section (section 3.7) and must be a SOA owned by `zone`
    (else `.InvalidMessage`), and `key` (a key name and algorithm) signs it
    with the ambient `dns.TsigProvider`, the reply then verified: an
    unsigned reply fails `TsigError.NoSig` (over UDP after the read
    timeout, as unverified replies are skipped till then), where miekg's
    client takes it.
  - Stricter than miekg, which checks only the ID: the reply must have QR,
    opcode NOTIFY and the NOTIFY's question (name case-insensitive, SOA,
    IN), or no question and an error rcode (miekg's server rejects an
    opcode it does not take with a NOTIMP without one). Over UDP another
    reply is skipped, as another ID is, until the read timeout; over TCP it
    fails `.Mismatch`. A NOERROR reply acknowledges the NOTIFY (section
    4.7), and NOTIMP completes it too (section 3.12). Retrying an
    unanswered NOTIFY (section 3.6) is the caller's loop.
  - On the secondary, `default_msg_accept` passes a NOTIFY, as miekg's
    does, and a handler answers it with `dns.notify_reply(request)`
    (`set_reply` with AA). A NOTIFY only prompts a SOA query, but trust it
    only from a known primary of the zone or under a verified key
    (sections 3.10 and 5): check `w.remote_addr()` against the primaries
    and `r.tsig()` with `w.tsig_status()`, and answer REFUSED or NOTAUTH
    otherwise. For example, with `from` and `status` the writer's
    `remote_addr()` and `tsig_status()`:

  ```blood
  fn answer(mux: dns.ServeMux<u8>, r: dns.Msg,
            from: Option<std.sys.SocketAddr>,
            status: Option<dns.TsigError>,
            primaries: [std.sys.IpAddr]) -> dns.Msg {
      if r.opcode() != dns.NOTIFY { return dns.Msg.reply(r,dns.NOTIMP) }
      // A signed NOTIFY must verify; a verified key is trusted anywhere.
      if r.tsig().is_some() && status.is_some() {
          return dns.Msg.reply(r,dns.NOTAUTH)
      }
      let primary = match from {
          .Some(a) => primaries.any({ p => p == a.ip() })
          .None => false
      }
      if r.tsig().is_none() && !primary {
          return dns.Msg.reply(r,dns.REFUSED)
      }
      // The mux refuses a zone it does not serve.
      mux.serve(r,{ _, q => dns.notify_reply(q) })
  }
  ```

  Sign the reply with the request's key when it verified, as for any
  answer. `TestNotify` sends NOTIFYs over UDP and TCP, with and without a
  SOA, signed, unsigned and under a wrong secret, from miekg's client to
  Blood's server and miekg's (the replies compared, byte for byte
  unsigned), and with `c.notify_id` to both (what miekg's server read
  compared with miekg's `SetNotify`); `TestNotifyChecked` has miekg
  servers answer NOTIMP with no question (taken) and another question
  (skipped, or `.Mismatch`); `TestXfrBuilders` compares `set_notify` byte
  for byte.
- `msg.set_edns(1232, true)` advertises a UDP payload size and sets DO; the
  defaults are 1232 and false. DO requests records; it does not validate
  DNSSEC. `msg.rcode()` includes the extended RCODE. An OPT record's
  `rr.opt_version()` and `rr.set_opt_version(v)` read and write bits 16 to 23
  of its TTL, and `rr.opt_z()` and `rr.set_opt_z(z)` read and write its 15-bit
  Z field (bits 0 to 14; bit 15 is DO). They access `rr.ttl` directly and
  assume `rr` is an OPT record without checking its kind. Each setter preserves
  every other TTL bit, and `set_opt_z` masks `z` to 15 bits, as miekg's
  `OPT.SetZ` does; `msg.set_edns` changes only the class and DO bit.
- OPT options are `dns.EdnsOption` values, typed as in miekg's edns.go:
  `Llq`, `Ul`, `Nsid`, `Esu`, `Dau`, `Dhu`, `N3u`, `Subnet` (a `dns.Subnet`),
  `Expire`, `Cookie`, `TcpKeepalive`, `Padding`, `Ede`, and
  `Local { code, data }` for any other code. Unpack keeps an option typed
  only when packing the typed value writes the same octets. An unknown code,
  data miekg's option unpack rejects, ESU or EDE text that is not UTF-8 and
  non-canonical forms (an 8-octet UL with a zero key lease, LLQ or EXPIRE
  with trailing octets, a two-octet zero keepalive, or subnet address bits
  past the netmask) stay `Local`, so every option repacks as received. A
  `Local` prints as miekg prints the option it unpacks from the same octets;
  miekg prints a hand-built `EDNS0_LOCAL` under a typed code as `LOCAL OPT`.
  Pack masks a subnet address to its netmask and writes (netmask+7)/8 octets.
  It refuses what miekg's pack refuses (a family above 2, a netmask wider
  than the family, a family 1 address that is not IPv4 or IPv4-mapped, family
  0 with a netmask) and, stricter than miekg, a scope wider than the family,
  which miekg's unpack rejects. Family 2 sends an IPv4 address IPv4-mapped,
  as Go's 16-octet `net.IP` does. Helpers: `msg.edns_options()`,
  `edns_option(code)`, `add_edns_option(opt)` (last), `set_edns_option(opt)`
  (in place of the first option with that code, dropping later ones;
  otherwise last but before a trailing Padding), `remove_edns_option(code)`,
  `client_subnet()` and `set_client_subnet(address, netmask)`, `cookie()` and
  `set_cookie(octets)`, `nsid()` and `request_nsid()`, and
  `extended_errors()` and `add_extended_error(info_code, text)`. The adders
  and setters add OPT with the `set_edns()` defaults when missing, so do not
  use them on a reply to a query without OPT (RFC 6891 section 7).
  `dns.Subnet.new` masks the address to the netmask (a wider netmask is a
  contract trap), so a set subnet unpacks equal. `client_subnet()` reads a
  `Local` subnet as miekg does, zero-filling a short address and keeping host
  bits (RFC 7871 has servers answer those with FORMERR); `extended_errors()`
  returns EDE text that is not UTF-8 with U+FFFD replacements. Cookie lengths
  are not checked, as in miekg. `dns.extended_error_code_to_string` and
  `dns.string_to_extended_error_code` use miekg's EDE names, and
  `dns.EDNS0NSID` and the like are miekg's option codes.
  `dns.EDE_OTHER` through `dns.EDE_INVALID_DATA` are miekg's
  `ExtendedErrorCodeOther` through `ExtendedErrorCodeInvalidData`, codes
  0 to 24.
- `dns.Client` is miekg's `Client`. `dns.parse_net(net)` gives the
  `transport` and `family` of miekg's `Net`: `""` or `"udp"`, `"udp4"`,
  `"udp6"`, `"tcp"`, `"tcp4"` or `"tcp6"`; other names fail
  `UnknownNetwork`. `udp_size` is `UDPSize`. `timeout_ms` is `Timeout`
  and overrides `dial_timeout_ms`, `read_timeout_ms` and
  `write_timeout_ms`; each unset timeout is 2 seconds
  (`DNS_TIMEOUT_MS`). `client.dial(addr)` is `Client.Dial`, and
  `client.exchange_with_conn(conn, msg)` is `ExchangeWithConn`: the UDP
  buffer is the query's OPT size if at least 512, else `udp_size` if
  the query has no OPT and it is at least 512. Over UDP, datagrams with
  another ID are skipped before they are decoded (miekg decodes them
  first, so an undecodable one fails it); over TCP one fails `Id`
  (`dns: id mismatch`). The question is not checked.
  `client.exchange_once(addr, msg)` is `Exchange`: dial, exchange,
  close. The result's `elapsed_ns` is the rtt, from before the write.
  - Contexts: a Go `context.Context` is a deadline and the `std.tasks`
    scope. `client.dial_context(addr, deadline)`,
    `client.exchange_context(addr, msg, deadline)` and
    `client.exchange_with_conn_context(conn, msg, deadline)` are
    `DialContext`, `ExchangeContext` and `ExchangeWithConnContext`.
    `deadline` is `std.sys.Clock.now()` nanoseconds or `.None`; the
    earlier of it and each timeout applies. A dial checks the address,
    then cancellation (`Canceled`, `operation was canceled`), then the
    deadline (`Timeout`, `i/o timeout`, at once if passed, over UDP
    too). Stricter than miekg, `exchange_with_conn_context` fails
    `Canceled` before it writes in a cancelled scope, and a read or
    write that waits fails `Canceled` when the scope is cancelled;
    miekg takes only the context's deadline there.
  - An address outside the `family` fails `NoSuitableAddress`; an
    IPv4-mapped IPv6 address is dialed as IPv4, as Go does.
  - Not ported: `tcp-tls` (a TLS stream is not a socket, so DoT is the
    `dns.dot` tier's `DotTransport` instead; see below), Go's other
    networks (`unix`, `ip`), `Dialer`, `TLSConfig` and
    `SingleInflight`, a no-op in v1.1.57.
  - `TsigSecret` and `TsigProvider` are the `dns.TsigProvider` in scope
    (`TsigProvider.Keyring` for a map of secrets): a `Client` is `Copy`
    and keys are linear. The exchange signs and verifies through the
    `Conn`, below. Over TCP the first reply is final, a TSIG failure
    or another ID too. Over UDP after a signed request, stricter than
    miekg: a reply with the right ID that is cut, undecodable, unsigned
    or fails TSIG is dropped, so that one forged datagram cannot end the
    exchange, and the read goes on to the deadline, which fails with
    the last TSIG error, or `Timeout` if none. miekg takes the first
    reply with the right ID.
  - Interop: `TestClient` runs 300 cases against miekg's `Client` with
    a miekg server on 127.0.0.1 and [::1]: every net name, mapped and
    mismatched addresses, unknown names, `udp_size`s and OPT sizes at
    the UDP buffer's edge, replies with other IDs (decodable or not) or
    questions, delayed and silent servers against each timeout, cut and
    TSIG replies, TSIG queries and closed ports, and contexts: deadlines
    passed, before a delayed reply or after it, cancellation before the
    exchange or during it, and both during a TCP dial that hangs (to a
    full accept queue). Unpack errors differ in kind and text.
    Buckets: over UDP, Blood skips an undecodable reply with another
    ID, so it takes the next or times out where miekg fails to unpack;
    Blood fails `Canceled` in a cancelled scope where miekg's
    `ExchangeWithConnContext` or its read goes on (to a reply, a
    timeout or an unpack error).
  - Interop: `TestTsigConn` runs 200 signed exchanges and AXFR streams
    with miekg's `Client`, `Conn` and `Transfer.In` against a miekg
    server with `TsigSecret`, over UDP and TCP, compressed or not. The
    replies are signed by the request's key, another held or unheld
    key, another algorithm, an hour off, unchained or tampered, or are
    unsigned, and queries use keys not held, other algorithms or a
    mixed-case name. Over UDP, forged datagrams come first: unsigned
    with another ID, unsigned, and tampered. Buckets: Blood's `BadKey`
    where miekg accepts a reply under another key or algorithm, or
    fails `ErrSecret` for an unheld one; `NoSig` where miekg takes an
    unsigned reply; the signed reply after forged ones, where miekg
    takes the unsigned one; a mixed-case name or a second exchange on
    one `Conn` that Blood completes, where miekg fails `ErrSecret` or
    times out. Each completed bucket is decoded and checked for the
    query's ID, key name and algorithm, and the server's answer.
- The Blood extras `client.exchange` and `client.lookup` use
  `timeout_ms` (or 2 seconds if 0) as one budget for the whole exchange.
  A matching TC reply retries over TCP within that same budget. Set
  `transport: .Tcp` or `tcp_fallback: false` to override. They dial
  `addr` as given and read UDP replies of up to 65535 octets, ignoring
  `family`, `udp_size` and the other timeouts. The result includes the
  final transport and elapsed nanoseconds. I/O and protocol errors are
  failures; NXDOMAIN and SERVFAIL are valid responses. `addresses()`
  collects answer-section A/AAAA records, not a validated CNAME chain.
  They do not sign: a request with TSIG fails `InvalidMessage`. In a
  cancelled `std.tasks` scope they fail as std's socket calls do: a
  `std.sys.IoError` of kind `.Other { code: std.os.ECANCELED }`.
- `tools/dig` is a Blood extra CLI built on the client: a small dig-like
  query tool (`dig [options] [@server] name [type]`, default type `A`,
  `@server` defaulting to `/etc/resolv.conf`; flags `+tcp`, `+dnssec`,
  `+norecurse`, `+cd`, `+cookie`, `+nsid`, `+short` and dig-style
  section control `+all`/`+noall`/`+answer`/`+authority`/`+additional`/
  `+stats` and their `+no...` forms) with a `--check <file>` mode that
  runs expectation lines against live resolvers and exits non-zero on a
  failure. Its parser and matcher are pure and unit-tested in
  `tools/dig/dig_tests.blood`; `make check` builds `bin/dig`, and
  `make integration` runs `tools/dig/checks.txt` against 1.1.1.1 and
  8.8.8.8 (not part of `make check`, which needs no network). See
  `docs/TESTING.md` for the check-line grammar and the expectations.
- resolv.conf(5) parsing is ported from miekg clientconfig.go.
  `dns.client_config_from_bytes(text)` is miekg `ClientConfigFromReader`
  and `dns.client_config_from_file(path)` is `ClientConfigFromFile`; the
  caller provides `std.sys.Fs`, and the file is read whole into memory.
  Both give a `dns.ClientConfig` with miekg's fields and defaults:
  `servers`, `search`, `port` ("53"), `ndots` (default 1, kept to 0..15),
  `timeout` in seconds (default 5) and `attempts` (default 2); timeout
  and attempts are at least 1. As in miekg, fields split on Go's Unicode
  white space (CR, VT, FF, NBSP, U+2000 and so on), so CRLF needs no
  special case. The keywords `nameserver`, `domain`, `search` and
  `options` are case-sensitive, and a line with any other first field
  (`#`, `;`, `sortlist`) is skipped. Option numbers parse as Go's
  `strconv.Atoi` with its error dropped: bad syntax gives 0 and an
  out-of-range number gives the int64 bound. A line of 65536 octets or
  more ends the input silently, as bufio.Scanner does in miekg.
  `config.name_list(name)` is miekg `NameList`: the names to try with
  the search list, without validation or length checks.
  - A server or search name that is not UTF-8 fails `std.Malformed` at
    the start of that field, since a Blood `str` is UTF-8; miekg keeps
    the octets in a Go string. Invalid UTF-8 elsewhere is ignored, as in
    miekg.
  - A file that cannot be read fails with its `std.sys.IoError`. miekg
    fails only if it cannot open the file, and takes a later read error
    (a directory, say) as the end of the input.
  - Interop: `TestClientConfig` compares 600 random resolv.conf texts
    (keywords, options, edge numbers, Unicode and invalid separators, CR
    and CRLF, lines around 64 KiB) and their name lists with miekg.
- `client.resolve(config, name, qtype)` is a Blood extra, a stub
  resolver over a `ClientConfig` after glibc's res_search; miekg has
  none. It queries the names of `name_list`: the name as is first if it
  has at least `ndots` dots, else last. Each query, as glibc's res_send
  runs it, is up to `attempts` rounds of the servers in order, each try
  a `client.exchange` with `timeout` seconds, with one random ID.
  - A query goes on to the next server on SERVFAIL, REFUSED or NOTIMP,
    or when a try fails (a timeout, a closed port), and ends at once
    with any other reply. NOERROR with an answer record is the result.
  - The name as is, if first, goes on to the search names after any
    outcome. A search name goes on to the next on NXDOMAIN, NODATA or a
    SERVFAIL from the last server that replied; anything else ends the
    search (REFUSED, NOTIMP, another RCODE, no reply), but the name as
    is is still tried last if it has not been. If no try reached a
    server (each failed with an I/O error, glibc's ECONNREFUSED), that
    failure is the result at once.
  - With no result, as glibc sets `h_errno`: the outcome of the name as
    is if it went first, else the last NODATA, else the last SERVFAIL,
    else the outcome of the last name tried. An outcome is the final
    reply, or the last try's failure. The `Resolution` has the
    `exchange`, the `name` asked, the `server` and the count of `tries`.
  - With `tcp_fallback: false` a truncated UDP reply is final as it is
    (with no answer, NODATA); glibc retries it over TCP.
  - `config.server_addrs()` are the servers that are IP addresses, with
    `port`; host names and zoned addresses are skipped, and none fails
    `ResolveError.NoServers`. Unlike glibc, each try has the whole
    timeout (glibc splits it among the servers and doubles it each
    round), all servers are used (glibc takes 3), `rotate` and the other
    options are ignored, and nothing is cached. A cancelled `std.tasks`
    scope fails before the next try, or with the try it cut short.
  - `client.lookup_host(config, name)` looks up addresses as Go's
    resolver does: for each name of `name_list`, A then AAAA, each
    queried as above, and it returns the answer addresses (as text) of
    the first name with any, so both types come from one name. An error
    for one type keeps the other's addresses; NXDOMAIN, NODATA, other
    RCODEs and failures go on to the next name. With no address it
    fails with Go's error: the first, or the last for the name as is.
    NXDOMAIN or no address is `ResolveError.NoSuchHost` (`no such
    host`), another RCODE `ServerMisbehaving` (`server misbehaving`), and
    a try's failure itself (`Error.Timeout`, say).
  - Tests run the loop on scripted replies and on the sim network.
- `dns.Conn` is miekg's `Conn`. `dns.dial(transport, addr, timeout_ms)`
  is `Dial` (`DialTimeout` with a timeout above 0) to an address, not a
  host name. `dns.Conn.new(fd, transport)` wraps a connected socket, as
  `&dns.Conn{Conn: c}` does. Close it with `close` or `close_quiet`.
  `write_msg(m)` packs uncompressed unless `compress` is set, as with
  miekg's `Msg.Compress`. `write(p)` sends raw octets, framed with a
  2-octet length over TCP, and fails `MessageTooLarge` over 65535
  octets. `read_packet()` is `ReadMsgHeader(nil)` and `read_msg()` is
  `ReadMsg`: `read_packet`, then `verify_msg(p)`, which decodes and
  verifies a packet already read. Over UDP a datagram is cut to
  `udp_size`, or to `MIN_MSG_SIZE` (512) if that is larger, and only the
  peer's datagrams are read. Over TCP the stream is read as Go's
  `io.ReadFull` reads it: `Eof` if it ends before or right after the
  length, `UnexpectedEof` if it ends inside either. Under 12 octets is
  `ShortRead`. `set_deadline`, `set_read_deadline` and `set_write_deadline`
  take `std.sys.Clock.now()` nanoseconds, or `.None` to wait forever, as Go
  does. A deadline that has passed fails `Timeout` before any read or
  write. A read or write that would wait in a cancelled `std.tasks`
  scope fails `Canceled` (`operation was canceled`), as does a TCP
  dial. `dns.ConnError.to_string` gives miekg's and Go's texts.
  - `read_msg` fails without a partial message, where miekg's `ReadMsg`
    returns what it unpacked along with an unpack or TSIG error.
  - There is no counterpart of `Conn.Read(p)`; `read_packet` returns the
    message instead of filling a buffer.
  - std fails a read of a longer datagram than asked for, so the
    datagram is read whole and then cut, which gives Go's octets.
  - TSIG keys come from the `dns.TsigProvider` in scope (the default
    has none: `Secret`, nothing sent). `write_msg` signs a message whose
    last record is TSIG and keeps its MAC (`tsig_request_mac()`) and its
    key name and algorithm (`tsig_pin()`) once it is written; a failure
    to sign or write clears both (miekg keeps the MAC if the write
    fails).
    `read_msg` verifies a signed message against that MAC with the full
    TSIG variables. `tsig_stream()` and `read_stream_msg(s)` read a
    multi-message answer through a `TsigStream` (miekg
    `Transfer.ReadMsg`). Stricter than miekg:
    - After a signed request, replies must use its key name and
      algorithm (`BadKey`, through `TsigProvider.Pinned`), and
      `read_msg` fails an unsigned reply `NoSig`; miekg takes either.
    - Each request is signed without a request MAC (RFC 8945 section
      4.3.1); miekg chains the previous request's MAC into the next on
      the same `Conn`, which servers fail.
  - Interop: `TestConn` runs 400 cases against miekg's own `Conn`. They
    go over UDP and TCP to a miekg server on 127.0.0.1 and to a raw TCP
    listener for broken framing. The replies are of many sizes and
    `udp_size`s, cut, short, random or TSIG-signed. There are also
    queries with TSIG, silent servers (deadlines) and closed ports, and
    replies shorter than their counts. Unpack errors differ in kind and
    text.
- `dns.Pipeline` is a Blood extra; miekg has no client for it. It runs
  TCP pipelining (RFC 7766 section 6.2.1.1): several queries in flight
  on one TCP `Conn`, their replies taken in any order.
  `dns.Pipeline.new(conn, max_outstanding)` takes the `Conn` (`NotTcp`,
  `dns: pipelining needs tcp`, over UDP). One task drives it:
  `p.send(msg, deadline)` writes a query and returns a ticket, and
  `p.next(until)` returns the next outcome, a `PipelineEvent` with its
  ticket and a `PipelineOutcome` (`Reply(Exchange)`, or `Io`, `Conn`,
  `Dns` or `Tsig` with the error `exchange_with_conn` would give).
  `p.exchange_all(queries, deadlines)` does both and returns the
  outcomes in query order. A query `send` accepts should get one
  outcome, from `next` or from `shutdown`.
  - A reply is matched as RFC 7766 section 7 suggests: by ID, then QR
    set, the opcode, and the question (the name in any case) if the
    reply has one. Others are dropped, as are frames under 12 octets.
  - A matching reply that fails to unpack or fails its TSIG checks is
    dropped too, and the query waits for another. If none comes by its
    deadline, it fails with that error rather than `Timeout`, as the
    signed UDP exchange does.
  - The read that completes a reply determines its arrival time. All
    complete frames in one read share that timestamp. Replies completed
    before their deadlines are queued immediately, even during a blocked
    write. Later cancellation, shutdown or close preserves queued results.
    A frame completed at or after its deadline is too late.
    Deadlines are per query: one past its deadline gets `Timeout` and
    the others go on. Its ID is then retired (up to 1024, the oldest
    forgotten first), so a late reply is not taken for a later query's.
    A late reply that matches un-retires the ID.
  - The wire ID is the query's own unless that one is outstanding or
    retired; then it is the first free ID from a random point (the TSIG
    original ID too), so `send` needs `std.sys.Random`. The reply comes
    back with the query's ID.
  - A query whose last record is TSIG is signed alone, as `write_msg`
    signs one. Its reply is checked against its own MAC and key, as in
    `verify_msg`.
  - At most `max_outstanding` queries are outstanding (sent, with the
    outcome not yet taken from `next`; 1 to `PIPELINE_MAX`, 1024);
    beyond that, `send` fails `Busy`
    (`dns: too many outstanding queries`).
  - While a write waits for the socket, `send` reads the replies that
    have come. An earlier query's deadline wakes the writer to expire
    that query without failing the write. A server that answers one
    query at a time may not read
    more until its replies are read, and without this both sides could
    wait on each other. Whole frames are taken as they are read, so the
    buffer holds at most one partial frame.
  - If the server closes the connection (`Eof`, or `UnexpectedEof`
    inside a frame) or resets it, if a write fails, or if the scope is
    cancelled (`Canceled`), the outstanding queries get that error, in
    the order sent. Later sends fail `Closed`, Go's
    `use of closed network connection`. `p.shutdown()` gives the
    waiting queries `Closed` and ends the write side; `p.close()` also
    closes the socket.
  - Design: there are no reader task and channels, as a linear `Conn`
    cannot be shared with forked tasks. The pipeline is an event loop
    that owns the socket. It keeps a buffer for partial frames and
    waits for readable data until the earlier of `until` and the first
    deadline. That keeps it deterministic, so it runs in the sim.
  - Pending queries occupy a dense vector. Above 16 pending queries the
    pipeline builds a wire-ID index, allocating 512-byte pages on demand
    (at most 256 pages per connection). Removal moves the last query
    into the vacated slot. Ticket order, not slot order, determines the
    order of simultaneous timeouts and connection failures. A cached
    deadline can wake the loop early after a reply, but never late.
  - Interop: `TestPipeline` runs 15 connections against a miekg TCP
    server. Its handler returns at once and answers from a goroutine
    after a scripted delay, because v1.1.57's `serveTCPConn` runs one
    handler at a time per connection. Replies come in any order and
    with duplicate query IDs. Some are dropped, late, or after a reply
    with another ID, another question, QR clear or a short frame. Some
    are TSIG-signed, with the query's MAC or another, or unsigned. Some
    connections are closed or reset at a set time, and some have fewer
    slots than queries. miekg's `TsigStatus` checks each signed query.
    `TestPipelineBulk` sends 32 queries of about 50 KB to a miekg
    server with a 4 KB send buffer that writes each 50 KB reply before
    it reads on; without the reads in `send`, it stalls until the
    deadlines.
- `dns.Msg.reply(request, rcode)` constructs a reply. `dns.serve_udp_once`
  handles one datagram on a bound socket. `dns.serve_tcp_once` handles one
  framed request on an accepted socket, leaving it nonblocking. The caller
  owns socket lifetime, request loops, concurrency and policy. The UDP
  helper truncates to the requester's payload size (512 without OPT, capped
  by the server's `max_size`) with `truncate`: it keeps the records that
  fit, sets TC if any were dropped, keeps OPT, and sends a reply that fits
  uncompressed without compression. It fails with `TooLarge` if the header,
  question and OPT alone exceed the limit. See
  [the test server](../interop/main.blood).
- Both serve helpers screen a request as miekg's server does, before the
  handler runs, and return the `dns.MsgAcceptAction` taken:
  - Under 12 octets: no reply (`Ignore`). A TCP frame of any length is
    read, where the client fails one under 12 octets.
  - Otherwise the accept function (`.None` is `dns.default_msg_accept`,
    miekg's `DefaultMsgAcceptFunc`; or `.Some(f)` with a
    `fn(dns.Header) -> dns.MsgAcceptAction`) sees the 12-octet header.
  - `default_msg_accept` ignores responses, answers NOTIMP for opcodes
    other than QUERY and NOTIFY, and FORMERR for other than one
    question, or over 1 answer, 1 authority or 2 additional records.
  - An accepted request is unpacked and handed to the handler; a header
    alone is a request with no sections. One that fails to unpack gets
    FORMERR instead.
  - The reject reply is miekg's: QR set, opcode QUERY (the request's for
    NOTIMP), AA and Z clear, TC, RD, RA, AD and CD kept, the questions
    read before a failed unpack kept, the other sections dropped, packed
    uncompressed.
  - One difference: `unpack` fails OPT outside the additional section,
    two OPTs, or OPT with a name other than the root (RFC 6891 section
    6.1.1), so those get FORMERR, where miekg's handler gets them.
    `TestServerAccept` checks a case of each against miekg.
  - Two more differences: the handler's reply must match the request
    (ID, QR, opcode and question, as the client checks replies), or the
    helper fails `Mismatch` and sends nothing; miekg sends what the
    handler writes. And the UDP helper reads up to 65535 octets, where
    miekg's server reads `UDPSize`, 512 by default, and drops the rest.
- `dns.ServeMux<H>` is miekg's `ServeMux`: `handle(pattern, h)`,
  `handle_remove(pattern)` and `match_handler(name, qtype)`, with
  patterns and names compared as `canonical_name`, label by label (an
  escaped dot is not a label end). The longest zone wins, but a DS query
  goes to the parent zone if that is registered too; the root zone `.`
  is the fallback, and as in miekg it also beats any match for DS. An
  empty pattern is a contract trap, where miekg panics.
  `canonical_name` lowers ASCII letters only, as miekg's `CanonicalName`
  does (not Go's `strings.ToLower`): `É` keeps its case, so `ÉX.` and
  `éx.` are different zones.
  - A handler is any value the caller dispatches on, since Blood stores
    only closures that capture nothing: `mux.serve(request, dispatch)`
    calls `dispatch(h, request)` with the handler matched for the first
    question, or answers REFUSED as miekg's `handleRefused` does
    (`set_reply`, then `set_rcode(REFUSED)`) with no question or match.
  - The dispatch itself may capture. With an enum of zones:

    ```blood
    enum Zone { Org, Net }
    let mux: dns.ServeMux<Zone> = dns.ServeMux.new()
    mux.handle("example.org.",.Org)
    mux.handle("example.net.",.Net)
    let _ = dns.serve_udp_once(fd,{ q => mux.serve(q,{ z, m => match z {
        .Org => org_answer(m,org_state)
        .Net => net_answer(m,net_state)
    } }) })?
    ```

  - `match_handler` and `serve` clone the matched handler, so keep `H`
    small and cheap to clone (an enum, an index or a `HandlerFunc`),
    with large state captured by the dispatch instead.
  - `dns.HandlerFunc { f }` wraps a `fn(Msg) -> Msg`, with
    `handle_func(pattern, f)` and `serve_func(request)`. Pass it to a
    serve helper as `{ q => mux.serve_func(q) }`.
  - `TestServeMux` runs random handle, remove and serve scripts against
    miekg's `ServeMux`, comparing the handler matched and the reply.
- `dns.respond_udp_once(fd, local, handler)` and
  `dns.respond_tcp_once(fd, ms, local, remote, handler)` run a miekg
  `Handler`: `handler(mut w, request)` answers through a
  `dns.ResponseWriter`, miekg's, with `write_msg(m)` (uncompressed
  unless `write_msg(m, true)`, as miekg packs with `m.Compress`),
  `write(octets)`, `close()`, `hijack()`, `local_addr()` and
  `remote_addr()`. They screen the request as the serve helpers do,
  with the same `accept`, and return `dns.Served`: the action, and
  whether the handler closed or hijacked the writer (both, if both).
  - A handler may write none, one or many messages; nothing is checked
    or truncated (`Msg.truncate` is the handler's, as in miekg). The
    handler's failures, with any type, are the call's, raised once
    what it queued is sent (miekg's writes are on the wire by then;
    if a send fails then, the handler's failure is still the one).
  - Writes after `close` fail `dns.WriterError` (`WriteMsg called
    after Close`, `Write called after Close`), and so does a second
    `close` (`connection already closed`). Over TCP `write` counts the
    2-octet prefix, as Go's does, and over 65535 octets fails
    `ConnError.MessageTooLarge`. A `write_msg` that fails to pack
    queues nothing.
  - Differences: the writes are queued and sent when the handler
    returns, in order, since a closure cannot hold the socket.
    - The queue is capped at `max_queued` octets, TCP prefixes counted
      (an optional last argument, `dns.MAX_QUEUED`, 4 MiB, by
      default). A write past it fails `WriterError.QueueFull` and is
      not queued. An answer larger than that, such as a big AXFR,
      streams on a TCP `dns.Server` (below).
    - A send that fails fails the call, where miekg's `Write` returns
      the error (an over-large UDP datagram, say); the writes before it
      went out, and the `Served` is lost.
    - Over TCP the request read and then the writes each get the
      timeout, the writes from when the handler returns.
    - The caller owns the socket. `close` over TCP sets
      `Served.closed` for it to close the connection; over UDP it
      leaves the socket alone, as miekg's does. After `hijack` the
      connection is the caller's to keep using, not a loop's to read
      on; the writes queued, before or after the hijack, go out first.
    - Blood's std has no `getsockname` or `getpeername`: `local_addr`
      is the `local` given, so a wildcard (`0.0.0.0`) for a wildcard
      socket, not the address the request came to; `remote_addr` is
      the UDP sender or the TCP `remote` given (an `Option`, as
      `accept` drops the peer). UDP replies use a plain `send_to`, so
      on a multihomed host their source is the kernel's choice, where
      miekg replies from the address the request was sent to.
  - `TestRespond` runs random scripts of writes, closes, hijacks and
    handler failures on miekg's server and on Blood's, over UDP and
    TCP, comparing each step's outcome and error, the flags and the
    replies byte for byte.
- `dns.Server` is miekg's long-running `Server`, over one UDP socket or
  one TCP listener (`Server.listen`, then `serve`; `listen_and_serve`
  does both). A poll loop owns every socket and `workers` tasks
  (`dns.WORKERS`, 8, if 0; at most `dns.MAX_WORKERS`, 64) run the
  handler, so `serve` needs `std.tasks.Tasks` (and `dns.TsigProvider`,
  below). Fields that are 0 take miekg's defaults: `udp_size` 512, read
  and write timeouts 2 s, idle timeout 8 s, `max_tcp_queries` 128 (-1
  for no limit).
  - A `dns.ServerControl` is made per `serve` and given to the tasks
    that may stop it: `wait_started` is miekg's `NotifyStartedFunc`,
    `shutdown(timeout_ms)` its `Shutdown` and `ShutdownContext`. A
    second shutdown fails `ServerError.NotStarted` (`dns: server not
    started`). A shutdown waits for the answers being made or sent;
    over UDP it stops reading and keeps the socket open for the
    requests already read, as miekg. At the deadline the answers left
    are cut off, and it fails `DeadlineExceeded` (`context deadline
    exceeded`) then, while `serve` returns once the handlers do.
  - Over TCP the first query must come within the read timeout and each later
    one within the idle timeout of the last answer, one at a time; a frame
    under 12 octets counts as a query, unanswered. A connection closes after
    `max_tcp_queries`, a `close` or a `hijack`. A slow handler holds up only
    its own request while a worker is free; `workers` slow handlers, or slow
    readers of long answers, hold them all. A `Transfer.out` waiting on its
    producer is one: with `timeout_ms` 0 it waits `answer_timeout_ms` at most
    for the first envelope, and again from its first message. The `accept`
    check and its reject replies run in the loop.
  - Over TCP the writes stream to the loop as they are made, so a large
    AXFR goes past `max_queued` (not applied): a write waits while
    `dns.STREAM_DEPTH` (4) frames wait for a slow client, and fails
    `ConnError.Closed` once the connection is gone. Over UDP the answer
    is queued, and a datagram that comes while `dns.UDP_BACKLOG` (256)
    wait for a worker is dropped. Up to 2 answers per worker are held,
    so about 2 × `workers` × `max_queued` (64 MiB by default).
  - The handler returns a `Result` (a closure's forwarded `fails` row
    cannot be caught), so wrap one that fails as
    `{ w, r => try h(mut w,r) }`, collapsing several error types into
    one. An `Err` is served past, as miekg survives anything short of a
    panic: its writes are sent, then the TCP connection is closed or
    the datagram dropped. `ctl.handler_failures()` counts them and
    `ctl.last_handler_failure()` shows the last; with
    `stop_on_handler_failure` set, `serve` instead stops once the
    failed answer is sent (or cut off by a timeout) and fails
    `ServerError.HandlerFailed` (`dns: handler failed`). The count
    includes handlers that fail because a deadline or a shutdown cut
    their connection; such a failure does not stop the server.
  - Accept and UDP read errors that miekg's `Temporary()` retries
    (timeouts, interrupts, aborted or reset connections, and Linux's
    pending network errors such as `EPROTO` and `EHOSTUNREACH`) are
    served past; out of descriptors, accepting pauses 100 ms.
  - Differences: a `hijack` closes the connection, as a Blood handler
    cannot keep the socket once it returns (miekg leaves it to the
    handler). Each frame must be sent within the write timeout of the
    loop taking it from the handler, and the whole answer within
    `answer_timeout_ms` (`dns.ANSWER_TIMEOUT_MS`, 60 s) of its first
    frame; miekg declares `WriteTimeout` but never sets it, and has no
    total bound. No other deadline runs while the handler does. At most
    `max_tcp_conns` connections (`dns.MAX_TCP_CONNS`, 512) are open at
    once, where miekg has no cap: past it the loop stops accepting and
    the kernel's backlog holds new ones. Memory is then bounded by
    about `max_tcp_conns` times 512 KiB (the frame read and
    `STREAM_DEPTH` + 3 answer frames), 256 MiB with the defaults. The
    read buffer is held while a connection is open; the send buffer is
    released after an answer over 64 KiB.
  - `reuse_port` and `reuse_addr` apply over TCP (neither with both, as
    in miekg); over UDP std cannot set them, so `listen` with exactly
    one of them set fails `ServerError.ReuseUnsupported`.
    `DecorateReader` and `DecorateWriter` are not ported.
  - `TestServerLoop` runs miekg's client against Blood's server and
    miekg's: the scripts of `TestRespond` on one long-running server,
    oversize UDP queries cut to FORMERR, short frames, closes and
    `MaxTCPQueries` over TCP, the read and idle timeouts (a trickled
    frame and a partial one included) and shutdown.
    `TestServerLoopConcurrent` runs 8 clients at once, a slow handler
    beside quick ones and a 4 MB streamed answer on both servers.
- TSIG on the server (miekg's `TsigSecret` and `TsigProvider`): `serve`,
  `listen_and_serve`, `respond_udp_once` and `respond_tcp_once` need the
  `dns.TsigProvider` in scope (`TsigProvider.Keyring(ring)` for a map
  of secrets, `TsigProvider.None` for none), as a service default is
  not provided by itself.
  - A request with TSIG last is verified (RFC 8945 section 5.2, time
    after MAC, the request's fudge) before the handler runs, and the
    handler runs whatever the outcome: `w.tsig_status()` is miekg's
    `TsigStatus`, `.None` if it verified or has no TSIG, else the
    `TsigError` (`.Secret` for an unknown key, `.Sig` for a bad or
    truncated MAC, `.Time` outside the fudge).
  - A `write_msg` of a message with TSIG last (`m.set_tsig(name,alg,
    fudge,0)`; 0 is now) is signed as it is sent, chained on the
    request's MAC, then on each signed reply's; over TCP, after the
    first message of an answer the rest are signed timers-only (RFC
    8945 section 5.3.1), as miekg's `Transfer.Out` asks with
    `TsigTimersOnly(true)`; UDP datagrams keep the full variables. A
    TSIG error of BADKEY or BADSIG goes out with no MAC (section
    5.3.2), and so with no request MAC needed. `write` (raw octets) is
    sent unsigned, as in miekg.
  - The request's MAC is kept only if it verified or failed on time
    alone (`.None` or `.Time`, the BADTIME reply needing it). The loop
    refuses to sign (`TsigError.Refused`) a reply with a MAC for a
    request that did not verify, or one with no MAC (BADKEY, BADSIG)
    after an answer's first message, and signs under the request's key
    and algorithm only (a pin): another key name is refused as BADKEY.
    So a handler cannot make the server a signing oracle (RFC 8945
    section 5.3).
  - A BADTIME reply with time signed 0 is given the request's time
    signed and (if 0) fudge, and the server's 48-bit time as other
    data (section 5.2.3).
  - The pack is tried in `write_msg`, so its errors are the handler's
    (over TCP a message with no room for a MAC fails `MessageTooLarge`,
    as in miekg); the workers send the packed body and the TSIG record
    to the loop, which holds the keys (a worker cannot reach a linear
    key) and only runs the HMAC and appends the record. A signing
    failure (a refusal, or a key the provider lacks) drops the rest of
    the answer and counts as a handler failure (overwriting
    `last_handler_failure`, never stopping the server under
    `stop_on_handler_failure`); over TCP it closes the connection, so
    the handler's later writes fail `Closed`.
  - A signed message counts 64 octets for its MAC (HMAC-SHA512's)
    toward `max_queued`. A custom provider's MAC can be longer: over
    TCP the signed message still fails past 65535 octets, but over UDP
    nothing checks it, so the datagram may be longer than counted.
  - Differences: under `TsigProvider.None` a signed request's status
    is `.Secret`, where miekg without `TsigSecret` reports nil and
    leaves replies unsigned. The keyring pins each key's algorithm: a
    request under another one is `.BadKey` (BADKEY), where miekg's
    `TsigSecret` verifies it under the request's algorithm. Keyring
    names compare case-insensitively (`KEY.` is `key.`), miekg's map
    exactly. miekg signs any reply with TSIG last, chaining even a
    failed request's MAC. A BADKEY or BADSIG reply to a 1-octet MAC
    is sent (miekg's `TsigGenerate` fails `HexOverflow`). Timers-only
    is automatic (no `TsigTimersOnly`), and each request starts a
    fresh chain. Neither keeps a replay cache: a signed request
    verifies again within its fudge. Section 5.2's FORMERR cases (a
    TSIG not last, say) reach the handler as unsigned (`.None`), as
    in miekg.
  - `TestServeTsig` sends good, in-fudge, late, early, unknown-key,
    bad-MAC, truncated-MAC, unsigned, other-algorithm, hmac-md5,
    upper-case-key and forged (a handler signing a failed request's
    reply) requests (each twice) over UDP and TCP to Blood's server
    and miekg's, and `TestServeTsigAxfr` reads a signed AXFR with
    miekg's `Transfer.In` and frame by frame, and one whose request
    failed (sent unsigned).

- The resolver core (a Blood extra, pure, `pkg/dns/resolver/`)
  runs over the pluggable `dns.QueryTransport` service: one query
  message in, its matching response out. `provide` a tier's layer —
  `dns.SystemTransport(config)` (dns.net, plain UDP/TCP),
  `dns.DotTransport(config, roots)` (dns.dot) or
  `dns.DohTransport(config)` (dns.doh) — or a test's scripted one.
  - `dns.Config` carries the upstreams (`Upstream`: `.Udp`, `.Tcp`,
    `.Dot`, `.Doh`), `timeout_ms`, `attempts` (2), `tcp_fallback`,
    `edns` (`.Some(1232)`), `dnssec_ok`, `checking_disabled`,
    `max_cname_hops` (8). `Config.default()`
    names no servers — no silent third-party fallback; take them from
    the system with `Config.from_system()` (resolv.conf, else
    `127.0.0.1:53` as glibc and Go do) or `Config.from_client_config`.
    Every transport layer runs the res_send loop per query: the
    upstreams in order, `attempts` rounds, the next upstream on
    SERVFAIL, REFUSED or NOTIMP or a failure, the first other reply the
    result, and the last reply out of rounds (`exchange_system`,
    `exchange_dot_upstreams`, `exchange_doh_upstreams` as functions, or
    `exchange_plain` for one try with the rtt and transport of
    `Client.exchange`).
  - `dns.resolve_with_transport(name, qtype, config)` asks with a
    random ID, EDNS and CD from the config, validates the reply
    (`dns.response_matches`: ID, QR, opcode and questions, the check
    `Client.exchange` applies), and follows the CNAME chain of the
    answers until a reply has an answer of the type (CNAME and ANY
    take the first reply's answers), merging every hop's answers into
    the final message. A cycle, or a chain past `max_cname_hops`, fails
    `TransportError.CnameLoop`; an rcode other than NOERROR is
    returned, not failed — the typed `lookup_a/aaaa/txt/mx_with_transport`
    are the ones that fail `TransportError.Response`. NODATA gives an
    empty result.
  - `dns.resolve_cached(cache, name, qtype, config)` puts the
    `dns.Cache` in front: keys are the canonical name, type, class and
    the DO and CD bits of the query (a DNSSEC reply never serves a
    plain query), entries live as long as the smallest record TTL says
    (RFC 2181 section 8) or, for NXDOMAIN and NODATA, the smaller of
    the SOA TTL and its minimum (RFC 2308 section 5), and `get` counts
    the TTLs down. The cache is a `std.SecureMap` — SipHash seeded from
    the operating system's random source — because names are untrusted
    keys; `Cache.new(config)` bounds it (`min_ttl_secs` 0 keeps
    zero-TTL records out, `max_ttl_secs` 86400, `max_entries` 1024,
    evicting expired then soonest-expiring).
  - `dns.resolve_many_with_transport(queries, config)` resolves a batch
    concurrently (`std.tasks.par_map`), deduplicated by canonical name
    and type: identical queries share one exchange, one result per
    input, in input order.
  - RFC 2782 SRV discovery: `dns.srv_query_name(service, proto, domain)`
    builds `_service._proto.domain.`, `extract_srv_targets` drops root
    targets ("service not available"), `sort_srv_by_priority` orders
    ascending, and `select_srv_order(targets, draws)` is the weighted
    selection as a pure function of explicit draws;
    `lookup_srv_with_transport` feeds it the OS random source.
  - `dns.TransportError` is the failure of every transport and helper:
    `Wire`, `Io`, `Random`, `Timeout`, `Mismatch`, `NoServers`,
    `Unsupported { protocol }` (a layer given an upstream of another
    tier's protocol), `Tls { detail }`, `Http { status, detail }`,
    `BadServerName`, `Response { name, rcode }`, `CnameLoop`, 
    `InvalidText`, `Protocol { detail }`, `Canceled`, with
    `to_string()` for messages.
- DNS over TLS 1.3 (RFC 7858) is the `dns.dot` tier over Blood's
  `tls`/`tls.io` packages (pre-alpha, unaudited): 
  `dns.exchange_dot(addr, server_name, roots, query, timeout_ms)` — SNI,
  ALPN "dot", the certificate path checked against the caller's
  `tls.TrustStore`, the 2-octet length framing of RFC 7858 section 3.4,
  and the reply checked to answer the query — and the
  `dns.DotTransport(config, roots)` layer for a `Config`'s `.Dot`
  upstreams. For serving, `dns.serve_dot_connection(server, fd,
  timeout_ms, handler, max_queries)` drives one accepted connection
  with a caller-supplied `tls.Server` (built from the caller's PEM
  identity, ALPN "dot"): up to `max_queries` (0 is 128) framed queries
  are read in order, each must be a query with one question, the
  handler's reply is checked by `dns.response_matches`, and the server
  frames the reply. `timeout_ms` sets a handshake deadline, a shared
  read/handler/write deadline per query, and a graceful-close deadline.
  The synchronous handler cannot be preempted; its deadline is checked
  on return. Reaching the limit or receiving `close_notify` triggers a
  best-effort close. Other failures close abruptly.
  `dns.accept_dot_connection` first accepts one connection using the
  listener's own settings. A blocking accept can wait indefinitely
  before `timeout_ms` starts. The caller owns the listener loop, shutdown
  and concurrency. The adapter does not apply `default_msg_accept`
  opcode or record-count screening, or synthesize FORMERR/NOTIMP
  replies; the handler owns those policy checks. TSIG is unsupported:
  the handler receives only the decoded `dns.Msg`, not the wire, so one
  requiring TSIG must reject the request or use a TSIG-aware entrypoint.
  The metadata-aware variants `dns.serve_dot_connection_with_meta` and
  `dns.accept_dot_connection_with_meta` pass a `dns.DotConnectionMeta`
  to the handler with `alpn` set to the negotiated ALPN protocol (`.None`
  when the peer omitted it). That is the only connection state exposed:
  they are not equivalent to miekg's `ConnectionStater` (no addresses,
  cipher suite, peer certificates or state object).
  For encrypted zone transfers there is a separate scoped,
  single-request entrypoint, `dns.serve_dot_xfr_connection(server, fd,
  timeout_ms, transfer, handler)` (a Blood extra): it serves one
  already-accepted TCP fd, never provides a default public transfer path
  and has no accept wrapper or loop. [RFC 9103 section
  7.5](https://www.rfc-editor.org/rfc/rfc9103.html#section-7.5) permits
  mTLS or an IP ACL combined with TSIG or SIG(0); this profile does not
  use mTLS identity, so the caller must enforce an explicit peer-IP ACL
  on the accepted connection before this call, and this API requires
  TSIG for the request. The fd arrives raw before the TLS handshake and
  must not be treated as an already-authenticated TLS socket; the
  entrypoint exposes no peer address or peer-certificate identity and
  does not rely on mTLS. The caller's `tls.Server` and
  `dns.TsigProvider` must enforce an identity-bound key policy (for
  example `TsigProvider.Pinned` or `TsigProvider.Keyring`, because a
  bare `TsigProvider.Hmac` accepts any owner), and `handler` must
  authorize both the zone and the verified key. After the TLS 1.3
  handshake the negotiated ALPN must be exactly `dot` (missing or other
  ALPN closes and fails `TransportError.Protocol` before any query is
  read or handler runs). One RFC 7858 framed AXFR or IXFR request is
  read. After TSIG verification succeeds, and before the handler runs,
  the request must use opcode QUERY, have RCODE 0 and an empty answer
  section, carry an empty authority section for AXFR ([RFC 5936 section
  2.1.1](https://www.rfc-editor.org/rfc/rfc5936.html#section-2.1.1)),
  and, for IXFR, put its SOA first in the authority section ([RFC 1995
  section 3](https://www.rfc-editor.org/rfc/rfc1995.html#section-3));
  a shape-invalid request closes the connection with
  `TransportError.Protocol` before the handler runs (a signed NOTAUTH
  can still fail `TsigError.Auth` first during TSIG verification). A
  signed NOTIFY request is the narrow documented divergence: miekg's
  default server accepts NOTIFY and `Transfer.Out` does not enforce RFC
  5936's request shape (miekg's accept function rejects other non-QUERY
  opcodes). `dns.TransferState.check` is unchanged for ordinary
  transfers and still requires an AXFR or IXFR question. This API
  requires TSIG: the original request wire must carry a last TSIG
  record that verifies with the caller's provider, has a zero TSIG
  error and a valid time before the handler is called; the verified
  record supplies the response key, pin and MAC. An unsigned request
  never reaches the handler and gets an unsigned REFUSED; a malformed,
  misordered or invalid TSIG (including a nonzero TSIG error) closes
  the connection and fails the typed `Error` or `TsigError` without
  calling the handler. `handler(query, index)` returns one bounded
  `dns.Envelope` per call, or `.None`: at index 0 `.None` answers with a
  REFUSED signed under the verified request key and ends the connection,
  while `.None` after any envelope ends the transfer cleanly. Each
  envelope is sent as one uncompressed, signed reply chained from the
  verified request MAC (timers-only after the first message), with no
  unsigned downgrade after a signed request. One envelope may carry at
  most 5956 records and its packed reply must fit 65535 octets
  (`dns.Error.TooLarge` otherwise); `transfer.max_messages`,
  `transfer.max_records` and the whole-transfer `transfer.timeout_ms`
  bound the stream (`TransferError.TooManyMessages`,
  `TransferError.TooManyRecords`, `Timeout`), and `timeout_ms` bounds
  the handshake, request read, each write and graceful close. The
  handler runs synchronously and cannot be preempted; its deadline is
  checked before it starts and when it returns. Graceful close uses the
  smaller of the idle close window and the transfer deadline. Failures
  are `TransportError`, `IoError`, `ConnError`, `Error`, `TsigError`
  or `TransferError`, and the fd is closed on every path. The ordinary
  query-only `serve_dot_connection` adapter and its metadata variants
  above are unchanged: they still expose only a decoded `Msg` and do
  not support TSIG.
  DNS over HTTPS (RFC 8484) is the `dns.doh` tier over
  Blood's `http` package: `dns.exchange_doh(endpoint, method, query,
  timeout_ms)` — POST or GET (`?dns=base64url`), the outgoing ID zeroed
  for HTTP caches and restored on the reply (RFC 8484 section 4.1), 2xx
  and the media type checked — the `dns.DohTransport(config)` layer,
  and `doh_get_url`/`doh_decode_dns_param` for DoH servers.
  `bdig +dot[=name]` and `+doh[=endpoint]` are the CLI over them.
- Helpers the tier split made public (Blood extras, once private to one
  file): `dns.exchange_upstreams(config, query, attempt)` (the res_send
  failover loop every transport layer shares),
  `dns.response_matches(request, response)` (the ID, QR, opcode and
  question check),
  `dns.unpack_into(w, question)` (`unpack` reading the questions into a
  reused vector — the server's fast path), `dns.checked16(n)` (the
  16-bit wire field bound), `RR.tsig(rr)` and `dns.zero_tsig()` (the
  TSIG RDATA of a record and its all-zero empty form),
  `dns.now_seconds()` (the wall clock in seconds),
  `dns.tsig_generate_packed` and `dns.tsig_sign_body` (the signing
  halves of `Msg.tsig_generate`), and `dns.client_compress(m, compress)`
  (whether a client packs an UPDATE compressed: never).
- RFC completeness extensions (all Blood extras across `dns`, `dns.net`,
  `dns.dot`, and `dns.doh`; see `docs/RFCs/06-master-checklist.md`):
  - **Core invariants, January 2027 IANA registry & IDNA2008 (`pkg/dns/serial.blood`, `pkg/dns/idna.blood`, `pkg/dns/wire/iana.blood`, `pkg/dns/wire/truncate_rrset.blood`)**:
    `dns.serial_cmp`, `dns.serial_lt`, `dns.serial_le`, `dns.serial_gt`,
    `dns.serial_ge`, `dns.serial_add` (RFC 1982); `dns.MAX_TTL_RFC2181`,
    `dns.clamp_ttl_rfc2181`, `dns.rrsets_have_uniform_ttl`,
    `dns.normalize_rrset_ttls` (RFC 2181 sections 5.2 and 8);
    `Msg.validate_rfc9619`, `Msg.z_bit`, `Msg.clear_z`,
    `dns.is_qtype_only`, `dns.is_meta_type`, `dns.randomize_case_0x20`,
    `dns.matches_case_0x20`; `Msg.truncate_rrset` (RFC 2181 section 9 /
    RFC 4035 section 3.1.4 RRset-and-RRSIG-atomic truncation);
    `dns.iana_type_to_string`, `dns.iana_string_to_type`,
    `dns.iana_opcode_to_string`, `dns.iana_string_to_opcode`,
    `dns.iana_rcode_to_string`, `dns.iana_string_to_rcode`,
    `dns.iana_ede_to_string` (including `DSO`, `DSOTYPENI`, `DELEG`,
    `DELEGPARAM`, `DSYNC`, `HHIT`, `BRID`, `NXNAME`, `RESINFO`, `WALLET`,
    `CLA`, `IPN`, `AIDISCA`, `AIINDEX`, EDE `26..35`, SVCB keys `8..12`);
    `dns.IdnaConfig`, `dns.punycode_encode`, `dns.punycode_decode`,
    `dns.idna_to_ascii`, `dns.idna_to_ascii_with`, `dns.idna_to_unicode`,
    `dns.idna_to_unicode_with` (RFC 3492 / RFC 5890-5893 / UTS #46).
  - **Extended resource records, EDNS options, DNS Cookies, DNS-in-JSON & DSO (`pkg/dns/rr/ext_rr.blood`, `pkg/dns/wire/edns_ext.blood`, `pkg/dns/wire/{json,dso}.blood`, `pkg/dns/zone/emit.blood`)**:
    `dns.Isdn`, `dns.DhcidInfo`, `dns.Dsync`, `dns.Hhit`, `dns.Brid`,
    `dns.Resinfo`, `dns.openpgpkey_name` (RFC 7929), `dns.CaaIssue`,
    `dns.parse_caa_issue` (RFC 8659/8657), `RR.txt_joined`,
    `RR.txt_joined_bytes`, `RR.soa_serial`, `dns.rfc8482_hinfo_rr`,
    `dns.rfc8482_minimal_any_reply`, `dns.is_rfc8482_hinfo` (RFC 8482),
    `dns.validate_svcb_rfc9460`, `dns.select_svcb_endpoints` (RFC 9460/9461);
    `RR.opt_do`, `RR.set_opt_do`, `Msg.dnssec_ok`, `Msg.edns_version`,
    `Msg.advertised_udp_size`, `Msg.has_edns_option`,
    `dns.edns_check_version`, `Msg.pad_to_block` (RFC 7830/8467),
    `Msg.chain_trust_point`/`set_chain_trust_point` (RFC 7901),
    `Msg.edns_key_tags`/`set_edns_key_tags` (RFC 8145),
    `Msg.report_channel`/`set_report_channel` and
    `dns.build_error_report_qname` (RFC 9567),
    `Msg.zoneversion`/`set_zoneversion` (RFC 9660),
    `Msg.mqtype_query`/`set_mqtype_query` and
    `Msg.mqtype_response`/`set_mqtype_response` (RFC 10029),
    `dns.generate_client_cookie`, `dns.generate_server_cookie_rfc9018`,
    `dns.build_full_cookie_rfc9018`, `dns.verify_server_cookie_rfc9018`,
    `dns.CookieJar` (RFC 7873/9018); `dns.ZoneEmitOptions`,
    `dns.format_zone`, `dns.parse_zone_records` (RFC 1035/3597);
    `Msg.to_rfc8427_json`, `dns.msg_from_rfc8427_json` (RFC 8427);
    `dns.DsoTlv`, `dns.DsoMsg`, `dns.pack_dso`, `dns.unpack_dso`,
    `dns.DsoSessionState` (RFC 8490 / RFC 8765).
  - **Complete DNSSEC validation, signing, ZONEMD & trust anchors (`pkg/dns/dnssec/{zonemd,anchors,zone_signer,signing_key,validate}.blood`, `pkg/dns/crypto/sign_math.blood`, `pkg/dns/resolver/validate_chain.blood`)**:
    `RR.canonical_rfc6840`, `dns.canonical_wire_rfc6840`,
    `dns.compute_zonemd`, `dns.verify_zonemd` (RFC 8976);
    `dns.iana_root_trust_anchors`, `dns.TrustAnchorStore` (RFC 9718 XML
    and DS/DNSKEY loaders, RFC 7646 Negative Trust Anchors),
    `dns.evaluate_root_key_sentinel` (RFC 8509), `dns.Rfc5011Tracker`
    (RFC 5011 30-day hold-down, revocation & JSON persistence),
    `dns.zsk_prepublish_schedule`, `dns.ksk_double_ds_schedule` (RFC
    7583); `dns.SigningKey` (`wipe`, `algorithm`, `public_key`,
    `sign_message`, `sign_rrset`, `sig0_sign`), `dns.ZoneSignConfig`,
    `dns.sign_zone`, `dns.sign_zone_with`, `dns.sign_zone_with_ksk`,
    `dns.sign_zone_with_ksk_key` (NSEC, NSEC3 Opt-Out, RFC 8901 multi-signer,
    signed ZONEMD), `dns.epsilon_successor_name` (RFC 4470),
    `dns.synthesize_compact_denial_nsec` (RFC 9824),
    `dns.TsigProvider.HmacRfc8945`, `dns.check_tsig_truncation_policy`
    (RFC 4868/8945); `dns.ValidationState`, `dns.ValidationOutcome`,
    `Rrsig.validity_period_rfc1982`, `dns.verify_rrset_signatures`,
    `dns.validate_dnskey_rrset`, `dns.verify_nsec_nxdomain`,
    `dns.verify_nsec_nodata`, `dns.verify_nsec3_nxdomain`,
    `dns.verify_nsec3_nodata`, `dns.validate_zone_response`,
    `dns.apply_validation_to_response`,
    `dns.validate_chain_with_transport`, `dns.is_cds_delete_record`,
    `dns.is_cdnskey_delete_record`, `dns.dsboot_signal_qname`, and
    `dns.verify_multi_ns_cds_consistency` (RFC 4035/5155/6840/8078/9276/9615/9824/9975).
  - **Authoritative zone engine, AXFR/IXFR deltas, DDNS, NOTIFY & catalog zones (`pkg/dns/zone/{store,denial_index,xfr_ddns,catalog_notify}.blood`)**:
    `dns.AuthoritativeZone`, `dns.AuthoritativeQueryOptions`,
    `AuthoritativeZone.from_records`, `AuthoritativeZone.from_zone_text`,
    `AuthoritativeZone.query` (RFC 1034/4592/6672/8482/9471/9619/9824),
    `AuthoritativeZone.axfr_batches` (RFC 5936),
    `AuthoritativeZone.ixfr_batches` and `dns.apply_ixfr_response` (RFC
    1995), `AuthoritativeZone.apply_update`,
    `AuthoritativeZone.gc_expired_leases`, and
    `AuthoritativeZone.apply_signed_update`
    (RFC 2136/3007/9664), `dns.evaluate_incoming_notify` (RFC 1996), and
    `dns.CatalogZone` (`to_records`, `from_records`,
    `dns.diff_catalog_zones`, RFC 9432).
  - **Iterative recursive resolver, RFC cache & special-use zones (`pkg/dns/resolver/{rfc_cache,special_names,recursor,policy}.blood`, `pkg/net/transport.blood`)**:
    `dns.RfcCache` (`len`, `evict_expired`), `dns.RfcCacheConfig` (RFC 2308 negative caching, RFC
    8020 `NXDOMAIN` cut, RFC 9520 failure caching and `>=30s` throttle,
    RFC 8767 `lookup_stale` with `TTL=30` and `EDE 3`/`19`, RFC 7871 ECS
    prefix scoping, RFC 8198/9077 aggressive NSEC synthesis with `EDE
    29`), `dns.exchange_with_0x20_fallback`,
    `dns.resolve_svcb_endpoints_with_transport`;
    `dns.classify_special_domain`, `dns.answer_special_or_local_zone`
    (RFC 6761/6303/7686/7793/8375), `dns.rfc2317_subzone_name`,
    `dns.rfc2317_parent_cnames` (RFC 2317); `dns.NameserverTransport`,
    `dns.SystemNameserverTransport` (`dns.net`), `dns.iana_root_hints`,
    `dns.prime_root_nameservers` (RFC 9609), `dns.Recursor`,
    `dns.RecursorConfig`, `dns.QnameMinimization` (RFC 9156),
    `Recursor.set_local_root` (RFC 8806), `Recursor.resolve`,
    `dns.OpportunisticProbeTable` (`new`, `with_key`, RFC 9539), `dns.synthesize_dns64_aaaa`,
    `dns.extract_dns64_prefix_rfc7050` (RFC 6147/7050),
    `dns.sort_addresses_rfc6724`, `dns.interleave_happy_eyeballs` (RFC
    6724/8305), `dns.build_ddr_svcb_rr` (RFC 9462),
    `dns.split_horizon_claim_qname` (RFC 9704), and
    `dns.sanitize_proxy_forward_query` (RFC 5625).
  - **DoT pooling & profiles, DoH server, pure-Blood HPKE + ODoH, and DoQ/DoC/DNR/mDNS/DNS-SD (`pkg/dot/dot_pool.blood`, `pkg/doh/{doh_server,odoh}.blood`, `pkg/dns/crypto/hpke_odoh.blood`, `pkg/dns/wire/{doq,doc_coap,dnr,mdns_dnssd}.blood`)**:
    `dns.DotClientConn` (`connect`, `exchange`, `exchange_pipelined`,
    `close`), `dns.DotClientOptions`, `dns.DotPrivacyProfile`,
    `dns.DotProfileEndpoint`, `dns.exchange_dot_with_profile` (RFC
    7858/8310/7828/8467); `dns.expand_doh_uri_template`,
    `dns.doh_cache_control_header`, `dns.parse_http_cache_freshness`,
    `dns.DohHttpRequest`, `dns.DohHttpResponse`,
    `dns.handle_doh_http_request` (RFC 6570/8484);
    `dns.hpke_x25519_derive_keypair`,
    `dns.hpke_x25519_encap_deterministic`, `dns.hpke_x25519_decap`,
    `dns.hpke_key_schedule_base`, `dns.hpke_setup_base_sender_with_ske`,
    `dns.hpke_setup_base_recipient`, `dns.hpke_context_seal`,
    `dns.hpke_context_open`, `dns.hpke_context_export`,
    `dns.HpkeContext` (`wipe`), `dns.OdohClientQueryContext` (`wipe`),
    `dns.OdohKeyConfig`, `dns.encode_odoh_configs`,
    `dns.decode_odoh_configs`, `dns.odoh_seal_query`,
    `dns.odoh_open_query`, `dns.odoh_seal_response`,
    `dns.odoh_open_response`, `dns.build_odoh_proxy_url`,
    `dns.fetch_odoh_configs`, `dns.exchange_odoh`, `dns.OdohTransport`,
    `dns.handle_odoh_target_http` (RFC 9180/9230);
    `dns.pack_doq_stream_msg`, `dns.unpack_doq_stream_msg`,
    `dns.doq_is_0rtt_safe`, `dns.doq_reject_0rtt_too_early` (RFC 9250);
    `dns.DocCoapMessage`, `dns.pack_doc_coap`, `dns.unpack_doc_coap`,
    `dns.pack_doc_fetch_query`, `dns.pack_doc_response`,
    `dns.dns_response_min_cache_ttl` (RFC 9953); `dns.DnrInstance`,
    `dns.encode_dnr_v6_option_data`, `dns.decode_dnr_v6_option_data`
    (RFC 9463); `dns.mdns_ipv4_socket_addr`, `dns.mdns_ipv6_socket_addr`,
    `dns.is_mdns_local_domain`, `dns.mdns_question_wants_unicast`,
    `dns.mdns_question_base_class`, `dns.mdns_with_unicast_bit`,
    `dns.dnssd_service_type_name`, `dns.dnssd_instance_name`,
    `dns.dnssd_service_enum_name`, `dns.encode_dnssd_txt_pairs`, and
    `dns.decode_dnssd_txt_pairs` (RFC 6762/6763).

### Message API map

The API map lists every name miekg v1.1.57 exports, in packages `dns`
and `dnsutil`: each type, function, method, field, constant and
variable has its Blood name, or says why it is not ported, blocked or
not applicable. Interop `TestApiMap`, in `make check`, reads these
tables and fails on an export no row covers, a miekg name that does not
exist, a `dns.` name the Blood package does not declare, a constant of
another value, or a missing reason. In the miekg column:

- `T.M` is the method or field M of T; a bare name after it in the same
  row is another member of T (`Conn.ReadMsg`, `ReadMsgHeader`).
- `T.*` is T and all its members.
- `X*` is every constant whose name starts with X. A Blood cell
  `dns.P<NAME>` maps each to P and the rest of the name upper-cased
  (`Type*`, `dns.<NAME>`: `TypeAAAA` is `dns.AAAA`), unless a row names
  the constant itself; `dns.<SAME>` keeps the name.
- `<RR>`, `<EDNS0>` and `<SVCB>` are every record type, EDNS0 option
  type and SVCB key type, with their fields and `Header`, `Option`,
  `Key` and `String` methods. Each has the variant of its name in
  `dns.Data`, `dns.EdnsOption` or `dns.SvcParam` (`EDNS0_SUBNET` is
  `.Subnet`, `SVCBDoHPath` is `.DohPath`), its fields that variant's
  fields, and `String` the text of the record, option or parameter.

Messages, questions and record headers. Blood's `Msg` keeps the header
bits in `flags`, with the rcode's low 4 bits; the OPT record holds the
rest of an extended rcode, as on the wire.

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `Msg`                          | `dns.Msg`                             |
| `Msg.Question`, `Answer`,      | `question`, `answer`, `authority`,    |
| `Ns`, `Extra`                  | `additional`                          |
| `MsgHdr`, `MsgHdr.Id`          | `msg.id` and `msg.flags`              |
| `MsgHdr.Response`,             | the `flags` bits `dns.QR`, `dns.AA`,  |
| `Authoritative`, `Truncated`,  | `dns.TC`, `dns.RD`, `dns.RA`,         |
| `RecursionDesired`,            | `dns.AD`, `dns.CD`                    |
| `RecursionAvailable`,          |                                       |
| `AuthenticatedData`,           |                                       |
| `CheckingDisabled`             |                                       |
| `MsgHdr.Zero`                  | `flags` bit 0x40 (no constant)        |
| `MsgHdr.Opcode`, `Rcode`       | `msg.opcode()`, `set_opcode`,         |
|                                | `rcode()`, `set_rcode`                |
| `MsgHdr.String`, `Msg.String`  | `msg.to_string()`                     |
|                                | (`dns.Msg.to_string`),                |
|                                | `dns.Msg.to_string_with(msg, reg)`    |
|                                | (Blood extra)                         |
| `Msg.Compress`                 | the `compress` argument of            |
|                                | `msg.pack`, `Conn.compress`           |
| `Msg.Pack`, `PackBuffer`       | `msg.pack(compress)` (`dns.Msg.pack`) |
| `Msg.Unpack`                   | `dns.unpack(octets)`                  |
| `Msg.Len`                      | `msg.len(compress)`                   |
| `Msg.SetQuestion`              | `msg.set_question`, `dns.Msg.query`   |
| `Msg.SetReply`                 | `msg.set_reply(request)`,             |
|                                | `dns.Msg.reply`                       |
| `Msg.SetRcode`                 | `msg.set_reply(request)`, then        |
|                                | `set_rcode(rcode)`                    |
| `Msg.SetRcodeFormatError`      | `msg.id = request.id`,                |
|                                | `set_opcode(dns.QUERY)`,              |
|                                | `set_rcode(dns.FORMERR)`, set         |
|                                | `dns.QR` and clear `dns.AA`           |
| `Msg.Truncate`                 | `msg.truncate(size)`, `dns.udp_reply` |
| `Question`                     | `dns.Question`                        |
| `Question.Name`, `Qtype`,      | `name`, `qtype`, `qclass`             |
| `Qclass`                       |                                       |
| `Question.String`              | `q.to_string()`                       |
| `RR`, `RR.String`              | `dns.RR`, `rr.to_string()`            |
|                                | (`dns.RR.to_string_with(rr, reg)` is  |
|                                | a Blood extra)                        |
| `RR.Header()`                  | `rr.name`, `class`, `ttl`, `rtype()`  |
| `RR_Header`                    | `dns.RRHeader`                        |
| `RR_Header.Header`             | the header itself                     |
| `RR_Header.Name`, `Rrtype`,    | `header.name`, `rtype`, `class`,      |
| `Class`, `Ttl`, `Rdlength`     | `ttl`, `rdlength`                     |
| `RR_Header.String`             | `rr.header_string()`                  |
| `PackRR`                       | `dns.RR.pack`,                        |
|                                | `dns.PacketWriter.pack_rr`            |
| `UnpackRR`                     | `dns.unpack_rr`                       |
| `UnpackRRWithHeader`           | `dns.unpack_rr_with_header`           |
| `PackDomainName`               | `dns.pack_domain_name`,               |
|                                | `dns.PacketWriter.pack_domain_name`   |
| `UnpackDomainName`             | `dns.unpack_domain_name`              |
| `Len(rr)`                      | `dns.RR.len` (uncompressed)           |
| `IsMsg`                        | `dns.is_msg(packet)`                  |
| `MinMsgSize`                   | `dns.MIN_MSG_SIZE`                    |
| `DefaultMsgSize`, `MaxMsgSize` | `dns.DEFAULT_MSG_SIZE`,               |
|                                | `dns.MAX_MSG_SIZE`                    |
| `Error`, `Error.Error`,        | the error enums and their `to_string` |
| `ParseError.Error`             |                                       |

### Record API map

Record types and their codes. A record is `dns.RR` with its RDATA in
`data: dns.Data`, one variant per type miekg's `TypeToRR` knows.

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `<RR>`                         | the `dns.Data` variant of its name    |
|                                | (`AAAA` is `.Aaaa`)                   |
| `ANY`                          | `dns.Data.Empty`,                     |
|                                | `dns.empty_data(dns.ANY)`             |
| `RFC3597`, `RFC3597.*`         | `dns.Data.Unknown` (code and octets)  |
| `RFC3597.ToRFC3597`            | `rr.to_rfc3597()`                     |
| `PrivateRR.*`,                 | Blood extra: `dns.PrivateRegistry`    |
| `PrivateRdata.*`,              | (`add`, `remove`, `codec`),           |
| `PrivateHandle`,               | `dns.PrivateCodec`,                   |
| `PrivateHandleRemove`          | `dns.PrivateDuplicate.Reject` and     |
|                                | `.Replace`, applied by                |
|                                | `dns.unpack_with` and                 |
|                                | `dns.unpack_into_with`; no global     |
|                                | state, and canonical RDATA stays in   |
|                                | `dns.Data.Unknown`                    |
| `APLPrefix`,                   | `dns.AplPrefix` (`negation`,          |
| `APLPrefix.Negation`,          | `prefix`, `address`)                  |
| `Network`                      |                                       |
| `TypeToRR`                     | not applicable:                       |
|                                | `dns.has_typed_variant`,              |
|                                | `dns.empty_data`                      |
| `TypeNone`                     | `dns.TYPE_NONE`                       |
| `TypeReserved`                 | `dns.TYPE_RESERVED`                   |
| `Type*`                        | `dns.<NAME>`                          |
| `ClassINET`, `ClassCSNET`,     | `dns.IN`, `dns.CS`, `dns.CH`,         |
| `ClassCHAOS`, `ClassHESIOD`    | `dns.HS`                              |
| `Class*`                       | `dns.<NAME>`                          |
| `RcodeSuccess`,                | `dns.NOERROR`, `dns.FORMERR`,         |
| `RcodeFormatError`,            | `dns.SERVFAIL`, `dns.NXDOMAIN`,       |
| `RcodeServerFailure`,          | `dns.NOTIMP`                          |
| `RcodeNameError`,              |                                       |
| `RcodeNotImplemented`          |                                       |
| `Rcode*`                       | `dns.<NAME>`                          |
| `Opcode*`                      | `dns.<NAME>`                          |
| `AMTRELAY*`, `IPSECGateway*`   | `dns.Gateway` `.None`, `.Ipv4`,       |
|                                | `.Ipv6`, `.Host`                      |
| `Cert*`                        | `dns.CERT_<NAME>`                     |
| `CertTypeToString`             | `dns.cert_type_to_string`             |
| `StringToCertType`             | `dns.string_to_cert_type`             |
| `LOC_*`                        | `dns.LOC_<NAME>`                      |
| `ZoneMDSchemeSimple`,          | `dns.ZONEMD_SCHEME_SIMPLE`,           |
| `ZoneMDHashAlgSHA384`,         | `dns.ZONEMD_HASH_ALG_SHA384`,         |
| `ZoneMDHashAlgSHA512`          | `dns.ZONEMD_HASH_ALG_SHA512`          |

### Error API map

miekg's `Err*` variables and their Blood error variants:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `ErrAlg`                       | `dns.DnssecError.Alg`                 |
| `ErrAuth`                      | `dns.TsigError.Auth`                  |
| `ErrBuf`                       | `dns.DnssecError.Buf`                 |
| `ErrConnEmpty`                 | not applicable: a `dns.Conn` always   |
|                                | has a socket                          |
| `ErrExtendedRcode`, `ErrRcode` | the `set_rcode` contract (rcode at    |
|                                | most 0xfff)                           |
| `ErrFqdn`                      | `dns.DaneError.Fqdn` (`tlsa_name`     |
|                                | requires an FQDN)                     |
| `ErrId`                        | `dns.ConnError.Id`,                   |
|                                | `dns.Error.Mismatch`                  |
| `ErrKey`                       | `dns.DnssecError.Key`                 |
| `ErrKeyAlg`                    | `dns.TsigError.KeyAlg`,               |
|                                | `dns.DnssecError.KeyAlg`              |
| `ErrKeySize`                   | `dns.DnssecError.KeySize`             |
| `ErrLongDomain`                | `dns.Error.InvalidName`               |
| `ErrNoSig`                     | `dns.DnssecError.NoSig`,              |
|                                | `dns.TsigError.NoSig`                 |
| `ErrPrivKey`                   | `dns.DnssecError.PrivKey`             |
| `ErrRRset`                     | `dns.DnssecError.Rrset`               |
| `ErrRdata`                     | `dns.Error.InvalidRecord`             |
| `ErrSecret`                    | `dns.TsigError.Secret`                |
| `ErrShortRead`                 | `dns.ConnError.ShortRead`             |
| `ErrSig`                       | `dns.DnssecError.Sig`,                |
|                                | `dns.TsigError.Sig`,                  |
|                                | `dns.DaneError.Sig`                   |
| `ErrTime`                      | `dns.TsigError.Time`,                 |
|                                | `dns.DnssecError.Time`                |

### Zone file API map

Presentation format, records from text and zone files:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `NewRR`                        | `dns.new_rr(s)`, plus Blood extra     |
|                                | `dns.new_rr_with_registry(s, reg)`    |
| `ReadRR`, `NewZoneParser`      | `dns.ZoneParser.new`, then `next`;    |
|                                | Blood extra                           |
|                                | `dns.ZoneParser.new_with_registry(text, origin, file, reg)` |
| `ZoneParser`                   | `dns.ZoneParser`                      |
| `ZoneParser.Next`, `Err`       | `p.next()`, `next_including`, and     |
|                                | their failure                         |
| `ZoneParser.Comment`           | `p.comment()`                         |
| `ZoneParser.SetDefaultTTL`,    | `p.set_default_ttl`,                  |
| `SetIncludeAllowed`            | `set_include_allowed`                 |
| `ParseError`                   | `dns.ParseError` (`file`, `message`,  |
|                                | `token`, `line`, `column`)            |
| `TimeToString`                 | `dns.time_to_string(t)`               |
| `StringToTime`                 | `dns.string_to_time(s)`               |

### EDNS0 API map

The OPT record and its options:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `<EDNS0>`                      | the `dns.EdnsOption` variant of its   |
|                                | name (`EDNS0_NSID` is `.Nsid`)        |
| `EDNS0`, `EDNS0.Option`        | `dns.EdnsOption`, `o.code()`          |
|                                | (`dns.EdnsOption.code`)               |
| `EDNS0.String`                 | the option's line in the OPT          |
|                                | pseudo-section of `msg.to_string()`   |
| `EDNS0*`                       | `dns.EDNS0<NAME>`                     |
| `Msg.SetEdns0`, `Msg.IsEdns0`  | `msg.set_edns(size, dnssec_ok)`,      |
|                                | `msg.opt_index()`                     |
| `OPT.UDPSize`, `SetUDPSize`    | the OPT record's `class`,             |
|                                | `msg.set_edns(size)`                  |
| `OPT.Do`, `SetDo`              | the `dns.DO` bit of its `ttl`,        |
|                                | `msg.set_edns(size, true)`            |
| `OPT.ExtendedRcode`,           | `msg.rcode()`, `msg.set_rcode(rcode)` |
| `SetExtendedRcode`             |                                       |
| `OPT.Version`, `SetVersion`,   | `rr.opt_version()`,                   |
| `Z`, `SetZ`                    | `rr.set_opt_version(version)`,        |
|                                | `rr.opt_z()`, `rr.set_opt_z(z)`       |
| `ExtendedErrorCodeToString`    | `dns.extended_error_code_to_string`   |
| `StringToExtendedErrorCode`    | `dns.string_to_extended_error_code`   |
| `ExtendedErrorCodeOther`, `ExtendedErrorCodeUnsupportedDNSKEYAlgorithm`, `ExtendedErrorCodeUnsupportedDSDigestType`, | `dns.EDE_OTHER`, `dns.EDE_UNSUPPORTED_DNSKEY_ALGORITHM`, `dns.EDE_UNSUPPORTED_DS_DIGEST_TYPE`, |
| `ExtendedErrorCodeStaleAnswer`, `ExtendedErrorCodeForgedAnswer`, `ExtendedErrorCodeDNSSECIndeterminate`, | `dns.EDE_STALE_ANSWER`, `dns.EDE_FORGED_ANSWER`, `dns.EDE_DNSSEC_INDETERMINATE`, |
| `ExtendedErrorCodeDNSBogus`, `ExtendedErrorCodeSignatureExpired`, `ExtendedErrorCodeSignatureNotYetValid`, | `dns.EDE_DNSSEC_BOGUS`, `dns.EDE_SIGNATURE_EXPIRED`, `dns.EDE_SIGNATURE_NOT_YET_VALID`, |
| `ExtendedErrorCodeDNSKEYMissing`, `ExtendedErrorCodeRRSIGsMissing`, `ExtendedErrorCodeNoZoneKeyBitSet`, | `dns.EDE_DNSKEY_MISSING`, `dns.EDE_RRSIGS_MISSING`, `dns.EDE_NO_ZONE_KEY_BIT_SET`, |
| `ExtendedErrorCodeNSECMissing`, `ExtendedErrorCodeCachedError`, `ExtendedErrorCodeNotReady`, | `dns.EDE_NSEC_MISSING`, `dns.EDE_CACHED_ERROR`, `dns.EDE_NOT_READY`, |
| `ExtendedErrorCodeBlocked`, `ExtendedErrorCodeCensored`, `ExtendedErrorCodeFiltered`, | `dns.EDE_BLOCKED`, `dns.EDE_CENSORED`, `dns.EDE_FILTERED`, |
| `ExtendedErrorCodeProhibited`, `ExtendedErrorCodeStaleNXDOMAINAnswer`, `ExtendedErrorCodeNotAuthoritative`, | `dns.EDE_PROHIBITED`, `dns.EDE_STALE_NXDOMAIN_ANSWER`, `dns.EDE_NOT_AUTHORITATIVE`, |
| `ExtendedErrorCodeNotSupported`, `ExtendedErrorCodeNoReachableAuthority`, `ExtendedErrorCodeNetworkError`, | `dns.EDE_NOT_SUPPORTED`, `dns.EDE_NO_REACHABLE_AUTHORITY`, `dns.EDE_NETWORK_ERROR`, |
| `ExtendedErrorCodeInvalidData` | `dns.EDE_INVALID_DATA` |

### SVCB API map

SVCB and HTTPS parameters:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `<SVCB>`                       | the `dns.SvcParam` variant of its     |
|                                | name                                  |
| `SVCBECHConfig`                | `dns.SvcParam.Ech`                    |
| `SVCBKeyValue`,                | `dns.SvcParam`, `p.key()`             |
| `SVCBKeyValue.Key`             | (`dns.SvcParam.key`)                  |
| `SVCBKeyValue.String`          | the parameter's text in               |
|                                | `rr.to_string()`                      |
| `SVCBKey`, `SVCBKey.String`    | `u16`, `dns.svc_key_to_string`        |
| `SVCB_ECHCONFIG`               | `dns.SVC_ECH`                         |
| `SVCB_*`                       | `dns.SVC_<NAME>`                      |

### DNSSEC API map

Keys, signatures and denial of existence:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `RSAMD5`, `DH`, `DSA`,         | `dns.<SAME>`                          |
| `RSASHA1`, `DSANSEC3SHA1`,     |                                       |
| `RSASHA1NSEC3SHA1`,            |                                       |
| `RSASHA256`, `RSASHA512`,      |                                       |
| `ECCGOST`, `ECDSAP256SHA256`,  |                                       |
| `ECDSAP384SHA384`, `ED25519`,  |                                       |
| `ED448`, `INDIRECT`,           |                                       |
| `PRIVATEDNS`, `PRIVATEOID`     |                                       |
| `SEP`, `REVOKE`, `ZONE`        | `dns.<SAME>`                          |
| `SHA1`, `SHA256`, `SHA384`,    | `dns.<SAME>`                          |
| `GOST94`                       |                                       |
| `SHA512`                       | not ported: IANA's digest type 5 is   |
|                                | GOST R 34.11-2012 (RFC 9558), so      |
|                                | `rr.to_ds(5)` gives `.None`           |
| `DNSKEY.KeyTag`                | `k.key_tag()` (`dns.Dnskey.key_tag`)  |
| `DNSKEY.ToDS`                  | `rr.to_ds(digest_type)`               |
| `DNSKEY.ToCDNSKEY`, `DS.ToCDS` | `RR { data: .Cdnskey { value } }`,    |
|                                | `.Cds { value }`                      |
| `DNSKEY.Generate`              | `k.generate(bits)`                    |
|                                | (`dns.Dnskey.generate`)               |
| `DNSKEY.NewPrivateKey`,        | `dns.Dnskey.new_private_key`,         |
| `ReadPrivateKey`               | `read_private_key`                    |
| `DNSKEY.PrivateKeyString`      | `dns.Dnskey.private_key_string`       |
| `RRSIG.Sign`, `Verify`         | `sig.sign(key, rrset)`,               |
|                                | `sig.verify(key, rrset)`              |
| `RRSIG.ValidityPeriod`         | `dns.Rrsig.validity_period`,          |
|                                | `valid_now`                           |
| `IsRRset`                      | `dns.is_rrset`                        |
| `NSEC3.Cover`, `Match`         | `rr.nsec3_cover`, `nsec3_match`       |
| `HashName`                     | `dns.hash_name`                       |
| `AlgorithmToString`            | `dns.algorithm_to_string`             |
| `StringToAlgorithm`            | `dns.string_to_algorithm`             |
| `HashToString`                 | `dns.hash_to_string`                  |
| `StringToHash`                 | `dns.string_to_hash`                  |
| `AlgorithmToHash`              | not ported: it gives a Go             |
|                                | `crypto.Hash`                         |

### DANE API map

Certificate associations (RFC 6698, RFC 8162), in the `dns` (names) and
`dns.dot` (certificates) tiers:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `TLSA.Sign`                    | `dns.tlsa_from_cert(usage, selector, matching_type, der)` |
| `TLSA.Verify`                  | `dns.tlsa_verify(rr, der)`            |
| `SMIMEA.Sign`                  | `dns.smimea_from_cert(usage, selector, matching_type, der)` |
| `SMIMEA.Verify`                | `dns.smimea_verify(rr, der)`          |
| `CertificateToDANE`            | `dns.certificate_to_dane(selector, matching_type, der)` |
| `TLSAName`                     | `dns.tlsa_name(name, service, network)` |
| `SMIMEAName`                   | `dns.smimea_name(email, domain)`      |

### TSIG and SIG(0) API map

Transaction signatures:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `TsigProvider`,                | the `dns.TsigProvider` service        |
| `TsigProvider.Generate`,       | (`generate`, `verify`)                |
| `Verify`                       |                                       |
| `TsigGenerate`                 | `msg.tsig_generate`,                  |
|                                | `tsig_generate_at`                    |
| `TsigGenerateWithProvider`     | `msg.tsig_generate_with`              |
| `TsigVerify`                   | `dns.tsig_verify`,                    |
|                                | `dns.tsig_verify_at`                  |
| `TsigVerifyWithProvider`       | `dns.tsig_verify_with`                |
| `Msg.SetTsig`, `Msg.IsTsig`    | `msg.set_tsig`, `msg.tsig()`          |
| `Hmac*`                        | `dns.HMAC_<NAME>`                     |
| `SIG.Sign`                     | `rr.sig0_sign(key, m)`                |
| `SIG.Verify`                   | `dns.sig0_verify`,                    |
|                                | `dns.sig0_verify_at`                  |

### Client API map

docs/PLAN.md item 6, miekg client names and their Blood names:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `Conn`, `&Conn{Conn: c}`       | `dns.Conn`, `dns.Conn.new(fd, t)`     |
| `Dial`, `DialTimeout`          | `dns.dial(transport, addr, ms)`       |
| `Client`                       | `dns.Client`                          |
| `Conn.ReadMsg`                 | `conn.read_msg()`                     |
| `Conn.Read`, `ReadMsgHeader`   | `conn.read_packet()` (octets;         |
|                                | `dns.unpack` for the header)          |
| `Conn.WriteMsg`, `Conn.Write`  | `conn.write_msg(m)`, `conn.write(p)`  |
| `Conn.UDPSize`                 | `conn.udp_size`                       |
| `Conn.TsigSecret`,             | the `dns.TsigProvider` in scope       |
| `TsigProvider`                 |                                       |
| deadlines of the net.Conn      | `conn.set_deadline` and the like      |
| `Client.Net`                   | `client.transport`, `family`          |
| `Client.UDPSize`, `Timeout`    | `client.udp_size`, `timeout_ms`       |
| `Client.DialTimeout`,          | `client.dial_timeout_ms`,             |
| `ReadTimeout`, `WriteTimeout`  | `read_timeout_ms`, `write_timeout_ms` |
| `Client.Dial`, `DialContext`   | `client.dial`, `dial_context`         |
| `Client.Exchange`              | `client.exchange_once(addr, m)`       |
| `Exchange(m, a)`               | `Client {}.exchange_once(addr, m)`    |
| `ExchangeContext(ctx, m, a)`   | `Client {}.exchange_context`          |
| `ExchangeConn(c, m)`           | `conn.write_msg(m)`, then `read_msg`  |
|                                | and an ID check (deprecated in miekg) |
| `Client.ExchangeContext`       | `client.exchange_context`             |
| `Client.ExchangeWithConn`      | `client.exchange_with_conn(conn, m)`  |
| `Client.ExchangeWithConnContext` | `client.exchange_with_conn_context` |
| `Client.TsigSecret`,           | the `dns.TsigProvider` in scope       |
| `TsigProvider`                 |                                       |
| `ClientConfig`                 | `dns.ClientConfig`                    |
| `ClientConfig.Servers`,        | `servers`, `search`, `port`, `ndots`, |
| `Search`, `Port`, `Ndots`,     | `timeout`, `attempts`                 |
| `Timeout`, `Attempts`          |                                       |
| `ClientConfigFromReader`       | `dns.client_config_from_bytes`        |
| `ClientConfigFromFile`         | `dns.client_config_from_file`         |
| `ClientConfig.NameList`        | `config.name_list(name)`              |
| `Client.Net = "tcp-tls"` (DoT) | not ported: a TLS stream is not a     |
|                                | socket; the dot tier's                |
|                                | `DotTransport` and `exchange_dot`     |
|                                | are the transport                     |
| `DialWithTLS`                  | not ported, as `tcp-tls`              |
| `DialTimeoutWithTLS`           | not ported, as `tcp-tls`              |
| `Client.TLSConfig`             | not ported, as `tcp-tls` (the trust   |
|                                | store is `exchange_dot`'s roots)      |
| `Client.Dialer`                | not ported: a Go `net.Dialer`;        |
|                                | `family` and the `*timeout_ms` fields |
|                                | cover its use                         |
| `Client.SingleInflight`        | not ported (a no-op in v1.1.57)       |
| (none)                         | `client.exchange`, `client.lookup`    |
| (none)                         | `dns.Pipeline` (TCP pipelining)       |
| (none)                         | `client.resolve`, `lookup_host`       |

For DNS over TLS queries, use the `dns.dot` tier's `dns.DotTransport`
or `dns.exchange_dot` with a caller-provided trust store. These are
client APIs, not a TLS listener or a TLS mode for `dns.Conn`.

### Resolver and transports API map

docs/plans/2026-12-30-capability-tiers-and-transports.md: the Blood
extras of the resolver core, the cache, SRV discovery and the encrypted
transports. miekg has none of these (its callers drive a Client).

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| (none)                         | `dns.QueryTransport` (service),       |
|                                | `dns.TransportError`,                 |
|                                | `TransportError.to_string`            |
| (none)                         | `dns.Upstream`, `Upstream.protocol`,  |
|                                | `dns.DohMethod`, `dns.Config`,        |
|                                | `Config.default`, `with_udp`,         |
|                                | `with_tcp`, `with_dot`, `with_doh`,   |
|                                | `Config.from_client_config`,          |
|                                | `Config.from_system`                  |
| (none)                         | `dns.exchange_upstreams`,             |
| (none)                         | `dns.response_matches`,               |
|                                | `resolve_with_transport`,             |
|                                | `resolve_cached`,                     |
|                                | `lookup_a_with_transport`,            |
|                                | `lookup_aaaa_with_transport`,         |
|                                | `lookup_txt_with_transport`,          |
|                                | `lookup_mx_with_transport`,           |
|                                | `resolve_many_with_transport`         |
| (none)                         | `dns.Cache`, `Cache.new`, `len`,      |
|                                | `clear`, `get`, `put`, `invalidate`,  |
|                                | `evict_expired`, `dns.CacheConfig`,   |
|                                | `CacheConfig.default`,                |
|                                | `dns.CacheKey`, `CacheKey.new`,       |
|                                | `compute_cache_ttl`                   |
| (none)                         | `dns.SrvTarget`, `srv_query_name`,    |
|                                | `extract_srv_targets`,                |
|                                | `sort_srv_by_priority`,               |
|                                | `select_srv_order`,                   |
|                                | `lookup_srv_with_transport`           |
| (none)                         | `dns.SystemTransport`,                |
|                                | `exchange_system`,                    |
|                                | `exchange_plain` (dns.net)            |
| (none)                         | `dns.exchange_dot`,                   |
|                                | `DotTransport`,                       |
|                                | `exchange_dot_upstreams` (dns.dot)    |
| (none)                         | `dns.exchange_doh`,                   |
|                                | `DohTransport`,                       |
|                                | `exchange_doh_upstreams`,             |
|                                | `doh_get_url`,                        |
|                                | `doh_decode_dns_param`,               |
|                                | `DOH_MEDIA_TYPE`,                     |
|                                | `DOH_MAX_RESPONSE_BYTES` (dns.doh)    |
| (none)                         | `dns.unpack_into`,                    |
|                                | `dns.checked16`, `RR.tsig`,           |
|                                | `dns.zero_tsig`, `dns.now_seconds`,   |
|                                | `dns.tsig_generate_packed`,           |
|                                | `dns.tsig_sign_body`,                 |
|                                | `dns.client_compress`                 |
| (none)                         | `dns.serial_cmp`,                     |
|                                | `dns.clamp_ttl_rfc2181`,              |
|                                | `dns.normalize_rrset_ttls`,           |
|                                | `dns.idna_to_ascii`,                  |
|                                | `dns.idna_to_unicode`,                |
|                                | `dns.Msg.truncate_rrset`              |
| (none)                         | `dns.format_zone`,                    |
|                                | `dns.parse_zone_records`,             |
|                                | `dns.RR.soa_serial`,                  |
|                                | `dns.Msg.to_rfc8427_json`,            |
|                                | `dns.msg_from_rfc8427_json`,          |
|                                | `dns.DsoMsg`, `dns.pack_dso`,         |
|                                | `dns.unpack_dso`                      |
| (none)                         | `dns.compute_zonemd`,                 |
|                                | `dns.verify_zonemd`,                  |
|                                | `dns.TrustAnchorStore`,               |
|                                | `dns.Rfc5011Tracker`,                 |
|                                | `dns.sign_zone`,                      |
|                                | `dns.sign_zone_with`,                 |
|                                | `dns.sign_zone_with_ksk_key`,         |
|                                | `dns.sign_zone_ecdsa`,                |
|                                | `dns.validate_zone_response`,         |
|                                | `dns.validate_chain_with_transport`   |
| (none)                         | `dns.SigningKey` (`wipe`,             |
|                                | `algorithm`, `public_key`,            |
|                                | `sign_message`, `sign_rrset`,         |
|                                | `sig0_sign`),                         |
|                                | `dns.EcdsaSigningKey`,                |
|                                | `dns.ecdsa_sign_message`,             |
|                                | `dns.sign_rrset_ecdsa`,               |
|                                | `dns.sig0_sign_ecdsa`,                |
|                                | `dns.RsaSigningKey`,                  |
|                                | `dns.rsa_pkcs1v15_sign`,              |
|                                | `dns.sign_rrset_rsa`                  |
| (none)                         | `dns.AuthoritativeZone`,              |
|                                | `dns.apply_ixfr_response`,            |
|                                | `dns.AuthoritativeZone.apply_signed_update`, |
|                                | `dns.evaluate_incoming_notify`,       |
|                                | `dns.CatalogZone`                     |
| (none)                         | `dns.RfcCache` (`len`,                |
|                                | `evict_expired`), `dns.Recursor`,     |
|                                | `dns.OpportunisticProbeTable` (`new`, |
|                                | `with_key`),                          |
|                                | `dns.NameserverTransport`,            |
|                                | `dns.SystemNameserverTransport`,      |
|                                | `dns.answer_special_or_local_zone`    |
| (none)                         | `dns.DotClientConn`,                  |
|                                | `dns.DotPrivacyProfile`,              |
|                                | `dns.exchange_dot_with_profile`       |
| (none)                         | `dns.expand_doh_uri_template`,        |
|                                | `dns.handle_doh_http_request`,        |
|                                | `dns.HpkeContext` (`wipe`),           |
|                                | `dns.OdohClientQueryContext` (`wipe`),|
|                                | `dns.OdohKeyConfig`,                  |
|                                | `dns.exchange_odoh`,                  |
|                                | `dns.OdohTransport`,                  |
|                                | `dns.handle_odoh_target_http`         |
| (none)                         | `dns.pack_doq_stream_msg`,            |
|                                | `dns.unpack_doq_stream_msg`,          |
|                                | `dns.DoqQuicStream`,                  |
|                                | `dns.DoqServerStreamOpts`,            |
|                                | `dns.exchange_doq`,                   |
|                                | `dns.DoqStreamTransport`,             |
|                                | `dns.serve_doq_bi_stream`,            |
|                                | `dns.pack_doc_fetch_query`,           |
|                                | `dns.pack_doc_response`,              |
|                                | `dns.exchange_doc_udp`,               |
|                                | `dns.DocUdpTransport`,                |
|                                | `dns.serve_doc_udp_once`,             |
|                                | `dns.encode_dnr_v6_option_data`,      |
|                                | `dns.decode_dnr_v6_option_data`,      |
|                                | `dns.dnssd_service_type_name`         |

### Server API map

docs/PLAN.md item 7, miekg server names and their Blood names:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `Header`                       | `dns.Header`                          |
| `Header.Id`, `Bits`,           | `id`, `bits`, `qdcount`, `ancount`,   |
| `Qdcount`, `Ancount`,          | `nscount`, `arcount`                  |
| `Nscount`, `Arcount`           |                                       |
| `MsgAcceptFunc`                | `fn(dns.Header) -> MsgAcceptAction`   |
| `DefaultMsgAcceptFunc`         | `dns.default_msg_accept`              |
| `MsgAcceptAction`, `MsgAccept` | `dns.MsgAcceptAction`, `.Accept`      |
| `MsgReject`, `MsgIgnore`       | `.Reject`, `.Ignore`                  |
| `MsgRejectNotImplemented`      | `.RejectNotImplemented`               |
| `Server.MsgAcceptFunc`         | `Server.accept`, and `accept` on      |
|                                | `serve_udp_once` and `serve_tcp_once` |
| `ServeMux`, `NewServeMux()`    | `dns.ServeMux<H>`, `ServeMux.new()`   |
| `ServeMux.Handle`              | `mux.handle(pattern, h)`              |
| `ServeMux.HandleFunc`          | `mux.handle_func(pattern, f)`         |
| `ServeMux.HandleRemove`        | `mux.handle_remove(pattern)`          |
| `ServeMux.ServeDNS`            | `mux.serve(request, dispatch)`,       |
|                                | `mux.serve_func(request)`             |
| `Handler`, `HandlerFunc`       | any `H` with a dispatch closure,      |
|                                | `dns.HandlerFunc { f }`               |
| `HandlerFunc.ServeDNS`         | calling its `f`                       |
| `DefaultServeMux`, `Handle`,   | not ported: no package-level mutable  |
| `HandleFunc`, `HandleRemove`   | state; make a `ServeMux` and pass it  |
| `Handler.ServeDNS(w, r)`       | `handler(mut w, request)` on          |
|                                | `respond_udp_once`,                   |
|                                | `respond_tcp_once`                    |
| `HandleFailed`                 | `w.write_msg` of                      |
|                                | `dns.Msg.reply(r,dns.SERVFAIL)`       |
| `ResponseWriter`               | `dns.ResponseWriter`                  |
| `ResponseWriter.WriteMsg`,     | `w.write_msg(m)`, `w.write(octets)`   |
| `Write`                        |                                       |
| `ResponseWriter.LocalAddr`,    | `w.local_addr()`, `w.remote_addr()`   |
| `RemoteAddr`                   |                                       |
| `ResponseWriter.Close`,        | `w.close()`, `w.hijack()`, then       |
| `Hijack`                       | `Served.closed`, `Served.hijacked`    |
| `ResponseWriter.TsigStatus`    | `w.tsig_status()`                     |
| `ResponseWriter.TsigTimersOnly` | automatic after the first message    |
| `Server`                       | `dns.Server`                          |
| `ListenAndServe`,              | `s.listen(addr)` and `serve`, or      |
| `Server.ListenAndServe`        | `s.listen_and_serve(addr, ctl, h)`    |
| `Server.Addr`, `Handler`       | the `listen` argument, the `serve`    |
|                                | handler                               |
| `ActivateAndServe`,            | `s.serve(fd, ctl, handler)`           |
| `Server.ActivateAndServe`      |                                       |
| `Server.Shutdown`,             | `ctl.shutdown(timeout_ms)`            |
| `ShutdownContext`              |                                       |
| `Server.NotifyStartedFunc`     | `ctl.wait_started()`                  |
| `Server.Net`, `UDPSize`        | `transport`, `family`, `udp_size`     |
| `Server.ReadTimeout`,          | `read_timeout_ms`, `write_timeout_ms` |
| `WriteTimeout`                 |                                       |
| `Server.IdleTimeout`           | `idle_timeout_ms`                     |
| `Server.MaxTCPQueries`         | `max_tcp_queries`                     |
| `Server.ReusePort`,            | `reuse_port`, `reuse_addr` (TCP only) |
| `ReuseAddr`                    |                                       |
| (none)                         | `max_tcp_conns`, `max_queued`,        |
|                                | `answer_timeout_ms`                   |
| a goroutine per request        | `workers` tasks (`dns.WORKERS`)       |
| `ResponseWriter.Write` (AXFR)  | `w.write` streams over TCP serve      |
| (none)                         | `stop_on_handler_failure`,            |
|                                | `ctl.handler_failures()`,             |
|                                | `ctl.last_handler_failure()`          |
| `Server.Listener`,             | the `fd` given to `serve`             |
| `PacketConn`                   |                                       |
| `Server.TsigSecret`,           | the `dns.TsigProvider` in scope       |
| `TsigProvider`                 |                                       |
| `DecorateReader`,              | not ported: the serve loop owns its   |
| `DecorateWriter`,              | sockets and reads; wrap the handler   |
| `Server.DecorateReader`,       | instead                               |
| `DecorateWriter`               |                                       |
| `Reader.*`, `Writer.*`,        | not ported, as the decorators they    |
| `PacketConnReader.*`           | serve                                 |
| `SessionUDP.*`,                | not ported: UDP sessions are internal |
| `ReadFromSessionUDP`,          | to `serve` (`w.local_addr()` gives    |
| `WriteToSessionUDP`            | the address)                          |
| `Server.TLSConfig`,            | `dns.serve_dot_connection`,            |
| `ListenAndServeTLS`            | `dns.accept_dot_connection` (dns.dot;  |
|                                | Blood extras): caller supplies the     |
|                                | `tls.Server` context and listener; no  |
|                                | TLS field on `dns.Server` or accept    |
|                                | loop                                   |
| (none)                         | `dns.serve_dot_xfr_connection`         |
|                                | (dns.dot; Blood extra): one caller     |
|                                | peer-IP-ACL-authorized accepted fd,    |
|                                | AXFR/IXFR, verified TSIG required,     |
|                                | RFC 5936 request shape rejected with   |
|                                | `TransportError.Protocol` after TSIG   |
|                                | checks and before the handler,         |
|                                | caller-owned TLS/TSIG policy and       |
|                                | handler; no accept loop or default     |
|                                | transfer path                          |
| `ConnectionStater.*`           | not ported: the DoT metadata variant  |
|                                | exposes only the negotiated ALPN      |
|                                | (`dns.DotConnectionMeta`), not full   |
|                                | connection state                       |

### Transfer and UPDATE API map

docs/PLAN.md item 8, miekg names and their Blood names:

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `Msg.SetUpdate(z)`             | `msg.set_update(zone)` (ID kept)      |
| `Msg.NameUsed`, `NameNotUsed`  | `msg.name_used`, `name_not_used`      |
| `Msg.Used`                     | `msg.used(rrs)`                       |
| `Msg.RRsetUsed`,               | `msg.rrset_used`, `rrset_not_used`    |
| `RRsetNotUsed`                 |                                       |
| `Msg.Insert`, `Remove`         | `msg.insert(rrs)`, `remove(rrs)`      |
| `Msg.RemoveRRset`,             | `msg.remove_rrset`, `remove_name`     |
| `RemoveName`                   |                                       |
| `Msg.SetAxfr`, `SetIxfr`       | `msg.set_axfr`, `set_ixfr` (ID kept)  |
| `Transfer`                     | `dns.Transfer` (timeouts, bounds)     |
| `Transfer.DialTimeout`,        | `dial_timeout_ms`, `read_timeout_ms`, |
| `ReadTimeout`, `WriteTimeout`  | `write_timeout_ms`                    |
| `Transfer.TsigSecret`,         | the `dns.TsigProvider` in scope       |
| `TsigProvider`                 |                                       |
| `Transfer.In(q, a)`            | `t.in_addr(q, addr)`, `in_conn`       |
| `Transfer.ReadMsg`, `WriteMsg` | `conn.read_stream_msg`, `write_msg`   |
| `Envelope`, `Envelope.RR`      | `dns.Envelope`, from `next()`, `rr`   |
| `Envelope.Error`               | `dns.TransferFailure`                 |
| `ErrSoa`, `errXFR`             | `dns.TransferError.Soa`, `.Rcode`     |
| (none)                         | `dns.TransferState` (dns.net): the    |
|                                | shared transfer state (`check`,       |
|                                | `new`, `begin`, `read_deadline`,      |
|                                | `write_deadline`, `fail_read`,        |
|                                | `accept_wire`, `is_done`, `messages`) |
| (none)                         | `dns.transfer_dot`, `dns.DotTransferIn` |
|                                | (dns.dot): `next`, `is_done`,         |
|                                | `messages`, `close`, `close_quiet`    |
| `Transfer.Out(w, q, ch)`       | `t.out(mut w, q, ch)`, `out_all`      |
| `Msg.SetNotify(z)`             | `msg.set_notify(zone)` (ID kept)      |
| `Client.Exchange` of a NOTIFY  | `c.notify(addr, zone, soa, key)`      |
| the same, ID given             | `c.notify_id(addr, id, zone, ...)`    |
| `Msg.SetReply`, AA, for a NOTIFY | `dns.notify_reply(request)`         |

### Utility API map

docs/PLAN.md item 9, miekg's name and record helpers and dnsutil's. An unnamed
type or class is `TYPEn` or `CLASSn`, the fallback of miekg's
`Type.String` and `Class.String` (its `TypeToString` map gives ""); an
unnamed rcode or opcode is `RCODEn` or `OPCODEn`, where miekg gives "".

| miekg                          | Blood                                 |
| ------------------------------ | ------------------------------------- |
| `Split`                        | `dns.split(s)`                        |
| `NextLabel`, `PrevLabel`       | `dns.next_label`, `prev_label`        |
| `SplitDomainName`              | `dns.split_domain_name(s)`            |
| `CountLabel`, `IsDomainName`   | `dns.count_label`, `is_domain_name`   |
| `CompareDomainName`            | `dns.compare_domain_name(a, b)`       |
| `IsSubDomain`                  | `dns.is_sub_domain(parent, child)`    |
| `IsFqdn`, `Fqdn`               | `dns.is_fqdn`, `fqdn`                 |
| `CanonicalName`                | `dns.canonical_name(s)`               |
| `ReverseAddr`                  | `dns.reverse_addr(ip)` (`IpAddr`)     |
| `IsDuplicate`                  | `dns.is_duplicate(r1, r2)`            |
| `Dedup(rrs, m)`                | `dns.dedup(rrs)` (new records)        |
| `Id`                           | `dns.id()` (fails, never panics)      |
| `dnsutil.AddOrigin`            | `dns.add_origin(s, origin)`           |
| `dnsutil.TrimDomainName`       | `dns.trim_domain_name(s, origin)`     |
| `Type`, `Class`                | `u16`                                 |
| `TypeToString`, `Type.String`  | `dns.type_to_string` (`TYPEn`)        |
| `StringToType`                 | `dns.string_to_type(s)`               |
| `ClassToString`,               | `dns.class_to_string` (`CLASSn`)      |
| `Class.String`                 |                                       |
| `StringToClass`                | `dns.string_to_class(s)`              |
| `RcodeToString`                | `dns.rcode_to_string` (`RCODEn`)      |
| `OpcodeToString`               | `dns.opcode_to_string` (`OPCODEn`)    |
| `StringToRcode`                | `dns.string_to_rcode(s)`              |
| `StringToOpcode`               | `dns.string_to_opcode(s)`             |
| `Name`, `Name.String`          | `str`                                 |
| `Copy(rr)`, `Msg.Copy`,        | `.clone()`                            |
| `Msg.CopyTo`                   |                                       |
| `Version`                      | `version` in `pkg/dns/package.blood`  |
| `Field`, `NumField`            | not applicable: Go reflection over    |
|                                | record structs; match on `rr.data`    |
| `Fuzz`, `FuzzNewRR`            | not applicable: go-fuzz entry points; |
|                                | see fuzz_tests.blood and              |
|                                | `TestWireFuzz`                        |
