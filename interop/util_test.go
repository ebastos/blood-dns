package interop

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/miekg/dns/dnsutil"
)

// runUtil feeds util-mode lines to the oracle and returns its output
// rows, one per input line.
func runUtil(t *testing.T, lines []string) []string {
	t.Helper()
	cmd := oracle(t, "util")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("util: %.2000s: %v", out, err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(lines) {
		t.Fatalf("want %d rows got %d; oracle output:\n%.2000s", len(lines), len(got), out)
	}
	return got
}

// safe runs f, giving "panic" where miekg panics.
func safe(f func() string) (s string) {
	defer func() {
		if recover() != nil {
			s = "panic"
		}
	}()
	return f()
}

// randName builds a name from an alphabet heavy in dots, case, escapes
// and the characters the helpers treat specially.
func randName(r *rand.Rand) string {
	parts := []string{"a", "A", "b", "B", "x", "X", "-", "0", "9", "@", "*", ".", ".", ".", `\`, `\.`, `\\`, `\065`, `\000`, `\999`, "www", "Miek", "nl"}
	var b strings.Builder
	for n := r.Intn(12); n > 0; n-- {
		b.WriteString(parts[r.Intn(len(parts))])
	}
	return b.String()
}

// randCase upper- or lowercases each letter at random.
func randCase(r *rand.Rand, s string) string {
	b := []byte(s)
	for i, c := range b {
		if r.Intn(2) == 0 {
			if c >= 'a' && c <= 'z' {
				b[i] = c - 32
			} else if c >= 'A' && c <= 'Z' {
				b[i] = c + 32
			}
		}
	}
	return string(b)
}

// Split, NextLabel, PrevLabel, dnsutil's AddOrigin and TrimDomainName,
// CanonicalName and the names-mode helpers over random names. The only
// bucket: TrimDomainName panics on an origin of "" (index out of range
// [len] on its label list);
// Blood returns the name unchanged there.
func TestUtilNames(t *testing.T) {
	r := rand.New(rand.NewSource(9))
	fixed := []string{"", ".", "..", "@", "miek.nl", "miek.nl.", "www.Miek.NL.", `a\.b.`, `\\.`, `x\`, `\`, "a..b", ".a", "nl."}
	var lines, want []string
	panics := 0
	for i := 0; i < 6000; i++ {
		var a, b string
		switch i % 4 {
		case 0:
			a, b = randName(r), randName(r)
		case 1:
			a, b = fixed[r.Intn(len(fixed))], randName(r)
		case 2:
			a = randName(r)
			labels := dns.Split(a)
			b = fixed[r.Intn(len(fixed))]
			if len(labels) > 0 {
				b = a[labels[r.Intn(len(labels))]:]
			}
			b = randCase(r, b)
		default:
			a, b = randName(r)+"."+fixed[r.Intn(len(fixed))], fixed[r.Intn(len(fixed))]
		}
		k := r.Intn(len(a) + 3)
		var starts []string
		for _, s := range dns.Split(a) {
			starts = append(starts, strconv.Itoa(s))
		}
		next, end := dns.NextLabel(a, k)
		prev, start := dns.PrevLabel(a, k)
		valid := "-"
		if n, ok := dns.IsDomainName(a); ok {
			valid = strconv.Itoa(n)
		}
		trim := safe(func() string { return dnsutil.TrimDomainName(a, b) })
		if trim == "panic" {
			// The bucket: an empty origin, which Fqdn makes "."; no
			// labels match (m is 0), so miekg indexes slabels at
			// len(slabels): index out of range [len]. Blood keeps
			// the name. A panic anywhere else fails the test.
			if b != "" {
				t.Fatalf("TrimDomainName(%q, %q) panicked outside the bucket", a, b)
			}
			panics++
			trim = a
		}
		row := []string{
			strings.Join(starts, ","), fmt.Sprintf("%d %t", next, end), fmt.Sprintf("%d %t", prev, start),
			dnsutil.AddOrigin(a, b), trim, dns.CanonicalName(a),
			strconv.FormatBool(dns.IsFqdn(a)), dns.Fqdn(a), strings.Join(dns.SplitDomainName(a), "|"),
			strconv.Itoa(dns.CountLabel(a)), strconv.Itoa(dns.CompareDomainName(a, b)), strconv.FormatBool(dns.IsSubDomain(a, b)), valid,
		}
		lines = append(lines, fmt.Sprintf("n\t%x\t%x\t%d", a, b, k))
		want = append(want, strings.Join(row, "\t"))
	}
	got := runUtil(t, lines)
	bad := 0
	for i := range want {
		if got[i] != want[i] {
			if bad++; bad <= 20 {
				t.Errorf("%s\n want %q\n  got %q", lines[i], want[i], got[i])
			}
		}
	}
	t.Logf("%d cases, %d TrimDomainName panics bucketed", len(lines), panics)
}

// templates for random records; {...} spans get random case.
var utilTemplates = []string{
	"{a.Example.} 300 IN A 192.0.2.1",
	"{a.Example.} 300 IN A 192.0.2.2",
	"{a.Example.} 300 CH A 192.0.2.1",
	"{b.example.} 300 IN A 192.0.2.1",
	"{a.Example.} 300 IN AAAA 2001:db8::1",
	"{a.Example.} 300 IN NS {ns1.Example.}",
	"{a.Example.} 300 IN CNAME {Target.example.}",
	"{a.Example.} 300 IN DNAME {Target.example.}",
	"{a.Example.} 300 IN PTR {Host.example.}",
	"{a.Example.} 300 IN MX 10 {Mail.example.}",
	"{a.Example.} 300 IN MX 20 {Mail.example.}",
	"{a.Example.} 300 IN SOA {ns.Example.} {Host.example.} 1 2 3 4 5",
	`{a.Example.} 300 IN TXT "{Hello World}"`,
	`{a.Example.} 300 IN HINFO "{Intel}" "{Linux}"`,
	`{a.Example.} 300 IN CAA 0 issue "{Letsencrypt.org}"`,
	"{a.Example.} 300 IN SRV 1 2 3 {Srv.example.}",
	"{a.Example.} 300 IN RP {Mbox.example.} {Txt.example.}",
	"{a.Example.} 300 IN AFSDB 1 {Afs.example.}",
	`{a.Example.} 300 IN NAPTR 100 10 "{U}" "{E2U+sip}" "{!^.*$!sip:Info@example!}" {Repl.example.}`,
	`{a.Example.} 300 IN NAPTR 100 10 "U" "E2U+sip" "!^.*$!sip:info@example!" {Repl.example.}`,
	"{a.Example.} 300 IN KX 1 {Kx.example.}",
	"{a.Example.} 300 IN PX 1 {Map822.example.} {Mapx400.example.}",
	"{a.Example.} 300 IN RT 1 {Rt.example.}",
	"{a.Example.} 300 IN LP 1 {Lp.example.}",
	"{a.Example.} 300 IN TALINK {Prev.example.} {Next.example.}",
	"{a.Example.} 300 IN MINFO {Rmail.example.} {Email.example.}",
	"{a.Example.} 300 IN MB {Mb.example.}",
	"{a.Example.} 300 IN MG {Mg.example.}",
	"{a.Example.} 300 IN MD {Md.example.}",
	"{a.Example.} 300 IN MF {Mf.example.}",
	"{a.Example.} 300 IN MR {Mr.example.}",
	"{a.Example.} 300 IN NSAP-PTR {Nsap.example.}",
	"{a.Example.} 300 IN NSEC {Next.example.} A NS RRSIG",
	"{a.Example.} 300 IN RRSIG A 8 2 300 20300101000000 20200101000000 12345 {Signer.example.} AAAA",
	"{a.Example.} 300 IN DS 12345 8 2 0123456789ABCDEF",
	"{a.Example.} 300 IN DNSKEY 257 3 8 AwEAAQ==",
	"{a.Example.} 300 IN SSHFP 1 1 0123456789ABCDEF",
	"{a.Example.} 300 IN TLSA 3 1 1 0123456789ABCDEF",
	`{a.Example.} 300 IN URI 10 1 "{http://Example/}"`,
	"{a.Example.} 300 IN HIP 2 200100107B1A74DF365639CC39F1D578 AwEAAQ== {Rvs1.example.} {Rvs2.example.}",
	"{a.Example.} 300 IN IPSECKEY 10 3 2 {Gw.example.} AwEAAQ==",
	"{a.Example.} 300 IN IPSECKEY 10 1 2 192.0.2.1 AwEAAQ==",
	"{a.Example.} 300 IN AMTRELAY 10 0 3 {Relay.example.}",
	"{a.Example.} 300 IN APL 1:192.0.2.0/24 !2:2001:db8::/32",
	"{a.Example.} 300 IN SVCB 1 {Svc.example.} alpn=h2,h3 port=443",
	"{a.Example.} 300 IN SVCB 1 {Svc.example.} port=443 alpn=h2,h3",
	"{a.Example.} 300 IN HTTPS 1 {Svc.example.} alpn=h2 ipv4hint=192.0.2.1",
	"{a.Example.} 300 IN HTTPS 1 {Svc.example.} ipv4hint=192.0.2.1 alpn=h2",
	"{a.Example.} 300 IN EUI48 00-00-5e-00-53-2a",
	"{a.Example.} 300 IN TYPE65280 \\# 3 ABCDEF",
	"{a.Example.} 300 IN CSYNC 1 3 A NS",
	"{a.Example.} 300 IN ZONEMD 1 1 1 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
	"{a\\.b.Example.} 300 IN A 192.0.2.1",
	"{A\\.B.example.} 300 IN A 192.0.2.1",
	"{a\\\\B.example.} 300 IN A 192.0.2.1",
	"{a\\\\\\.B.example.} 300 IN A 192.0.2.1",
	"{a\\065.Example.} 300 IN A 192.0.2.1",
}

func utilRR(t *testing.T, r *rand.Rand, tmpl string) dns.RR {
	var b strings.Builder
	for {
		i := strings.IndexByte(tmpl, '{')
		if i < 0 {
			b.WriteString(tmpl)
			break
		}
		j := strings.IndexByte(tmpl, '}')
		b.WriteString(tmpl[:i])
		b.WriteString(randCase(r, tmpl[i+1:j]))
		tmpl = tmpl[j+1:]
	}
	rr, err := dns.NewRR(b.String())
	if err != nil {
		t.Fatalf("%s: %v", b.String(), err)
	}
	rr.Header().Ttl = uint32(r.Intn(4) * 100)
	return rr
}

// The extra records text can't build: TSIG and TKEY with algorithm
// case, and an A, AAAA and TXT with empty RDATA.
func utilExtra(r *rand.Rand) dns.RR {
	hdr := func(t uint16, class uint16) dns.RR_Header {
		return dns.RR_Header{Name: randCase(r, "a.example."), Rrtype: t, Class: class, Ttl: uint32(r.Intn(4) * 100)}
	}
	switch r.Intn(6) {
	case 0, 1:
		return &dns.TSIG{Hdr: hdr(dns.TypeTSIG, dns.ClassANY), Algorithm: randCase(r, "hmac-sha256."), TimeSigned: 1, Fudge: 300}
	case 2:
		return &dns.TKEY{Hdr: hdr(dns.TypeTKEY, dns.ClassANY), Algorithm: randCase(r, "gss-tsig."), Mode: 3}
	case 3:
		return &dns.A{Hdr: hdr(dns.TypeA, dns.ClassINET)}
	case 4:
		return &dns.AAAA{Hdr: hdr(dns.TypeAAAA, dns.ClassINET)}
	default:
		return &dns.TXT{Hdr: hdr(dns.TypeTXT, dns.ClassINET)}
	}
}

// IsDuplicate on each pair of answer and additional records, and Dedup over random record sets with
// case and TTL variation. Both sides read the same wire.
func TestUtilDuplicates(t *testing.T) {
	r := rand.New(rand.NewSource(99))
	var lines, want []string
	dups, dropped := 0, 0
	for i := 0; i < 1500; i++ {
		// A small window of templates, so duplicates are common.
		base := r.Intn(len(utilTemplates))
		m := new(dns.Msg)
		m.Compress = r.Intn(2) == 0
		for n := 1 + r.Intn(7); n > 0; n-- {
			if r.Intn(8) == 0 {
				m.Answer = append(m.Answer, utilExtra(r))
				continue
			}
			if r.Intn(10) == 0 {
				// OPT goes in the additional section with the root
				// owner: Blood's unpack rejects it elsewhere.
				m.Extra = []dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232, Ttl: uint32(r.Intn(4) * 100)}}}
				continue
			}
			k := (base + r.Intn(3)) % len(utilTemplates)
			m.Answer = append(m.Answer, utilRR(t, r, utilTemplates[k]))
		}
		wire, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		u := new(dns.Msg)
		if err := u.Unpack(wire); err != nil {
			t.Fatal(err)
		}
		var bits strings.Builder
		rrs := append(u.Answer, u.Extra...)
		for a := range rrs {
			for b := a + 1; b < len(rrs); b++ {
				if dns.IsDuplicate(rrs[a], rrs[b]) {
					bits.WriteByte('1')
				} else {
					bits.WriteByte('0')
				}
			}
		}
		dups += strings.Count(bits.String(), "1")
		var kept []string
		for _, rr := range dns.Dedup(rrs, nil) {
			kept = append(kept, rr.String())
		}
		lines = append(lines, "r\t"+hex.EncodeToString(wire))
		dropped += len(rrs) - len(kept)
		want = append(want, bits.String()+"\t"+strings.ReplaceAll(strings.Join(kept, "|"), "\n", `\n`))
	}
	got := runUtil(t, lines)
	bad := 0
	for i := range want {
		if got[i] != want[i] {
			if bad++; bad <= 20 {
				t.Errorf("case %d\n want %q\n  got %q", i, want[i], got[i])
			}
		}
	}
	t.Logf("%d sets, %d duplicate pairs, %d records deduplicated", len(lines), dups, dropped)
}

// The code maps: TypeToString, ClassToString, RcodeToString and
// OpcodeToString over every code, and the StringTo maps over every
// name plus random strings. Bucket: an unnamed opcode or rcode, ""
// in miekg, is "OPCODEn" or "RCODEn" in Blood (documented in
// wire/codes.blood); and Blood's to_string falls back to TYPEn and
// CLASSn, as miekg's Type.String and Class.String do.
func TestUtilCodes(t *testing.T) {
	var lines, want []string
	add := func(line, w string) { lines = append(lines, line); want = append(want, w) }
	for c := 0; c <= 0xffff; c++ {
		add(fmt.Sprintf("c\ttype\t%d", c), dns.Type(c).String())
		add(fmt.Sprintf("c\tclass\t%d", c), dns.Class(c).String())
	}
	for c := 0; c <= 0xfff; c++ {
		s, ok := dns.RcodeToString[c]
		if !ok {
			s = "RCODE" + strconv.Itoa(c)
		}
		add(fmt.Sprintf("c\trcode\t%d", c), s)
	}
	for c := 0; c <= 0xf; c++ {
		s, ok := dns.OpcodeToString[c]
		if !ok {
			s = "OPCODE" + strconv.Itoa(c)
		}
		add(fmt.Sprintf("c\topcode\t%d", c), s)
	}
	r := rand.New(rand.NewSource(7))
	maps := map[string]map[string]int{"type": {}, "class": {}, "rcode": dns.StringToRcode, "opcode": dns.StringToOpcode}
	for k, v := range dns.StringToType {
		maps["type"][k] = int(v)
	}
	for k, v := range dns.StringToClass {
		maps["class"][k] = int(v)
	}
	for _, kind := range []string{"type", "class", "rcode", "opcode"} {
		m := maps[kind]
		var names []string
		for k := range m {
			names = append(names, k, strings.ToLower(k), k+"x", "x"+k)
		}
		for i := 0; i < 300; i++ {
			names = append(names, randCase(r, randName(r)))
		}
		names = append(names, "", "TYPE1", "CLASS1", "RCODE1", "OPCODE1")
		for _, n := range names {
			w := "-"
			if v, ok := m[n]; ok {
				w = strconv.Itoa(v)
			}
			add(fmt.Sprintf("s\t%s\t%x", kind, n), w)
		}
	}
	got := runUtil(t, lines)
	bad := 0
	for i := range want {
		if got[i] != want[i] {
			if bad++; bad <= 30 {
				t.Errorf("%s\n want %q\n  got %q", lines[i], want[i], got[i])
			}
		}
	}
}

// UnpackDomainName on valid names, pointers, truncation, loops, reserved
// tags, length boundaries and extreme offsets. The only divergence is the
// forward pointer: miekg follows it, Blood rejects it as BadPointer.
func TestUnpackDomainName(t *testing.T) {
	label := func(bs ...byte) []byte { return append([]byte{byte(len(bs))}, bs...) }
	l63 := bytes.Repeat([]byte{'a'}, 63)
	long := func(last int) []byte {
		var b []byte
		for i := 0; i < 3; i++ {
			b = append(b, label(l63...)...)
		}
		return append(append(b, label(l63[:last]...)...), 0)
	}
	type nameCase struct {
		packet  []byte
		off     int
		blood   string
		forward bool
	}
	maxInt := int(^uint(0) >> 1)
	cases := []nameCase{
		{packet: []byte{0}, off: 0},
		{packet: []byte{0xaa, 0, 0xbb}, off: 1},
		{packet: []byte{0xaa, 0xbb, 1, 'a', 0, 0xcc}, off: 2},
		{packet: []byte{1, 'a', 0, 0xde, 0xad}, off: 0},
		{packet: []byte{5, 46, 32, 0, 255, 65, 0, 0xde, 0xad}, off: 0},
		{packet: []byte{1, 'x', 0, 1, 'a', 0xc0, 0, 0xde, 0xad}, off: 3},
		{packet: []byte{1, 'x', 0, 1, 'a', 0xc0, 0, 0xc0, 3, 0xde}, off: 7},
		{packet: []byte{0, 0xc0, 0}, off: 1},
		{packet: long(61), off: 0},
		{packet: []byte{}, off: 0, blood: "err\tShortPacket"},
		{packet: []byte{3, 'a'}, off: 0, blood: "err\tShortPacket"},
		{packet: []byte{1, 'a', 0xc0}, off: 0, blood: "err\tShortPacket"},
		{packet: []byte{0xc0}, off: 0, blood: "err\tShortPacket"},
		{packet: []byte{0}, off: 1, blood: "err\tShortPacket"},
		{packet: []byte{0}, off: 2, blood: "err\tShortPacket"},
		{packet: []byte{0}, off: maxInt, blood: "err\tShortPacket"},
		{packet: []byte{0xc0, 0}, off: 0, blood: "err\tBadPointer"},
		{packet: []byte{0xc0, 2, 0}, off: 0, forward: true},
		{packet: []byte{1, 'a', 0xc0, 4, 0}, off: 0, forward: true},
		{packet: []byte{0x40, 0}, off: 0, blood: "err\tInvalidName"},
		{packet: []byte{0x80, 0}, off: 0, blood: "err\tInvalidName"},
		{packet: long(62), off: 0, blood: "err\tInvalidName"},
	}
	var lines, want []string
	for i, c := range cases {
		lines = append(lines, fmt.Sprintf("u\t%x\t%d", c.packet, c.off))
		name, next, err := dns.UnpackDomainName(c.packet, c.off)
		switch {
		case c.forward:
			if err != nil {
				t.Fatalf("case %d: miekg rejected forward pointer: %v", i, err)
			}
			if next < 2 || c.packet[next-2]&0xc0 != 0xc0 {
				t.Fatalf("case %d: miekg did not stop after a pointer: %q at %d", i, name, next)
			}
			target := int(c.packet[next-2]&0x3f)<<8 | int(c.packet[next-1])
			if target < next-2 {
				t.Fatalf("case %d: pointer target %d is not forward of %d", i, target, next-2)
			}
			want = append(want, "err\tBadPointer")
		case c.blood != "":
			if err == nil {
				t.Fatalf("case %d: miekg accepted %q at %d, want error", i, name, next)
			}
			want = append(want, c.blood)
		default:
			if err != nil {
				t.Fatalf("case %d: miekg error %v", i, err)
			}
			want = append(want, fmt.Sprintf("ok\t%s\t%d", name, next))
		}
	}
	got := runUtil(t, lines)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s\n want %q\n  got %q", lines[i], want[i], got[i])
		}
	}
}
