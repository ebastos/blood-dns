package interop

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/miekg/dns"
)

// newRRCorpus is miekg's text for random records of the types Blood parses
// in presentation format, and RFC 3597 records of unassigned types.
// Cases 11 and 12 are the RFC 3597 ones.
func newRRCorpus(r *rand.Rand, n int) []string {
	randBytes := func(n int, alphabet string) []byte {
		b := make([]byte, n)
		for i := range b {
			if alphabet == "" {
				b[i] = byte(r.Intn(256))
			} else {
				b[i] = alphabet[r.Intn(len(alphabet))]
			}
		}
		return b
	}
	pool := []string{".", "example.org.", "WWW.Example.org.", "x\\.y.example.org.", "_sip._tcp.example.org.", "*.example.org."}
	name := func() string {
		if r.Intn(3) > 0 {
			return pool[r.Intn(len(pool))]
		}
		s := ""
		for n := 1 + r.Intn(3); n > 0; n-- {
			s += escapeBytes(randBytes(1+r.Intn(8), "ab.\\\" ;()@'\x00\x7f\xff-$#"), true) + "."
		}
		return s
	}
	classes := []uint16{dns.ClassINET, dns.ClassINET, dns.ClassCHAOS, dns.ClassHESIOD, dns.ClassNONE, dns.ClassANY, 77, 65535}
	hdr := func(t uint16) dns.RR_Header {
		ttl := r.Uint32()
		if r.Intn(2) == 0 {
			ttl = uint32(r.Intn(100000))
		}
		return dns.RR_Header{Name: name(), Rrtype: t, Class: classes[r.Intn(len(classes))], Ttl: ttl}
	}
	v6 := func() net.IP {
		ip := make(net.IP, 16)
		switch r.Intn(4) {
		case 0:
		case 1:
			copy(ip[12:], []byte{192, 0, 2, 1})
		default:
			for g := 0; g < 8; g++ {
				if r.Intn(2) == 0 {
					v := r.Intn(65536) >> (4 * r.Intn(4))
					ip[2*g], ip[2*g+1] = byte(v>>8), byte(v)
				}
			}
		}
		return ip
	}
	var out []string
	for len(out) < n {
		var rr dns.RR
		switch r.Intn(16) {
		case 0:
			rr = &dns.A{Hdr: hdr(dns.TypeA), A: net.IP(randBytes(4, ""))}
		case 1:
			rr = &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: v6()}
		case 2:
			rr = &dns.NS{Hdr: hdr(dns.TypeNS), Ns: name()}
		case 3:
			rr = &dns.CNAME{Hdr: hdr(dns.TypeCNAME), Target: name()}
		case 4:
			rr = &dns.PTR{Hdr: hdr(dns.TypePTR), Ptr: name()}
		case 5:
			rr = &dns.DNAME{Hdr: hdr(dns.TypeDNAME), Target: name()}
		case 6:
			rr = &dns.MX{Hdr: hdr(dns.TypeMX), Preference: uint16(r.Intn(65536)), Mx: name()}
		case 7:
			rr = &dns.SOA{Hdr: hdr(dns.TypeSOA), Ns: name(), Mbox: name(), Serial: r.Uint32(), Refresh: r.Uint32(), Retry: uint32(r.Intn(9999)), Expire: r.Uint32(), Minttl: r.Uint32()}
		case 8:
			var chunks []string
			for n := r.Intn(4); n > 0; n-- {
				chunks = append(chunks, escapeBytes(randBytes(r.Intn(40), ""), false))
			}
			rr = &dns.TXT{Hdr: hdr(dns.TypeTXT), Txt: chunks}
		case 13, 14, 15:
			var chunks []string
			for n := r.Intn(3); n > 0; n-- {
				chunks = append(chunks, escapeBytes(randBytes(r.Intn(20), ""), false))
			}
			switch r.Intn(3) {
			case 0:
				rr = &dns.SPF{Hdr: hdr(dns.TypeSPF), Txt: chunks}
			case 1:
				rr = &dns.AVC{Hdr: hdr(dns.TypeAVC), Txt: chunks}
			default:
				rr = &dns.NINFO{Hdr: hdr(dns.TypeNINFO), ZSData: chunks}
			}
		case 9:
			rr = &dns.SRV{Hdr: hdr(dns.TypeSRV), Priority: uint16(r.Intn(65536)), Weight: uint16(r.Intn(65536)), Port: uint16(r.Intn(65536)), Target: name()}
		case 10:
			// miekg prints the value with sprintTxtOctet, which leaves a
			// backslash as it is, so values here have none.
			rr = &dns.CAA{Hdr: hdr(dns.TypeCAA), Flag: uint8(r.Intn(256)), Tag: string(randBytes(1+r.Intn(9), "issuewildIODEF0129")),
				Value: string(randBytes(r.Intn(24), "ab;.0129 :/=\"\x01\x7f\xfe"))}
		default:
			rr = &dns.RFC3597{Hdr: hdr(uint16(65280 + r.Intn(255))), Rdata: hex.EncodeToString(randBytes(r.Intn(30), ""))}
		}
		out = append(out, rr.String())
	}
	return out
}

// newRREdges are hand-written strings for the header grammar, the lexer and
// each parser's errors.
var newRREdges = []string{
	"", " ", "\n", "; only a comment", "a.example. 300 IN A 1.2.3.4", "a 1.2.3.4", "a. A 1.2.3.4", "a. IN 300 A 1.2.3.4",
	"a. 300 A 1.2.3.4", "a. IN A 1.2.3.4 ; c", "a. IN A 1.2.3.4 garbage", "a. IN A 1.2.3.4 ", "a. IN A 1.2.3", "a. IN A 1.2.3.4.5",
	"a. IN A ::1", "a. IN A 01.2.3.4", "a. IN A 256.1.1.1", "a. IN AAAA ::1", "a. IN AAAA 1.2.3.4", "a. IN AAAA ::ffff:1.2.3.4",
	"a. IN AAAA 2001:db8::1%eth0", "a. IN AAAA 1:2:3:4:5:6:7:8:9", "a. A", "a. IN A", "a. NS", "a. TYPE65400",
	"a. TXT", "a. SOA", "a. CAA", "a. IN A ", "a. IN A\t;c", "a. 1W2d3H4m5s A 1.1.1.1", "a. 1w A 1.1.1.1", "a. 4294967296 A 1.1.1.1",
	"a. 4294967295 A 1.1.1.1", "a. 99999999999 A 1.1.1.1", "a. 1x A 1.1.1.1", "a. CLASS1 A 1.1.1.1", "a. CLASS65535 A 1.1.1.1",
	"a. CLASS65536 A 1.1.1.1", "a. CLASS0 A 1.1.1.1", "a. TYPE1 1.1.1.1", "a. TYPE0 \\# 0", "a. TYPE65536 \\# 0", "a. type1 1.1.1.1",
	"a. in a 1.1.1.1", "a. ſoa a. b. 1 2 3 4 5", "a. ın A 1.1.1.1", "a. CH TXT foo", "a. HS NS x.", "a. NONE A", "a. ANY A",
	"a. IN MX 10 mail", "a. IN MX 65536 mail", "a. IN MX x mail", "a. IN MX 10", "a. IN MX 10 mail.example. extra",
	"a. IN SOA ns mbox 1 2 3 4 5", "a. IN SOA ns mbox 1 2h 3m 4d 5w", "a. IN SOA ns mbox 1h 2 3 4 5", "a. IN SOA ns mbox",
	"a. IN SOA ns mbox 1", "a. IN SOA ns mbox 1 2", "a. IN SOA ns mbox 4294967296 2 3 4 5", "a. IN SOA ns mbox 1 4294967296 3 4 5",
	"a. IN SOA ns", "a. IN SOA ( ns mbox\n 1 ; serial\n 2 3 4 5 )", "a. IN SOA ns mbox 1 2 3 4 x", "a. IN SRV 1 2 3 t",
	"a. IN SRV 1 2 3", "a. IN SRV 1 2 65536 t", "a. IN SRV x 2 3 t", "a. IN SRV 1 x 3 t", "a. IN TXT foo bar", "a. IN TXT \"foo bar\"",
	"a. IN TXT \"\"", "a. IN TXT \"\" \"\"", "a. IN TXT \"a\"\"b\"", "a. IN TXT \"unterminated", "a. IN TXT \\065\\066 \\\" x\\",
	"a. IN TXT ( a\n b )", "a. IN TXT \"a\nb\"", "a. IN TXT " + strings.Repeat("x", 300), "a. IN TXT \"" + strings.Repeat("y", 256) + "\"",
	"a. IN TXT \\999", "a. IN TXT a;b", "a. IN TXT \"a;b\"", "a. IN TXT (a", "a. IN TXT a)", "a. IN TXT ((a))",
	"a. IN CAA 0 issue \"ca.example\"", "a. IN CAA 128 iodef \"mailto:x@y\"", "a. IN CAA 256 issue \"x\"", "a. IN CAA 0 issue x",
	"a. IN CAA 0 issue", "a. IN CAA 0 issue \"a\" \"b\"", "a. IN CAA 0 \"issue\" \"x\"", "a. IN CAA 0 is\\255sue \"x\"", "a. IN CAA 0",
	"a. IN CAA 0 issue \"\"", "a. IN NS ns", "a. IN NS ns.example.", "a. IN NS @", "a. IN NS ..", "a. IN NS a..b",
	"a. IN CNAME a b", "a. IN PTR " + strings.Repeat("a", 64), "a. IN DNAME x", "a. IN PTR \\000.", "@ IN A 1.1.1.1",
	"a.. IN A 1.1.1.1", "a IN A 1.1.1.1", "\"a\" IN A 1.1.1.1", "a. IN A \"1.1.1.1\"", "a. IN TYPE65400 \\# 3 abcdef",
	"a. IN TYPE65400 \\# 3 ab cd ef", "a. IN TYPE65400 \\# 3 abcd", "a. IN TYPE65400 \\# 0", "a. IN TYPE65400 \\# 2 zz00",
	"a. IN TYPE65400 \\# 1 0G", "a. IN TYPE65400 \\# x 00", "a. IN TYPE65400 \\# 65536 00", "a. IN TYPE65400 abcd",
	"a. IN TYPE65400 \\#", "a. IN A \\# 4 01020304", "a. IN A \\# 5 0102030405", "a. IN A \\# 3 010203", "a. IN A \\# 0",
	"a. IN TXT \\# 0", "a. IN TXT \\# 4 03616263", "a. IN MX \\# 3 000a00", "a. IN SOA \\# 1 00", "a. IN NS \\# 2 c000",
	"a. IN CAA \\# 4 00016100", "a. IN CAA \\# 3 0001ff", "a. IN HINFO \\# 4 01610162", "a. IN NULL \\# 2 abcd", "a. IN OPT \\# 0",
	"a. IN ANY \\# 2 abcd", "a. IN ANY", "a. IN OPT", "a. IN NULL", "a. IN TSIG", "a. OPT x", "a. ANY x", "a. NULL x", "a. TSIG x",
	"a. IN A 1.1.1.1\nb. IN A 2.2.2.2", "\n\na. IN A 1.1.1.1", "a. IN A 1.1.1.1\r", "a.\r\nIN A 1.1.1.1", "  IN A 1.1.1.1",
	"a. ( IN A 1.1.1.1 )", "a. IN ( A 1.1.1.1", "a. IN A 1.1.1.1 )", "a. IN A ( 1.1.1.1 ) x", "a. IN\\ A 1.1.1.1", "a\\. IN A 1.1.1.1",
	"a. IN A 1.1.1.1 \\", "a.\tIN\tA\t1.1.1.1", "a. 300 300 A 1.1.1.1", "a. IN IN A 1.1.1.1", "a. IN CH A 1.1.1.1", "a. 300 IN 300 A 1.1.1.1",
	"a. FOO 1.1.1.1", "a. IN \\# 1 00", "a. \\# 1 00", "a. IN TYPE65400 \\# 1 00 ; c", "a. IN TYPE65400 \\# 1 0 0",
	strings.Repeat("a", 600) + ". IN A 1.1.1.1", "a. IN TXT " + strings.Repeat("\"x\" ", 200), "a. IN A 1.1.1.1;c", "a.;c IN A 1.1.1.1",
	"a. IN TYPE65400 ( \\# 2\n abcd )", "a. IN A 1.1.1.1 \"x\"", "a. IN TXT \"x\" ; \"y\"", "a. IN MX 10 \"mail\"", "a. IN NS \"ns\"",
	"a. IN SRV 1 2 3 \"t\"", "a. IN CAA \"0\" issue \"x\"", "a. IN TXT \"\\\"\"", "a. IN TXT \"\\\\\"", "a. IN TXT \\\\",
	"a. SPF \"v=spf1 -all\"", "a. SPF", "a. SPF (x", "a. AVC a \"b c\"", "a. AVC \"x", "a. NINFO a b", "a. NINFO a)",
	"a. SPF \\# 3 026869", "a. NINFO \\# 0", "a. AVC \\# 2 0500",
	"a. IN A 0.0.0.0", "a. IN AAAA ::", "a. IN AAAA 1::2::3", "a. IN AAAA :::", "a. IN AAAA ::1x",
}

// mutate applies a few random edits to s.
func mutate(r *rand.Rand, s string) string {
	b := []byte(s)
	alphabet := " \t\n;()\"\\#$@.:0123456789abcAIN\r\x00\xc5\xbf"
	for n := 1 + r.Intn(3); n > 0; n-- {
		switch r.Intn(4) {
		case 0:
			if len(b) > 0 {
				i := r.Intn(len(b))
				b = append(b[:i], b[i+1:]...)
			}
		case 1:
			i := r.Intn(len(b) + 1)
			b = append(b[:i], append([]byte{alphabet[r.Intn(len(alphabet))]}, b[i:]...)...)
		case 2:
			if len(b) > 0 {
				b[r.Intn(len(b))] = alphabet[r.Intn(len(alphabet))]
			}
		default:
			if len(b) > 1 {
				i, j := r.Intn(len(b)), r.Intn(len(b))
				if i > j {
					i, j = j, i
				}
				b = append(append([]byte{}, b[:j]...), b[i:]...)
			}
		}
	}
	return string(b)
}

func packAnswer(rr dns.RR) (string, error) {
	m := new(dns.Msg)
	m.Extra = []dns.RR{rr}
	wire, err := m.Pack()
	return hex.EncodeToString(wire), err
}

// goRoundTrip says whether miekg parses its own text for rr back to the
// same record.
func goRoundTrip(rr dns.RR) bool {
	back, err := dns.NewRR(rr.String())
	if err != nil || back == nil {
		return false
	}
	a, errA := packAnswer(rr)
	b, errB := packAnswer(back)
	if errA != nil || errB != nil {
		return errA != nil && errB != nil && rr.String() == back.String()
	}
	return a == b
}

// badNameEscape says whether a name has an escape Blood's packer refuses:
// a backslash and one or two digits, \DDD above 255, or a final lone
// backslash (miekg then appends the origin and the name stays relative).
func badNameEscape(name string) bool {
	for i := 0; i < len(name); i++ {
		if name[i] != '\\' {
			continue
		}
		if i+1 == len(name) {
			return true
		}
		n := 0
		for n < 3 && i+1+n < len(name) && name[i+1+n] >= '0' && name[i+1+n] <= '9' {
			n++
		}
		if n == 1 || n == 2 || (n == 3 && name[i+1:i+4] > "255") {
			return true
		}
		i++
	}
	return false
}

// splitError splits a ParseError's text, `dns: message: "token" at line:
// L:C`, into the message, the token and the position. A token's own quotes
// are escaped, so the first `: "` ends the message.
func splitError(text string) (msg, tok string, line, col int, ok bool) {
	end := strings.LastIndex(text, " at line: ")
	if !strings.HasPrefix(text, "dns: ") || end < 0 {
		return "", "", 0, 0, false
	}
	i := strings.Index(text, ": \"")
	for i >= 0 && i < end {
		if t, err := strconv.Unquote(text[i+2 : end]); err == nil {
			if _, err := fmt.Sscanf(text[end+len(" at line: "):], "%d:%d", &line, &col); err != nil {
				return "", "", 0, 0, false
			}
			return text[len("dns: "):i], t, line, col, true
		}
		if j := strings.Index(text[i+1:], ": \""); j >= 0 {
			i += 1 + j
		} else {
			break
		}
	}
	return "", "", 0, 0, false
}

// unsupported says whether Blood's error is one of its "not supported yet"
// refusals: a type with no text parser yet, or a directive.
func unsupported(msg string) bool {
	return strings.HasSuffix(msg, " presentation format not supported yet") || msg == "directives are not supported yet"
}

// nameField is a domain name in a record and the error for a bad one.
type nameField struct{ name, message string }

// nameMessages are the errors for the domain names the parsers read.
var nameMessages = map[string]bool{"bad owner name": true, "bad NS Ns": true, "bad CNAME Target": true, "bad PTR Ptr": true,
	"bad DNAME Target": true, "bad MX Mx": true, "bad SOA Ns": true, "bad SOA Mbox": true, "bad SRV Target": true}

// rrNames is the owner and the domain names in the RDATA, as miekg holds
// them, each with the error Blood gives for it.
func rrNames(rr dns.RR) []nameField {
	names := []nameField{{rr.Header().Name, "bad owner name"}}
	switch x := rr.(type) {
	case *dns.NS:
		names = append(names, nameField{x.Ns, "bad NS Ns"})
	case *dns.CNAME:
		names = append(names, nameField{x.Target, "bad CNAME Target"})
	case *dns.PTR:
		names = append(names, nameField{x.Ptr, "bad PTR Ptr"})
	case *dns.DNAME:
		names = append(names, nameField{x.Target, "bad DNAME Target"})
	case *dns.MX:
		names = append(names, nameField{x.Mx, "bad MX Mx"})
	case *dns.SOA:
		names = append(names, nameField{x.Ns, "bad SOA Ns"}, nameField{x.Mbox, "bad SOA Mbox"})
	case *dns.SRV:
		names = append(names, nameField{x.Target, "bad SRV Target"})
	}
	return names
}

// refusedName says whether Blood's error is for a name of rr that its
// packer refuses: the field's own message, at that name as written (miekg
// appends the origin, `.`, to a relative one).
func refusedName(rr dns.RR, msg, tok string) bool {
	for _, f := range rrNames(rr) {
		if f.message == msg && (f.name == tok || f.name == tok+".") && (badNameEscape(f.name) || !dns.IsFqdn(f.name)) {
			return true
		}
	}
	return false
}

// zeroFilled says whether miekg's record from the RFC 3597 text c holds
// more RDATA than c declares, its unpack having zeroed the missing fields.
func zeroFilled(c string, rr dns.RR) bool {
	m := regexp.MustCompile(`\\# +(\d+)`).FindStringSubmatch(c)
	if m == nil {
		return false
	}
	declared, _ := strconv.Atoi(m[1])
	x := new(dns.RFC3597)
	return x.ToRFC3597(rr) == nil && len(x.Rdata)/2 > declared
}

// zeroRdata says whether rr is a typed record with no RDATA set, as miekg
// gives for an RFC 2136 update line without RDATA.
func zeroRdata(rr dns.RR) bool {
	newFn, ok := dns.TypeToRR[rr.Header().Rrtype]
	if !ok {
		return false
	}
	zero := newFn()
	*zero.Header() = *rr.Header()
	return reflect.DeepEqual(zero, rr)
}

// unpacked is rr after a miekg pack and unpack, which is Blood's model: names
// with canonical escapes and a CAA value as octets, not escaped text.
func unpacked(rr dns.RR) dns.RR {
	m := new(dns.Msg)
	m.Extra = []dns.RR{rr}
	wire, err := m.Pack()
	if err != nil {
		return nil
	}
	var u dns.Msg
	if u.Unpack(wire) != nil || len(u.Extra) != 1 {
		return nil
	}
	return u.Extra[0]
}

func TestNewRR(t *testing.T) {
	r := rand.New(rand.NewSource(23))
	corpus := newRRCorpus(r, 1500)
	var cases []string
	cases = append(cases, corpus...)
	cases = append(cases, newRREdges...)
	seeds := append(append([]string{}, corpus[:300]...), newRREdges...)
	for i := 0; i < 4000; i++ {
		cases = append(cases, mutate(r, seeds[r.Intn(len(seeds))]))
	}
	var valid []string
	for _, c := range cases {
		if utf8.ValidString(c) {
			valid = append(valid, c)
		}
	}
	var in strings.Builder
	for _, c := range valid {
		in.WriteString(hex.EncodeToString([]byte(c)) + "\n")
	}
	cmd := oracle(t, "newrr")
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("newrr: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(valid) {
		t.Fatalf("want %d rows got %d", len(valid), len(rows))
	}
	counts := map[string]int{}
	for i, c := range valid {
		f := strings.Split(rows[i], "\t")
		var blood string
		if f[0] == "err" {
			msg, _ := hex.DecodeString(f[1])
			blood = string(msg)
			if msg, _, _, _, ok := splitError(blood); ok && unsupported(msg) {
				counts["unsupported"]++
				continue
			}
		}
		rr, err := dns.NewRR(c)
		switch {
		case err != nil:
			if f[0] != "err" {
				t.Errorf("%q: miekg refuses (%v), Blood gives %s", c, err, rows[i])
			} else if blood != err.Error() {
				bMsg, bTok, bLine, bCol, bOK := splitError(blood)
				_, gTok, gLine, gCol, gOK := splitError(err.Error())
				switch {
				case !bOK || !gOK:
					t.Errorf("%q error\n want %s\n  got %s", c, err, blood)
				case strings.HasPrefix(bMsg, "bad RFC3597 Rdata for ") && bTok == gTok && bLine == gLine && bCol == gCol:
					// miekg reports its unpack error for typed RFC 3597 data,
					// at the same token.
					counts["unpack message"]++
				case nameMessages[bMsg] && (badNameEscape(bTok) || strings.HasSuffix(bTok, "\\")) && (gLine > bLine || gLine == bLine && gCol >= bCol ||
					bMsg != "bad owner name" && strings.TrimSpace(gTok) == ""):
					// Blood refuses the name before miekg's later error. That
					// error is at or after Blood's token, or is a missing field
					// miekg reports at the blank before the RDATA.
					counts["name escape first"]++
				default:
					t.Errorf("%q error\n want %s\n  got %s", c, err, blood)
				}
			} else {
				counts["refused"]++
			}
		case rr == nil:
			if f[0] != "none" {
				t.Errorf("%q: miekg gives no record, Blood gives %s", c, rows[i])
			}
			counts["none"]++
		default:
			want, perr := packAnswer(rr)
			if f[0] == "err" {
				caa, isCAA := rr.(*dns.CAA)
				bMsg, bTok, _, _, _ := splitError(blood)
				switch {
				case refusedName(rr, bMsg, bTok):
					counts["name escape"]++
				case bMsg == "bad RFC3597 Rdata for "+dns.TypeToString[rr.Header().Rrtype] && zeroFilled(c, rr):
					// RDATA ending between fields: Blood's unpack refuses it,
					// miekg's zeroes the rest (a README divergence).
					counts["short RDATA"]++
				case perr != nil && strings.HasPrefix(bMsg, "encoding/hex: invalid byte: "):
					counts["hex checked early"]++
				case isCAA && !utf8.Valid(unescapeString(caa.Tag)) && (bMsg == "bad CAA Tag" || bMsg == "bad RFC3597 Rdata for CAA"):
					counts["CAA tag not UTF-8"]++
				default:
					t.Errorf("%q: miekg parses %q, Blood refuses: %s", c, rr.String(), blood)
				}
				continue
			}
			if f[0] != "ok" {
				t.Errorf("%q: miekg parses %q, Blood gives %s", c, rr.String(), rows[i])
				continue
			}
			if perr != nil {
				want = "packerr"
			}
			switch {
			case f[1] == want:
			case rr.Header().Rrtype == dns.TypeOPT && rr.Header().Name != "." && f[1] == "packerr":
				// Blood packs OPT only with the root as owner.
				counts["OPT owner"]++
			case rr.Header().Name == "" && f[1] == "packerr":
				// No owner: miekg packs the empty name as the root.
				counts["empty owner"]++
			case zeroRdata(rr) && strings.HasSuffix(f[1], "0000") && len(f[1]) < len(want):
				// miekg packs the zero fields; Blood an empty RDATA.
				counts["update packs empty"]++
			default:
				t.Errorf("%q wire\n want %s\n  got %s", c, want, f[1])
			}
			// NULL data that is not UTF-8 is a known text divergence (see the
			// README): Blood prints it in RFC 3597 form, miekg as raw bytes.
			// The round trip is judged on the unpacked record, Blood's model.
			u := unpacked(rr)
			null, isNull := rr.(*dns.NULL)
			rawNull := isNull && !utf8.ValidString(null.Data)
			if text, _ := hex.DecodeString(f[2]); !rawNull && string(text) != rr.String() && (u == nil || string(text) != u.String()) {
				t.Errorf("%q text\n want %q\n  got %q", c, rr.String(), text)
			}
			model := rr
			if u != nil {
				model = u
			}
			caa, isCAA := model.(*dns.CAA)
			if f[3] == "unsupported" {
				counts["reparse unsupported"]++
			} else if isCAA && strings.Contains(caa.Value, "\\") {
				// The text of a value octet `\` is ambiguous (miekg prints it
				// bare and its repack reads escapes in the value).
				counts["CAA value backslash"]++
			} else if wantSame := goRoundTrip(model); (f[3] == "same") != wantSame {
				t.Errorf("%q: Blood reparses its text %s, miekg same=%v", c, f[3], wantSame)
			}
			counts["parsed"]++
		}
	}
	for i := range corpus {
		if f := strings.Split(rows[i], "\t"); f[0] != "ok" || f[3] != "same" {
			t.Errorf("corpus %q: %s", corpus[i], rows[i])
		}
	}
	t.Logf("%d strings (%d corpus, %d edges, fuzz): %v", len(valid), len(corpus), len(newRREdges), counts)
}
