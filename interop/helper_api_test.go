package interop

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// runHelperAPI feeds helper-api lines to the oracle and returns one row
// per line.
func runHelperAPI(t *testing.T, lines []string) []string {
	t.Helper()
	cmd := oracle(t, "helper-api")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper-api: %.2000s: %v", out, err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(lines) {
		t.Fatalf("want %d rows got %d; oracle output:\n%.2000s", len(lines), len(got), out)
	}
	return got
}

func TestHelperIsMsg(t *testing.T) {
	var bufs [][]byte
	for n := 0; n <= 40; n++ {
		bufs = append(bufs, make([]byte, n))
	}
	bufs = append(bufs,
		[]byte(strings.Repeat("\xff", 12)),
		[]byte(strings.Repeat("\xa5", 20)),
		make([]byte, 65535),
		make([]byte, 65536),
	)
	lines := make([]string, len(bufs))
	for i, b := range bufs {
		lines[i] = "is-msg\t" + hex.EncodeToString(b)
	}
	got := runHelperAPI(t, lines)
	for i, b := range bufs {
		want := "false"
		if dns.IsMsg(b) == nil {
			want = "true"
		}
		if got[i] != want {
			t.Fatalf("len %d: got %q want %q", len(b), got[i], want)
		}
	}
	if err := dns.IsMsg(make([]byte, 11)); err == nil || err.Error() != "dns: bad message header" {
		t.Fatalf("IsMsg short error = %v", err)
	}
}

func TestHelperHeaderString(t *testing.T) {
	type hdrCase struct {
		name  string
		class uint16
		ttl   uint32
		typ   uint16
	}
	cases := []hdrCase{
		{"example.org.", dns.ClassINET, 60, dns.TypeA},
		{".", 1232, 0x8010, dns.TypeOPT},
		{".", 1, 4294967295, dns.TypeTXT},
		{"u.", 77, 1, 65281},
		{"h.", dns.ClassANY, 0, dns.TypeANY},
		{"key.example.", dns.ClassANY, 0, dns.TypeTSIG},
		{"a b.\\065.", dns.ClassCHAOS, 7, dns.TypeCAA},
		{"a\\.b.example.", dns.ClassHESIOD, 8, 65535},
	}
	r := rand.New(rand.NewSource(5))
	for i := 0; i < 300; i++ {
		cases = append(cases, hdrCase{
			name:  randName(r),
			class: uint16(r.Intn(65536)),
			ttl:   r.Uint32(),
			typ:   uint16(r.Intn(65536)),
		})
	}
	lines := make([]string, len(cases))
	for i, c := range cases {
		lines[i] = fmt.Sprintf("header\t%s\t%d\t%d\t%d",
			hex.EncodeToString([]byte(c.name)), c.class, c.ttl, c.typ)
	}
	got := runHelperAPI(t, lines)
	for i, c := range cases {
		h := &dns.RR_Header{Name: c.name, Rrtype: c.typ, Class: c.class, Ttl: c.ttl}
		want := hex.EncodeToString([]byte(h.String()))
		if got[i] != want {
			wantText, _ := hex.DecodeString(want)
			gotText, _ := hex.DecodeString(got[i])
			t.Fatalf("case %d %+v: got %q want %q", i, c, gotText, wantText)
		}
	}
}

// decodeRFC3597Row decodes the hex text fields in a helper-api row for
// error messages.
func decodeRFC3597Row(row string) string {
	parts := strings.Split(row, "\t")
	for i, p := range parts {
		if f := strings.Split(p, " "); len(f) >= 2 && f[0] == "ok" {
			if b, err := hex.DecodeString(f[1]); err == nil {
				parts[i] = f[0] + " " + string(b) + " " + strings.Join(f[2:], " ")
			}
		}
	}
	return strings.Join(parts, "\t")
}

// emptyTxtRFC3597 handles miekg's empty TXT/SPF/AVC/NINFO quirk:
// packTxt writes a zero byte without advancing the offset, so ToRFC3597's
// buffer of exactly Len(r) octets is too small and it returns ErrBuf even
// though the RDATA length is zero. Blood packs those records with RDLENGTH
// 0 and its RFC 3597 result has empty Rdata, like miekg's RFC3597.String
// for an empty record.
func emptyTxtRFC3597(rr dns.RR, err error) (string, bool) {
	if err == nil || err.Error() != dns.ErrBuf.Error() {
		return "", false
	}
	empty := false
	switch v := rr.(type) {
	case *dns.TXT:
		empty = len(v.Txt) == 0
	case *dns.SPF:
		empty = len(v.Txt) == 0
	case *dns.AVC:
		empty = len(v.Txt) == 0
	case *dns.NINFO:
		empty = len(v.ZSData) == 0
	}
	if !empty {
		return "", false
	}
	h := rr.Header()
	emptyRFC := dns.RFC3597{Hdr: *h}
	return "ok " + hex.EncodeToString([]byte(emptyRFC.String())) + " ", true
}

// expectedRFC3597Items converts each record of an unpacked miekg message to
// its RFC 3597 text and Rdata. It applies the same record transformations as
// expectRepack so the expected RDATA is Blood's unpacked record repack: empty
// typed records become empty ANY, and CAA/URI records carry their received
// octets rather than miekg's re-read escapes. It returns how many records hit
// the empty TXT-like ErrBuf quirk.
func expectedRFC3597Items(m *dns.Msg, options []dns.EDNS0) ([]string, int, error) {
	if opt := m.IsEdns0(); opt != nil {
		opt.Option = options
	}
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for i, rr := range sec {
			h := rr.Header()
			if h.Rdlength == 0 && h.Rrtype != dns.TypeOPT {
				if emptyForm[h.Rrtype] {
					sec[i] = &dns.ANY{Hdr: *h}
				}
			} else if caa, ok := rr.(*dns.CAA); ok {
				tag := unescapeString(caa.Tag)
				rdata := append([]byte{caa.Flag, byte(len(tag))}, tag...)
				rdata = append(rdata, caa.Value...)
				sec[i] = &dns.RFC3597{Hdr: *h, Rdata: hex.EncodeToString(rdata)}
			} else if uri, ok := rr.(*dns.URI); ok {
				rdata := []byte{byte(uri.Priority >> 8), byte(uri.Priority), byte(uri.Weight >> 8), byte(uri.Weight)}
				rdata = append(rdata, uri.Target...)
				sec[i] = &dns.RFC3597{Hdr: *h, Rdata: hex.EncodeToString(rdata)}
			}
		}
	}
	var items []string
	quirks := 0
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			var rfc dns.RFC3597
			if err := rfc.ToRFC3597(rr); err != nil {
				item, ok := emptyTxtRFC3597(rr, err)
				if !ok {
					return nil, quirks, err
				}
				items = append(items, item)
				quirks++
				continue
			}
			items = append(items, "ok "+hex.EncodeToString([]byte(rfc.String()))+" "+rfc.Rdata)
		}
	}
	return items, quirks, nil
}

func TestHelperToRFC3597(t *testing.T) {
	r := rand.New(rand.NewSource(29))
	var texts []string
	for _, c := range newRRCorpus(r, 400) {
		// The LOC text parser's altitude rounding differs on arm64; LOC is
		// checked from the wire corpus below and by the wire tests.
		if strings.Contains(c, "\tLOC\t") {
			continue
		}
		texts = append(texts, c)
	}
	texts = append(texts,
		"example.org. 60 IN A 192.0.2.1",
		"example.org. 60 IN AAAA 2001:db8::1",
		"example.org. 60 IN NS ns.example.org.",
		"example.org. 60 IN MX 10 mail.example.org.",
		"example.org. 60 IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5",
		`example.org. 60 IN TXT "a" "b"`,
		`example.org. 60 IN CAA 0 issue "ca.example"`,
		`example.org. 60 IN URI 10 1 "https://example.org/"`,
		`example.org. 60 IN TYPE65400 \# 3 abcd01`,
		"example.org. 60 IN SVCB 1 target.example.org. alpn=h2 port=443",
		"example.org. 60 IN HTTPS 1 . alpn=h2",
	)
	frames := presentCorpus(r)
	lines := make([]string, 0, len(texts)+len(frames))
	for _, c := range texts {
		lines = append(lines, "to-rfc3597-text\t"+hex.EncodeToString([]byte(c)))
	}
	for _, pf := range frames {
		lines = append(lines, "to-rfc3597-msg\t"+hex.EncodeToString(pf.wire))
	}
	got := runHelperAPI(t, lines)

	// Presentation-format records parsed on both sides.
	textQuirks := 0
	for i, c := range texts {
		row := got[i]
		rr, err := dns.NewRR(c)
		if strings.HasPrefix(row, "parse-err ") {
			if err == nil {
				t.Errorf("text %q: Blood %s, miekg parsed %v", c, row, rr)
			} else if want := "parse-err " + hex.EncodeToString([]byte(err.Error())); row != want {
				t.Errorf("text %q parse error: got %s want %s", c, decodeRFC3597Row(row), err)
			}
			continue
		}
		if err != nil {
			t.Errorf("text %q: miekg NewRR: %v; Blood %s", c, err, decodeRFC3597Row(row))
			continue
		}
		if rr == nil {
			if row != "none" {
				t.Errorf("text %q: miekg gives no record; Blood %s", c, decodeRFC3597Row(row))
			}
			continue
		}
		if fixed := nsec3Lengths(rr); fixed != nil {
			rr = fixed
		}
		if fixed := tkeyLengths(rr); fixed != nil {
			rr = fixed
		}
		var rfc dns.RFC3597
		var want string
		if err := rfc.ToRFC3597(rr); err != nil {
			item, ok := emptyTxtRFC3597(rr, err)
			if !ok {
				if !strings.HasPrefix(row, "err ") {
					t.Errorf("text %q: miekg ToRFC3597: %v; Blood %s", c, err, decodeRFC3597Row(row))
				}
				continue
			}
			want = item
			textQuirks++
		} else {
			want = "ok " + hex.EncodeToString([]byte(rfc.String())) + " " + rfc.Rdata
		}
		if row != want {
			t.Errorf("text %q:\n got %q\nwant %q", c, decodeRFC3597Row(row), decodeRFC3597Row(want))
		}
	}

	// Wire-decoded records of every modeled type, with empty records, OPT
	// options, CAA/URI raw values, TKEY/TSIG and unknown types.
	frameQuirks := 0
	for fi, pf := range frames {
		row := got[len(texts)+fi]
		var m dns.Msg
		if err := m.Unpack(pf.wire); err != nil {
			t.Fatalf("frame %d: miekg Unpack: %v", fi, err)
		}
		want, quirks, err := expectedRFC3597Items(&m, pf.options)
		if err != nil {
			t.Fatalf("frame %d: miekg ToRFC3597: %v", fi, err)
		}
		frameQuirks += quirks
		var gotItems []string
		if row != "none" {
			gotItems = strings.Split(row, "\t")
		}
		if len(gotItems) != len(want) {
			t.Errorf("frame %d: got %d RFC3597 records (%s), want %d", fi, len(gotItems), decodeRFC3597Row(row), len(want))
			continue
		}
		for j := range want {
			if gotItems[j] != want[j] {
				t.Errorf("frame %d record %d:\n got %q\nwant %q", fi, j, decodeRFC3597Row(gotItems[j]), decodeRFC3597Row(want[j]))
				break
			}
		}
	}
	t.Logf("%d text records (%d empty TXT-like ErrBuf), %d frames (%d empty TXT-like ErrBuf)", len(texts), textQuirks, len(frames), frameQuirks)
}
