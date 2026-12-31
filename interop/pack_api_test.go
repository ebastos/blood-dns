package interop

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func runPackAPI(t *testing.T, lines []string) []string {
	t.Helper()
	cmd := oracle(t, "pack-api")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pack-api: %.2000s: %v", out, err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(lines) {
		t.Fatalf("want %d rows got %d; oracle output:\n%.2000s", len(lines), len(got), out)
	}
	return got
}

// PackDomainName without compression. Valid names must produce the same
// bytes and next offsets as miekg. A relative name, an empty label or a label
// over 63 octets fails in both. Three stricter Blood cases: an invalid numeric
// escape (above 255 or fewer than three digits), which miekg accepts with
// byte truncation or as literal digits, and a name over 255 wire octets,
// which miekg packs.
func TestPackDomainName(t *testing.T) {
	l63 := strings.Repeat("a", 63)
	maxName := l63 + "." + l63 + "." + l63 + "." + l63[:61] + "."
	tooLong := l63 + "." + l63 + "." + l63 + "." + l63 + "."
	type nameCase struct {
		name     string
		blood    string
		stricter bool
	}
	cases := []nameCase{
		{name: ""},
		{name: "."},
		{name: "example.org."},
		{name: "Example.ORG."},
		{name: `a\.b.` + `\000\255.example.`},
		{name: `a\..`},
		{name: maxName},
		{name: "example.org", blood: "err\tInvalidName"},
		{name: `a\.`, blood: "err\tInvalidName"},
		{name: "..", blood: "err\tInvalidName"},
		{name: ".a.", blood: "err\tInvalidName"},
		{name: "a..b.", blood: "err\tInvalidName"},
		{name: l63 + "x.example.", blood: "err\tInvalidName"},
		{name: `a\999.`, blood: "err\tInvalidName", stricter: true},
		{name: `a\1a.`, blood: "err\tInvalidName", stricter: true},
		{name: tooLong, blood: "err\tInvalidName", stricter: true},
	}
	var lines, want []string
	for _, c := range cases {
		lines = append(lines, "n\t"+hex.EncodeToString([]byte(c.name)))
		buf := make([]byte, 512)
		n, err := dns.PackDomainName(c.name, buf, 0, nil, false)
		switch {
		case c.stricter:
			if err != nil {
				t.Fatalf("PackDomainName(%q): miekg rejected stricter case: %v", c.name, err)
			}
			if c.blood != "err\tInvalidName" {
				t.Fatalf("PackDomainName(%q): stricter case want Blood InvalidName", c.name)
			}
			switch c.name {
			case `a\999.`:
				// miekg truncates 999 to byte 0xe7.
				if n != 4 || !bytes.Equal(buf[:n], []byte{2, 'a', 0xe7, 0}) {
					t.Fatalf(`PackDomainName(%q) cause: got %x at %d, want 0261e700 at 4`, c.name, buf[:n], n)
				}
			case `a\1a.`:
				// miekg drops the backslash and keeps the digits.
				if n != 5 || !bytes.Equal(buf[:n], []byte{3, 'a', '1', 'a', 0}) {
					t.Fatalf(`PackDomainName(%q) cause: got %x at %d, want 0361316100 at 5`, c.name, buf[:n], n)
				}
			case tooLong:
				if n != 257 || buf[0] != 63 || buf[256] != 0 {
					t.Fatalf("PackDomainName(%q) cause: got length %d, want uncapped 257-byte name", c.name, n)
				}
			default:
				t.Fatalf("unclassified stricter case %q", c.name)
			}
			want = append(want, c.blood)
		case err != nil:
			if c.blood != "err\tInvalidName" {
				t.Fatalf("PackDomainName(%q): miekg error %v, want Blood error row", c.name, err)
			}
			if err != dns.ErrFqdn && err != dns.ErrRdata {
				t.Fatalf("PackDomainName(%q): unexpected miekg error %v", c.name, err)
			}
			want = append(want, c.blood)
		default:
			if c.blood != "" {
				t.Fatalf("PackDomainName(%q): miekg ok %x at %d, want %q", c.name, buf[:n], n, c.blood)
			}
			want = append(want, fmt.Sprintf("ok\t%x\t%d", buf[:n], n))
		}
	}

	// Repeated suffixes, escapes, root and empty names appended at successive
	// offsets, all uncompressed.
	seqs := [][]string{
		{"example.org.", "example.org.", "www.example.org.", "mail.example.org."},
		{".", ".", "a.", ""},
		{`a\.b.example.`, "b.example.", `a\.b.example.`},
		{"x.y.", "y."},
	}
	var seqLines []string
	for _, seq := range seqs {
		fields := []string{"ns"}
		for _, name := range seq {
			fields = append(fields, hex.EncodeToString([]byte(name)))
		}
		seqLines = append(seqLines, strings.Join(fields, "\t"))
		buf := make([]byte, 1024)
		off := 0
		var offs []string
		for _, name := range seq {
			n, err := dns.PackDomainName(name, buf, off, nil, false)
			if err != nil {
				t.Fatalf("PackDomainName(%q) at %d: %v", name, off, err)
			}
			off = n
			offs = append(offs, fmt.Sprintf("%d", off))
		}
		want = append(want, fmt.Sprintf("ok\t%x\t%s", buf[:off], strings.Join(offs, ",")))
	}
	lines = append(lines, seqLines...)

	got := runPackAPI(t, lines)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s\n want %q\n  got %q", lines[i], want[i], got[i])
		}
	}
}

func TestRRPackAndLen(t *testing.T) {
	texts := []string{
		"example.org. 60 IN A 127.0.0.1",
		"example.org. 60 IN AAAA 2001:db8::1",
		"example.org. 60 IN NS ns.example.org.",
		"example.org. 60 IN CNAME target.example.org.",
		"example.org. 60 IN DNAME target.example.org.",
		"example.org. 60 IN PTR host.example.org.",
		"example.org. 60 IN MX 10 mail.example.org.",
		"example.org. 60 IN SOA ns.example.org. hostmaster.example.org. 4294967295 2 3 4 5",
		`example.org. 60 IN TXT "alpha" "" "two words"`,
		`example.org. 60 IN SPF "v=spf1 -all"`,
		"example.org. 60 IN SRV 1 2 443 sip.example.org.",
		`example.org. 60 IN CAA 0 issue "example.org"`,
		"example.org. 60 IN NAPTR 100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.org!\" .",
		`example.org. 60 IN RP admin.example.org. txt.example.org.`,
		"example.org. 60 IN AFSDB 1 afs.example.org.",
		`example.org. 60 IN HINFO "cpu" "os"`,
		`example.org. 60 IN URI 10 1 "https://example.org/"`,
		"example.org. 60 IN TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"example.org. 60 IN SSHFP 4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"example.org. 60 IN DS 12345 13 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"example.org. 60 IN NSEC next.example.org. A NS SOA MX TXT AAAA RRSIG NSEC DNSKEY",
		"example.org. 60 IN NSEC3 1 1 12 abcdef 0123456789abcdef0123456789abcdef A RRSIG",
		"example.org. 60 IN LOC 37 46 29.000 N 122 25 9.000 W 10.00m 1m 10000m 10m",
		"example.org. 60 IN SVCB 1 target.example.org. alpn=h2 port=443",
		"example.org. 60 IN HTTPS 1 . alpn=h3",
		"example.org. 60 IN CERT 1 1 1 0123456789abcdef0123456789abcdef",
		`example.org. 60 IN OPENPGPKEY 0123456789abcdef0123456789abcdef`,
		`a\.b.example.org. 60 IN A 127.0.0.1`,
		"example.org. 60 IN TYPE65400 \\# 4 C00C0001",
	}
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232, Ttl: 32768}}
	opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{Code: 65001, Data: []byte{1, 2}})
	records := []dns.RR{opt}
	for _, text := range texts {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("NewRR(%q): %v", text, err)
		}
		records = append(records, rr)
	}
	lines := make([]string, 0, len(records))
	want := make([]string, 0, len(records))
	nsec3Mismatch := 0
	for _, rr := range records {
		buf := make([]byte, 131072)
		n, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			t.Fatalf("PackRR(%s): %v", rr.String(), err)
		}
		wire := buf[:n]
		// Uncompressed bytes do not depend on the destination offset.
		prefixed := make([]byte, 131072)
		off, err := dns.PackRR(rr, prefixed, 13, nil, false)
		if err != nil {
			t.Fatalf("PackRR at 13 (%s): %v", rr.String(), err)
		}
		if off-13 != n || !bytes.Equal(prefixed[13:off], wire) {
			t.Errorf("PackRR at 13 (%s): offset %d bytes differ from standalone", rr.String(), off)
		}
		ln := dns.Len(rr)
		if rr.Header().Rrtype == dns.TypeNSEC3 {
			// miekg Len disagrees with its own PackRR for NSEC3.
			if ln == n || n != 60 || ln != 74 {
				t.Fatalf("NSEC3 Len/PackRR: Len %d PackRR %d, want 74/60", ln, n)
			}
			nsec3Mismatch++
		} else if ln != n {
			t.Fatalf("Len(%s) = %d, PackRR length %d", rr.String(), ln, n)
		}
		lines = append(lines, "r\t"+hex.EncodeToString(wire))
		want = append(want, fmt.Sprintf("ok\t%x\t%d", wire, n))
	}
	if nsec3Mismatch != 1 {
		t.Fatalf("NSEC3 mismatch count = %d, want 1", nsec3Mismatch)
	}
	got := runPackAPI(t, lines)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record %d:\n want %q\n  got %q", i, want[i], got[i])
		}
	}
}

func TestRRPackDivergences(t *testing.T) {
	got := runPackAPI(t, []string{"rel", "bigtxt\t255", "bigtxt\t256"})
	// Blood packs a relative owner as absolute; miekg refuses it.
	relWant := "ok\t0872656c617469766500000100010000003c00047f000001\t24"
	if got[0] != relWant {
		t.Errorf("relative owner:\n want %q\n  got %q", relWant, got[0])
	}
	rel := &dns.A{Hdr: dns.RR_Header{Name: "relative", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{127, 0, 0, 1}}
	relBuf := make([]byte, 512)
	if _, err := dns.PackRR(rel, relBuf, 0, nil, false); err != dns.ErrFqdn {
		t.Fatalf("miekg relative owner: got %v, want ErrFqdn", err)
	}
	if got[1] != "big\tok\tok" {
		t.Errorf("255 TXT chunks: got %q, want ok/ok", got[1])
	}
	if got[2] != "big\tTooLarge\tTooLarge" {
		t.Errorf("256 TXT chunks: got %q, want TooLarge/TooLarge", got[2])
	}
	chunk := strings.Repeat("A", 255)
	txt := make([]string, 256)
	for i := range txt {
		txt[i] = chunk
	}
	big := &dns.TXT{Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: txt}
	bigBuf := make([]byte, 131072)
	if _, err := dns.PackRR(big, bigBuf, 0, nil, false); err != dns.ErrRdata {
		t.Fatalf("miekg oversized TXT: got %v, want ErrRdata", err)
	}
	// miekg Len does not apply the 16-bit RDLENGTH bound.
	if ln := dns.Len(big); ln != 13+10+256*256 {
		t.Errorf("miekg oversized TXT Len: got %d, want %d", ln, 13+10+256*256)
	}
}

func TestRRPackCompressedOffsetZero(t *testing.T) {
	rr, err := dns.NewRR("example.org. 60 IN NS ns.example.org.")
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	got := runPackAPI(t, []string{"rc\t" + rrWire(t, rr)})
	const wantBytes = "076578616d706c65036f726700000200010000003c0005026e73c000"
	const wantRow = "ok\t" + wantBytes
	if got[0] != wantRow {
		t.Fatalf("RR.pack(true) NS at offset zero:\n want %q\n  got %q", wantRow, got[0])
	}
	buf := make([]byte, 512)
	n, err := dns.PackRR(rr, buf, 0, map[string]int{}, true)
	if err != nil {
		t.Fatalf("PackRR compressed: %v", err)
	}
	if n != 28 || hex.EncodeToString(buf[:n]) != wantBytes {
		t.Fatalf("miekg compressed NS at offset zero: got %x at %d, want %s at 28", buf[:n], n, wantBytes)
	}
}

type writerOp struct {
	name string
	rr   dns.RR
	wire string
}

type writerResult struct {
	wireHex string
	offs    []string
	err     error
}

func simulateWriter(compress bool, prefix []byte, ops []writerOp) writerResult {
	return simulateWriterMode(compress, prefix, ops, false)
}

func simulateWriterMode(compress bool, prefix []byte, ops []writerOp, keepGoing bool) writerResult {
	buf := make([]byte, 65535)
	copy(buf, prefix)
	off := len(prefix)
	var comp map[string]int
	if compress {
		comp = map[string]int{}
	}
	var offs []string
	var firstErr error
	for _, op := range ops {
		snapshot := append([]byte(nil), buf[:off]...)
		var mapSnapshot map[string]int
		if comp != nil {
			mapSnapshot = make(map[string]int, len(comp))
			for k, v := range comp {
				mapSnapshot[k] = v
			}
		}
		var next int
		var err error
		if op.rr != nil {
			next, err = dns.PackRR(op.rr, buf, off, comp, compress)
		} else {
			next, err = dns.PackDomainName(op.name, buf, off, comp, compress)
		}
		if err != nil {
			if comp != nil {
				comp = mapSnapshot
			}
			if firstErr == nil {
				firstErr = err
			}
			if !keepGoing {
				return writerResult{wireHex: hex.EncodeToString(snapshot), offs: offs, err: err}
			}
			continue
		}
		off = next
		offs = append(offs, strconv.Itoa(off))
	}
	return writerResult{wireHex: hex.EncodeToString(buf[:off]), offs: offs, err: firstErr}
}

func rrWire(t *testing.T, rr dns.RR) string {
	t.Helper()
	buf := make([]byte, 131072)
	n, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		t.Fatalf("PackRR(%s): %v", rr.String(), err)
	}
	return hex.EncodeToString(buf[:n])
}

func rrOp(t *testing.T, rr dns.RR) writerOp {
	t.Helper()
	return writerOp{rr: rr, wire: rrWire(t, rr)}
}

func writerLine(compress bool, prefix []byte, ops []writerOp) string {
	fields := []string{"w", "0", hex.EncodeToString(prefix)}
	if compress {
		fields[1] = "1"
	}
	for _, op := range ops {
		if op.rr != nil {
			fields = append(fields, "r:"+op.wire)
		} else {
			fields = append(fields, "n:"+hex.EncodeToString([]byte(op.name)))
		}
	}
	return strings.Join(fields, "\t")
}

func TestPacketWriterMatchesMiekg(t *testing.T) {
	mustRR := func(text string) dns.RR {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("NewRR(%q): %v", text, err)
		}
		return rr
	}
	names := func(names ...string) []writerOp {
		ops := make([]writerOp, len(names))
		for i, name := range names {
			ops[i] = writerOp{name: name}
		}
		return ops
	}
	header := []byte{0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	prefix12 := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0xff, 0x10, 0x20}
	records := []dns.RR{
		mustRR("example.org. 60 IN NS ns.example.org."),
		mustRR("www.example.org. 60 IN CNAME example.org."),
		mustRR("example.org. 60 IN MX 10 mail.example.org."),
		mustRR("example.org. 60 IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5"),
		mustRR("_sip._tcp.example.org. 60 IN SRV 1 2 443 sip.example.org."),
		mustRR("old.example.org. 60 IN DNAME new.example.org."),
		mustRR("example.org. 60 IN A 127.0.0.1"),
		mustRR(`example.org. 60 IN TXT "alpha"`),
		mustRR("1.example.org. 60 IN PTR example.org."),
	}
	var rrOps []writerOp
	for _, rr := range records {
		rrOps = append(rrOps, rrOp(t, rr))
	}
	type writerCase struct {
		label    string
		compress bool
		prefix   []byte
		ops      []writerOp
	}
	cases := []writerCase{
		{
			label: "names compressed empty prefix", compress: true, prefix: []byte{},
			ops: names("example.org.", "www.example.org.", "org.", "", ".", `a\.b.example.`, "b.example."),
		},
		{
			label: "names uncompressed prefix", compress: false, prefix: []byte{0xaa, 0xbb},
			ops: names("example.org.", "example.org.", "www.example.org.", ".", ""),
		},
		{
			label: "names compressed header prefix", compress: true, prefix: header,
			ops: names("example.org.", "www.example.org.", "org."),
		},
		{
			label: "names compressed arbitrary prefix", compress: true, prefix: prefix12,
			ops: names("example.org.", "www.example.org.", "org."),
		},
		{
			label: "records compressed header prefix", compress: true, prefix: header,
			ops: rrOps,
		},
		{
			label: "records uncompressed header prefix", compress: false, prefix: header,
			ops: rrOps[:6],
		},
		{
			label: "NS compressed at offset zero", compress: true, prefix: []byte{},
			ops: rrOps[:1],
		},
		{
			label: "escaped repeated name compresses offset zero", compress: true, prefix: []byte{},
			ops: names(`a\.b.example.`, `a\.b.example.`),
		},
		{
			label: "pointer target at 16383", compress: true, prefix: make([]byte, 16383),
			ops: names("a.", "a.", "b.a."),
		},
		{
			label: "no compression inserts at 16384", compress: true, prefix: make([]byte, 16384),
			ops: names("a.", "a."),
		},
	}
	var lines, want []string
	for _, c := range cases {
		lines = append(lines, writerLine(c.compress, c.prefix, c.ops))
		sim := simulateWriter(c.compress, c.prefix, c.ops)
		if sim.err != nil {
			t.Fatalf("%s: Go simulator failed: %v", c.label, sim.err)
		}
		want = append(want, "ok\t"+sim.wireHex+"\t"+strings.Join(sim.offs, ","))
	}
	if want[6] != "ok\t076578616d706c65036f726700000200010000003c0005026e73c000\t28" {
		t.Fatalf("offset-zero writer expectation drift: %q", want[6])
	}
	got := runPackAPI(t, lines)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s:\n want %q\n  got %q", cases[i].label, want[i], got[i])
		}
	}
}

func TestPacketWriterDivergences(t *testing.T) {
	// A relative name fails in both, but Blood returns InvalidName and keeps
	// the prefix intact; miekg reports ErrFqdn.
	relHex := hex.EncodeToString([]byte("relative"))
	got := runPackAPI(t, []string{"w\t1\taabb\tn:" + relHex})
	if got[0] != "err\tInvalidName\taabb\t" {
		t.Fatalf("relative writer name: got %q", got[0])
	}
	buf := make([]byte, 512)
	buf[0], buf[1] = 0xaa, 0xbb
	if _, err := dns.PackDomainName("relative", buf, 2, map[string]int{}, true); err != dns.ErrFqdn {
		t.Fatalf("miekg relative writer name: got %v, want ErrFqdn", err)
	}

	// An append that would pass 65535 bytes fails TooLarge and rolls back,
	// where miekg reports ErrBuf and may leave partial bytes behind.
	prefix := make([]byte, 65530)
	a := rrOp(t, &dns.A{
		Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   []byte{127, 0, 0, 1},
	})
	line := writerLine(true, prefix, []writerOp{a})
	got = runPackAPI(t, []string{line})
	wantPrefixHex := hex.EncodeToString(prefix)
	if got[0] != "err\tTooLarge\t"+wantPrefixHex+"\t" {
		head := got[0]
		if len(head) > 80 {
			head = head[:80]
		}
		t.Fatalf("overflow writer append: got %.80q", head)
	}
	if _, err := dns.PackRR(a.rr, make([]byte, 65535), 65530, map[string]int{}, true); err != dns.ErrBuf {
		t.Fatalf("miekg overflow append: got %v, want ErrBuf", err)
	}

	// A failed oversized RR after one good name must roll back the bytes and
	// the compression entries the failure touched, while keeping the earlier
	// entries so www.example.org compresses to example.org at offset 12.
	got = runPackAPI(t, []string{"wa"})
	header := make([]byte, 12)
	header[1] = 1
	chunk := strings.Repeat("A", 255)
	txt := make([]string, 256)
	for i := range txt {
		txt[i] = chunk
	}
	huge := &dns.TXT{
		Hdr: dns.RR_Header{Name: "new.example.org.", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
		Txt: txt,
	}
	sim := simulateWriterMode(true, header, []writerOp{
		{name: "example.org."},
		{rr: huge},
		{name: "www.example.org."},
	}, true)
	if sim.err != dns.ErrBuf {
		t.Fatalf("miekg oversized TXT after name: got %v, want ErrBuf", sim.err)
	}
	wantAtomic := "ok\t" + sim.wireHex + "\t" + strings.Join(sim.offs, ",")
	if got[0] != wantAtomic {
		t.Fatalf("atomic writer rollback:\n want %q\n  got %q", wantAtomic, got[0])
	}

	// Both encode the same second name, but Blood keys compression by decoded
	// label bytes while miekg keys the literal presentation spelling. After
	// "a.", "\\097." is a pointer to offset zero in Blood and a literal in miekg.
	got = runPackAPI(t, []string{writerLine(true, nil, []writerOp{
		{name: "a."},
		{name: `\097.`},
	})})
	if got[0] != "ok\t016100c000\t3,5" {
		t.Fatalf("spelling mismatch writer: got %q, want Blood pointer to offset zero", got[0])
	}
	spell := simulateWriter(true, nil, []writerOp{{name: "a."}, {name: `\097.`}})
	if spell.err != nil || spell.wireHex != "016100016100" || strings.Join(spell.offs, ",") != "3,6" {
		t.Fatalf("miekg spelling mismatch writer: got %+v, want literal second name", spell)
	}
	decoded, next, err := dns.UnpackDomainName([]byte{0x01, 'a', 0x00, 0xc0, 0x00}, 3)
	if err != nil || decoded != "a." || next != 5 {
		t.Fatalf("Blood compressed bytes decode to %q at %d (err %v), want a. at 5", decoded, next, err)
	}
}
