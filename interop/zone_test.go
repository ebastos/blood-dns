package interop

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// zoneRow is one line of the oracle's zone output, or miekg's equivalent:
// a record (wire hex or "packerr", text, comment), "end", or "err".
type zoneRow struct {
	kind, wire, text, comment string
}

// zoneNames are owners and RDATA names: relative, absolute and the origin.
var zoneNames = []string{"@", "www", "a.b", "mail", "x.example.", "ns1.other.", "*.w", "_sip._tcp"}

func zoneName(r *rand.Rand) string { return zoneNames[r.Intn(len(zoneNames))] }

// zoneRecord is a record line with owner, TTL and class each perhaps left
// out (in either order), and perhaps a comment.
func zoneRecord(r *rand.Rand, n int) string {
	var b strings.Builder
	if r.Intn(4) > 0 {
		b.WriteString(zoneName(r))
	}
	b.WriteString([]string{" ", "\t", "  "}[r.Intn(3)])
	ttl := []string{"", "", "60", "1h", "2W"}[r.Intn(5)]
	class := []string{"", "", "IN", "CH"}[r.Intn(4)]
	if r.Intn(2) == 0 {
		ttl, class = class, ttl
	}
	for _, f := range []string{ttl, class} {
		if f != "" {
			b.WriteString(f + " ")
		}
	}
	switch r.Intn(10) {
	case 0:
		fmt.Fprintf(&b, "A 192.0.2.%d", n%256)
	case 1:
		fmt.Fprintf(&b, "AAAA 2001:db8::%x", n)
	case 2:
		b.WriteString("NS " + zoneName(r))
	case 3:
		b.WriteString("CNAME " + zoneName(r))
	case 4:
		fmt.Fprintf(&b, "MX %d %s", n%50, zoneName(r))
	case 5:
		fmt.Fprintf(&b, "TXT \"t %d\" plain", n)
	case 6:
		fmt.Fprintf(&b, "SOA %s %s (\n\t%d ; serial\n\t3600 600\n\t86400 300 )", zoneName(r), zoneName(r), n)
	case 7:
		fmt.Fprintf(&b, "SRV 1 2 %d %s", n, zoneName(r))
	case 8:
		b.WriteString("PTR " + zoneName(r))
	default:
		fmt.Fprintf(&b, "A ( 198.51.100.%d )", n%256)
	}
	if r.Intn(3) == 0 {
		fmt.Fprintf(&b, " ; note %d", n)
	}
	return b.String()
}

// zoneLines is a zone body: records, blank lines, comments and directives,
// with $INCLUDE lines drawn from includes.
func zoneLines(r *rand.Rand, n int, includes []string) string {
	var lines []string
	for i := 0; i < n; i++ {
		switch k := r.Intn(14); {
		case k == 0:
			lines = append(lines, "")
		case k == 1:
			lines = append(lines, "; just a comment")
		case k == 2:
			lines = append(lines, "$TTL "+[]string{"300", "1d", "0", "4294967295"}[r.Intn(4)])
		case k == 3:
			lines = append(lines, "$ORIGIN "+[]string{"sub", "other.example.", "a.b.c.", "@"}[r.Intn(4)])
		case k == 4 && len(includes) > 0:
			lines = append(lines, "$INCLUDE "+includes[r.Intn(len(includes))]+[]string{"", " inc.example.", " rel", " @", "\t; c"}[r.Intn(5)])
		case k == 5:
			lines = append(lines, zoneGenerate(r, includes))
		default:
			lines = append(lines, zoneRecord(r, r.Intn(1000)))
		}
	}
	return strings.Join(lines, "\n") + []string{"\n", "", "\n\n"}[r.Intn(3)]
}

// zoneGenerate is a $GENERATE line: ranges good and bad, and owners and
// RDATA with modifiers, escapes and directives, some of them bad.
func zoneGenerate(r *rand.Rand, includes []string) string {
	ranges := []string{"1-3", "0-4/2", "+1-2", "7-7", "1-4/3", "0-65535/65535", "0-65536", "3-1", "1-", "-1-2", "1-2/0", "1-2/", "x", "1-2-3"}
	owners := []string{"g$", "${1,3,x}.h", "@", "${-1}x", "a$.b.", "x\\$", "$$y$", "", "${0,2,X}-${2,0,o}", "z${1", "w${-2}", "v${1,256}", "u${0,1,n}", "t${2147483647}"}
	rdata := []string{"A 192.0.2.$", "TXT \"v $ ${1,4,d}\" \\$ \\\\x", "CNAME c${2}", "PTR p$.example.", "MX $ m${0,3}", "A 192.0.2.${250}",
		"TXT ${1,2,q}", "AAAA 2001:db8::${0,4,x}", "A ( 192.0.2.$\n )", "TXT x\\", "A 192.0.2.1 ${,}", "A 192.0.2.${x}"}
	var b strings.Builder
	b.WriteString("$GENERATE " + ranges[r.Intn(len(ranges))] + " ")
	switch r.Intn(10) {
	case 0:
		b.WriteString("\\$ORIGIN o$.g.")
	case 1:
		b.WriteString("\\$TTL $")
	case 2:
		b.WriteString("\\$GENERATE 1-2 n A 192.0.2.1")
	case 3:
		if len(includes) > 0 {
			b.WriteString("\\$INCLUDE " + includes[r.Intn(len(includes))] + []string{"", " o$"}[r.Intn(2)])
			break
		}
		fallthrough
	default:
		b.WriteString(owners[r.Intn(len(owners))] + " ")
		for _, f := range [][]string{{"", "", "60 ", "1h "}, {"", "", "IN ", "CH "}} {
			b.WriteString(f[r.Intn(len(f))])
		}
		b.WriteString(rdata[r.Intn(len(rdata))])
	}
	if r.Intn(4) == 0 {
		b.WriteString(" ; gen")
	}
	return b.String()
}

func zoneMutate(r *rand.Rand, s string) string {
	b := []byte(s)
	alphabet := " \t\n;()\"$@.a1{},"
	for n := 1 + r.Intn(3); n > 0; n-- {
		switch r.Intn(3) {
		case 0:
			if len(b) > 0 {
				i := r.Intn(len(b))
				b = append(b[:i], b[i+1:]...)
			}
		case 1:
			i := r.Intn(len(b) + 1)
			b = append(b[:i], append([]byte{alphabet[r.Intn(len(alphabet))]}, b[i:]...)...)
		default:
			if len(b) > 0 {
				b[r.Intn(len(b))] = alphabet[r.Intn(len(alphabet))]
			}
		}
	}
	return string(b)
}

// goZone parses file with miekg's ZoneParser, includes allowed.
func goZone(file, origin string, ttl int) []zoneRow {
	f, err := os.Open(file)
	if err != nil {
		return []zoneRow{{kind: "openerr"}}
	}
	defer f.Close()
	zp := dns.NewZoneParser(f, origin, file)
	if ttl >= 0 {
		zp.SetDefaultTTL(uint32(ttl))
	}
	zp.SetIncludeAllowed(true)
	var rows []zoneRow
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		wire, perr := packAnswer(rr)
		if perr != nil {
			wire = "packerr"
		}
		rows = append(rows, zoneRow{"rr", wire, rr.String(), zp.Comment()})
	}
	if err := zp.Err(); err != nil {
		return append(rows, zoneRow{kind: "err", text: err.Error()})
	}
	return append(rows, zoneRow{kind: "end"})
}

func bloodZone(t *testing.T, file, origin string, ttl int) []zoneRow {
	ttlArg := "-"
	if ttl >= 0 {
		ttlArg = fmt.Sprint(ttl)
	}
	cmd := oracle(t, "zone")
	cmd.Stdin = strings.NewReader(hex.EncodeToString([]byte(file)) + "\n" + hex.EncodeToString([]byte(origin)) + "\n" + ttlArg + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("zone: %s: %v", out, err)
	}
	var rows []zoneRow
	unhex := func(s string) string {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("zone: bad hex %q", s)
		}
		return string(b)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		f := strings.Split(line, "\t")
		switch {
		case f[0] == "rr" && len(f) == 4:
			rows = append(rows, zoneRow{"rr", f[1], unhex(f[2]), unhex(f[3])})
		case f[0] == "err" && len(f) == 2:
			rows = append(rows, zoneRow{kind: "err", text: unhex(f[1])})
		case f[0] == "end" || f[0] == "openerr":
			rows = append(rows, zoneRow{kind: f[0]})
		default:
			t.Fatalf("zone: bad row %q", line)
		}
	}
	return rows
}

// zoneErrorBucket names a known divergence between Blood's error text and
// miekg's, or returns "".
func zoneErrorBucket(blood string, gold zoneRow) string {
	_, rest, _ := strings.Cut(blood, ": dns: ")
	msg, _, _, _, ok := splitError("dns: " + rest)
	if ok && strings.HasPrefix(msg, "failed to open `") && strings.HasSuffix(msg, ": is a directory") && gold.kind == "err" {
		// miekg opens a directory and fails reading it, with Go's bare
		// read error; Blood fails to open it (an API.md divergence).
		if path := msg[strings.LastIndex(msg, "open ")+len("open ") : len(msg)-len(": is a directory")]; gold.text == "read "+path+": is a directory" {
			return "include directory"
		}
	}
	return ""
}

func TestZoneParser(t *testing.T) {
	r := rand.New(rand.NewSource(41))
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Included files: relative to the including file (sub/inner.zone
	// includes ../leaf.zone), absolute, missing, and one including itself
	// past the depth limit.
	write("leaf.zone", "leaf A 192.0.2.250 ; from leaf\n$TTL 77\nleaf2 TXT x\n")
	write("sub/inner.zone", "$ORIGIN inner\nin1 A 192.0.2.251\n$INCLUDE ../leaf.zone\n in2 MX 5 @\n")
	write("loop.zone", "l A 192.0.2.252\n$INCLUDE loop.zone\n")
	write("bad.zone", "b A 192.0.2.253\nb2 A 300.1.1.1\n")
	// No owner on the first line: an included file starts with none.
	write("blank.zone", "\tA 192.0.2.249 ; blank\nk A 192.0.2.248\n")
	includes := []string{"leaf.zone", "sub/inner.zone", filepath.Join(dir, "leaf.zone"), "missing.zone", "loop.zone", "bad.zone", "sub/../leaf.zone", "./sub//inner.zone", "sub", "blank.zone", "blank.zone", dir + "//sub/../no/missing.zone"}
	origins := []string{"example.", "example", "", "a.b.", "example.", "a.b."}
	counts, errs := map[string]int{}, map[string]int{}
	cases := 400
	for i := 0; i < cases; i++ {
		body := zoneLines(r, 1+r.Intn(12), includes)
		if r.Intn(2) == 0 {
			body = zoneMutate(r, body)
		}
		file := write(fmt.Sprintf("z%d.zone", i), body)
		origin := origins[r.Intn(len(origins))]
		if r.Intn(40) == 0 {
			// A bad origin fails at once, so it is rare.
			origin = ".."
		}
		ttl := []int{-1, -1, 3600, 0}[r.Intn(4)]
		gold := goZone(file, origin, ttl)
		blood := bloodZone(t, file, origin, ttl)
		show := func() string { return fmt.Sprintf("zone %q origin %q ttl %d", body, origin, ttl) }
		for j := 0; j < len(gold) || j < len(blood); j++ {
			if j >= len(gold) || j >= len(blood) {
				t.Errorf("%s: rows\n want %v\n  got %v", show(), gold, blood)
				break
			}
			g, b := gold[j], blood[j]
			if g.kind != b.kind {
				if b.kind == "err" {
					if bucket := zoneErrorBucket(b.text, g); bucket != "" {
						counts[bucket]++
						break
					}
				}
				t.Errorf("%s: row %d\n want %+v\n  got %+v", show(), j, g, b)
				break
			}
			switch g.kind {
			case "rr":
				counts["record"]++
				switch {
				case g.wire == b.wire:
				case strings.HasPrefix(g.text, "\t") && b.wire == "packerr":
					// No owner: miekg packs the empty name as the root.
					counts["empty owner"]++
				default:
					t.Errorf("%s: row %d wire\n want %s\n  got %s", show(), j, g.wire, b.wire)
				}
				if g.text != b.text {
					t.Errorf("%s: row %d text\n want %q\n  got %q", show(), j, g.text, b.text)
				}
				if g.comment != b.comment {
					t.Errorf("%s: row %d comment\n want %q\n  got %q", show(), j, g.comment, b.comment)
				}
			case "err":
				if g.text == b.text {
					_, rest, _ := strings.Cut(g.text, ": dns: ")
					msg, _, _, _, _ := splitError("dns: " + rest)
					if i := strings.Index(msg, "`"); i >= 0 {
						msg = msg[:i]
					}
					errs[msg]++
					counts["error"]++
				} else if bucket := zoneErrorBucket(b.text, g); bucket != "" {
					counts[bucket]++
				} else {
					t.Errorf("%s: error\n want %s\n  got %s", show(), g.text, b.text)
				}
			default:
				counts[g.kind]++
			}
		}
	}
	t.Logf("%d zones: %v", cases, counts)
	t.Logf("errors: %v", errs)
}
