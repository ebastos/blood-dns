package interop

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/miekg/dns"
)

// ccSpaces separate fields: Go's unicode.IsSpace characters.
var ccSpaces = []string{" ", "\t", "\v", "\f", "\r", "\u0085", "\u00a0", "\u1680", "\u2000", "\u2005", "\u200a", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000"}

// ccNotSpaces look like separators, or are octets near them, but are not
// white space to Go.
var ccNotSpaces = []string{"\u200b", "\ufeff", "\u180e", "\u2060", "\xc2", "\xe2\x80", "\xe2\x80\x8b", "\xe1\x9a", "\xe3\x80", "\xa0", "\x85", "\x00", "\x1c"}

var ccKeywords = []string{"nameserver", "nameserver", "nameserver", "domain", "search", "search", "options", "options", "options"}

// ccOthers are first fields that skip the line.
var ccOthers = []string{"NAMESERVER", "nameservers", "Search", "#", ";", "#nameserver", "sortlist", "x"}

var ccValues = []string{"192.0.2.1", "2001:db8::1", "[::1]:53", "127.0.0.53", "example.com", "example.com.", ".", "a\\.b", "#x", ";x", "ü.example", "local", "a..b", "x\\\\.", "\u00e9t\u00e9.example.", "*", "1"}

var ccNumbers = []string{"", "+", "-", "0", "1", "2", "15", "16", "-1", "+3", "007", "1x", "x", "3:4", "+-3", " ", "9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809", "18446744073709551615", "18446744073709551616", "99999999999999999999x", "9999999999999999999x", "-99999999999999999999", "1_000", "0x10", "\u0661"}

var ccOptions = []string{"ndots:", "timeout:", "attempts:", "ndots:", "timeout:", "attempts:", "NDOTS:", "ndots", "rotate", "edns0", "inet6", "attempts", "timeout:"}

var ccNames = []string{"", ".", "www", "www.", "a.b", "a.b.c.d", "a\\.b", "a\\.", "x\\\\.", "ü.example", "a..b", "..", "\\.", "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p"}

func ccSep(r *rand.Rand) string {
	if r.Intn(5) > 0 {
		return []string{" ", " ", "\t", "  "}[r.Intn(4)]
	}
	var b strings.Builder
	for i, n := 0, 1+r.Intn(3); i < n; i++ {
		b.WriteString(pick(r, ccSpaces))
	}
	return b.String()
}

func ccField(r *rand.Rand, words []string) string {
	w := pick(r, words)
	if r.Intn(8) == 0 {
		// Glue a non-space somewhere into it.
		at := r.Intn(len(w) + 1)
		w = w[:at] + pick(r, ccNotSpaces) + w[at:]
	}
	return w
}

func ccNumber(r *rand.Rand) string {
	if r.Intn(4) > 0 {
		return pick(r, ccNumbers)
	}
	var b strings.Builder
	if r.Intn(3) == 0 {
		b.WriteString([]string{"+", "-"}[r.Intn(2)])
	}
	for i, n := 0, 1+r.Intn(24); i < n; i++ {
		b.WriteByte(byte('0' + r.Intn(10)))
	}
	if r.Intn(5) == 0 {
		b.WriteString(pick(r, []string{"x", ":", ".", "-"}))
	}
	return b.String()
}

func ccLine(r *rand.Rand) string {
	var b strings.Builder
	if r.Intn(6) == 0 {
		b.WriteString(ccSep(r))
	}
	if r.Intn(12) == 0 {
		return b.String()
	}
	kw := ccField(r, ccKeywords)
	if r.Intn(5) == 0 {
		kw = ccField(r, ccOthers)
	}
	b.WriteString(kw)
	// Mostly one or more fields after the keyword; none one time in 8.
	n := 1 + r.Intn(3)
	if kw == "options" {
		n = 1 + r.Intn(5)
	}
	if r.Intn(8) == 0 {
		n = 0
	}
	for i := 0; i < n; i++ {
		b.WriteString(ccSep(r))
		switch {
		case kw == "options" || (r.Intn(6) == 0):
			o := pick(r, ccOptions)
			if strings.HasSuffix(o, ":") {
				o += ccNumber(r)
			}
			b.WriteString(o)
		default:
			b.WriteString(ccField(r, ccValues))
		}
	}
	if r.Intn(5) == 0 {
		b.WriteString(ccSep(r))
	}
	return b.String()
}

// ccLong is a nameserver line of n octets.
func ccLong(n int) string { return "nameserver " + strings.Repeat("y", n-11) }

func ccText(r *rand.Rand) string {
	var b strings.Builder
	// One text in 20 is empty; the rest have 1 to 8 lines.
	lines := 0
	if r.Intn(20) > 0 {
		lines = 1 + r.Intn(8)
	}
	for i := 0; i < lines; i++ {
		if i > 0 {
			b.WriteString(pick(r, []string{"\n", "\n", "\n", "\r\n", "\r\r\n"}))
		}
		if r.Intn(60) == 0 {
			// Around bufio.Scanner's 64 KiB limit, a CR counted.
			n := 65534 + r.Intn(4)
			if r.Intn(2) == 0 {
				b.WriteString(ccLong(n-1) + "\r")
			} else {
				b.WriteString(ccLong(n))
			}
			continue
		}
		b.WriteString(ccLine(r))
	}
	if r.Intn(4) > 0 {
		b.WriteString("\n")
	}
	return b.String()
}

// ccFieldAt reports whether the whole field bad starts at offset at of text:
// at a line start or after white space, and followed by white space, a line
// end or the end of the text.
func ccFieldAt(text string, at int, bad string) bool {
	if at < 0 || at+len(bad) > len(text) || text[at:at+len(bad)] != bad {
		return false
	}
	if at > 0 {
		r, _ := utf8.DecodeLastRuneInString(text[:at])
		if r != '\n' && !unicode.IsSpace(r) {
			return false
		}
	}
	if rest := text[at+len(bad):]; rest != "" {
		r, _ := utf8.DecodeRuneInString(rest)
		return unicode.IsSpace(r)
	}
	return true
}

func ccHexList(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = hex.EncodeToString([]byte(s))
	}
	return fmt.Sprintf("%d:%s", len(items), strings.Join(parts, ","))
}

type ccCase struct {
	text  string
	names []string
	c     *dns.ClientConfig
	bad   string // the first server or search name that is not UTF-8
}

func (c ccCase) want() string {
	lists := make([]string, len(c.names))
	for i, n := range c.names {
		lists[i] = ccHexList(c.c.NameList(n))
	}
	return fmt.Sprintf("ok\t%s\t%s\t%s\t%d\t%d\t%d\t%s", ccHexList(c.c.Servers), ccHexList(c.c.Search), c.c.Port, c.c.Ndots, c.c.Timeout, c.c.Attempts, strings.Join(lists, ";"))
}

func ccCorpus(r *rand.Rand, n int) []ccCase {
	var cases []ccCase
	for len(cases) < n {
		text := ccText(r)
		c, err := dns.ClientConfigFromReader(strings.NewReader(text))
		if err != nil {
			panic(err)
		}
		cs := ccCase{text: text, c: c}
		for _, s := range append(append([]string{}, c.Servers...), c.Search...) {
			if !utf8.ValidString(s) {
				cs.bad = s
				break
			}
		}
		for i, n := 0, r.Intn(4); i < n; i++ {
			cs.names = append(cs.names, pick(r, ccNames))
		}
		cases = append(cases, cs)
	}
	return cases
}

func TestClientConfig(t *testing.T) { testClientConfig(t, 81) }

func testClientConfig(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	cases := ccCorpus(r, 600)
	var in bytes.Buffer
	for _, c := range cases {
		hexNames := make([]string, len(c.names))
		for i, n := range c.names {
			hexNames[i] = "x" + hex.EncodeToString([]byte(n))
		}
		fmt.Fprintf(&in, "%x\t%s\n", c.text, strings.Join(hexNames, ","))
	}
	cmd := oracle(t, "clientconfig")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(cases) {
		t.Fatalf("%d rows for %d cases", len(rows), len(cases))
	}
	counts := map[string]int{}
	for i, c := range cases {
		got := rows[i]
		if c.bad != "" {
			// A str is UTF-8: Blood fails at the first server or search
			// name that is not (README).
			at, err := strconv.Atoi(strings.TrimPrefix(got, "malformed "))
			if !strings.HasPrefix(got, "malformed ") || err != nil || !ccFieldAt(c.text, at, c.bad) {
				t.Errorf("%q: want malformed at %q, got %.200s", c.text, c.bad, got)
			}
			counts["not UTF-8"]++
			continue
		}
		if want := c.want(); got != want {
			t.Errorf("%q names %q\n want %.300s\n  got %.300s", c.text, c.names, want, got)
			continue
		}
		switch {
		case strings.Contains(c.text, strings.Repeat("y", 65000)):
			kept := false
			for _, s := range c.c.Servers {
				kept = kept || len(s) > 65000
			}
			counts[fmt.Sprintf("long line, kept %v", kept)]++
		case len(c.c.Servers)+len(c.c.Search) > 0:
			counts["names"]++
		case c.c.Ndots != 1 || c.c.Timeout != 5 || c.c.Attempts != 2:
			counts["options only"]++
		default:
			counts["defaults"]++
		}
	}
	t.Logf("%d cases: %v", len(cases), counts)
}
