package interop

import (
	"bytes"
	"encoding/hex"
	"fmt"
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
