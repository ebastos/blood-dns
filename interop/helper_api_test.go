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
