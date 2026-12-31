package interop

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// TestEdnsAPIOptVersionZAccessors compares Blood's OPT version and Z
// accessors with miekg's on edge-case and random TTLs. A row sets one field
// and reports the value before, the value after, and the resulting TTL, so
// preserving every adjacent bit is checked directly against miekg.
func TestEdnsAPIOptVersionZAccessors(t *testing.T) {
	r := rand.New(rand.NewSource(20261231))
	ttls := []uint32{0, 1, 0x7fff, 0x8000, 0xffff, 0x010000, 0x00ff0000, 0xff000000,
		0x80000000, 0xffffffff, 0xab12cdef, 0x55aa55aa}
	var in strings.Builder
	var want []string
	addVersion := func(ttl uint32, v uint8) {
		fmt.Fprintf(&in, "version\t%d\t%d\n", ttl, v)
		opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 512, Ttl: ttl}}
		before := opt.Version()
		opt.SetVersion(v)
		want = append(want, fmt.Sprintf("%d\t%d\t%d", before, opt.Version(), opt.Hdr.Ttl))
	}
	addZ := func(ttl uint32, z uint16) {
		fmt.Fprintf(&in, "z\t%d\t%d\n", ttl, z)
		opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 512, Ttl: ttl}}
		before := opt.Z()
		opt.SetZ(z)
		want = append(want, fmt.Sprintf("%d\t%d\t%d", before, opt.Z(), opt.Hdr.Ttl))
	}
	for _, ttl := range ttls {
		for _, v := range []uint8{0, 1, 2, 0x12, 0x7f, 0x80, 0xfe, 0xff} {
			addVersion(ttl, v)
		}
		for _, z := range []uint16{0, 1, 0x7ffe, 0x7fff, 0x8000, 0x9234, 0xffff} {
			addZ(ttl, z)
		}
	}
	for i := 0; i < 1000; i++ {
		ttl := r.Uint32()
		if r.Intn(4) == 0 {
			ttl &^= 1 << uint(r.Intn(32))
		}
		if r.Intn(2) == 0 {
			addVersion(ttl, uint8(r.Intn(256)))
		} else {
			addZ(ttl, uint16(r.Intn(65536)))
		}
	}

	cmd := oracle(t, "edns-api")
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("edns-api: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(want) {
		t.Fatalf("want %d rows got %d; oracle output:\n%s", len(want), len(rows), out)
	}
	for i, w := range want {
		if rows[i] != w {
			t.Errorf("row %d: want %q, got %q", i, w, rows[i])
		}
	}
}

func ednsAPIDaysInMonth(year, month int) int {
	days := [...]int{0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if month == 2 && year%4 == 0 && (year%100 != 0 || year%400 == 0) {
		return 29
	}
	return days[month]
}

// TestEdnsAPIStringToTime compares Blood's string_to_time with miekg's
// StringToTime on calendar and RFC 1982 rollover cases, invalid dates and
// times, fractional seconds, near-valid mutations and random strings. Each
// success also checks TimeToString of the returned u32, so both directions
// of the miekg pair are compared.
func TestEdnsAPIStringToTime(t *testing.T) {
	r := rand.New(rand.NewSource(202612312))
	cases := []string{
		"20120525134203", "19700101000000", "20380119031408", "22680119031408",
		"19010101121212", "19210101121212", "19500101121212", "19690101000000",
		"29210101121212", "00000101000000", "99991231235959",
		"21060207062815", "21060207062816",
		"20240101000000", "20231231235959", "20240229000000", "20000229000000",
		"19000229000000", "20230229000000", "20240431000000", "20241301000000",
		"20240001000000", "20240101240000", "20240101006000", "20240101000060",
		"20240101000000.5", "20240101000000,5", "20240101000000.1234567890123",
		"20240101000000.", "20240101000000,", "20240101000000.x", "20240101000000.0a",
		"202401010000001", "2024010100000", "202401010000", "20240101000000x",
		"1704067200", "2024-01-01", "20240101000000é", "", "x",
	}
	for i := 0; i < 250; i++ {
		y := r.Intn(10000)
		m := 1 + r.Intn(12)
		d := 1 + r.Intn(ednsAPIDaysInMonth(y, m))
		h := r.Intn(24)
		mi := r.Intn(60)
		sec := r.Intn(60)
		s := fmt.Sprintf("%04d%02d%02d%02d%02d%02d", y, m, d, h, mi, sec)
		if r.Intn(3) == 0 {
			if r.Intn(2) == 0 {
				s += "."
			} else {
				s += ","
			}
			for j := 0; j < 1+r.Intn(15); j++ {
				s += fmt.Sprint(r.Intn(10))
			}
		}
		cases = append(cases, s)
	}
	alphabet := "0123456789.,-+ abcXYZ"
	for i := 0; i < 250; i++ {
		b := []byte(fmt.Sprintf("%04d%02d%02d%02d%02d%02d",
			r.Intn(10000), 1+r.Intn(12), 1+r.Intn(28), r.Intn(24), r.Intn(60), r.Intn(60)))
		k := r.Intn(len(b))
		b[k] = alphabet[r.Intn(len(alphabet))]
		if r.Intn(4) == 0 {
			b = append(b, alphabet[r.Intn(len(alphabet))])
		}
		cases = append(cases, string(b))
	}
	for i := 0; i < 250; i++ {
		b := make([]byte, r.Intn(22))
		for j := range b {
			b[j] = alphabet[r.Intn(len(alphabet))]
		}
		cases = append(cases, string(b))
	}

	wantLine := func(s string) string {
		v, err := dns.StringToTime(s)
		if err != nil {
			return "err"
		}
		return fmt.Sprintf("ok\t%d\t%s", v, dns.TimeToString(v))
	}
	var in strings.Builder
	var want []string
	for _, s := range cases {
		fmt.Fprintf(&in, "time\t%s\n", hex.EncodeToString([]byte(s)))
		want = append(want, wantLine(s))
	}
	cmd := oracle(t, "edns-api")
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("edns-api: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(want) {
		t.Fatalf("want %d rows got %d; oracle output:\n%s", len(want), len(rows), out)
	}
	for i, w := range want {
		if rows[i] != w {
			t.Errorf("case %q: want %q, got %q", cases[i], w, rows[i])
		}
	}
}
