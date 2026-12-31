package interop

import (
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
