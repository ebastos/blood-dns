package interop

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// runRRApi feeds rr-api-mode lines to the oracle and returns its output
// rows, one per input line.
func runRRApi(t *testing.T, lines []string) []string {
	t.Helper()
	cmd := oracle(t, "rr-api")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rr-api: %.2000s: %v", out, err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(lines) {
		t.Fatalf("want %d rows got %d; oracle output:\n%.2000s", len(lines), len(got), out)
	}
	return got
}

// UnpackRR on valid records, unknown types, compressed owners and RDATA,
// empty UPDATE records, RDLENGTH mismatches, truncation and offsets. The
// divergence buckets are Blood's stricter rules: a forward owner pointer,
// an offset equal to the packet length (where miekg returns a zero-header
// RFC 3597 record) and RDATA cut between fields (where miekg keeps what
// it read and zeros the rest).
func TestUnpackRR(t *testing.T) {
	// Root owner, A IN ttl 60, RDATA 1.2.3.4.
	basic := []byte{0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4}
	cases := []struct {
		packet   []byte
		off      int
		bloodErr string
		bucket   string
	}{
		{packet: basic, off: 0},
		{packet: append([]byte{0xaa, 0xbb}, basic...), off: 2},
		// Compressed owner pointing to "x." at offset 0.
		{packet: []byte{1, 'x', 0, 0xc0, 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4}, off: 3},
		// Compressed RDATA name pointing to "n." at offset 0.
		{packet: []byte{1, 'n', 0, 0, 0, 2, 0, 1, 0, 0, 0, 7, 0, 2, 0xc0, 0}, off: 3},
		// Unknown type 60000, RDATA aa bb cc.
		{packet: []byte{0, 0xea, 0x60, 0, 1, 0, 0, 0, 1, 0, 3, 0xaa, 0xbb, 0xcc}, off: 0},
		// Empty UPDATE forms: A, TXT, ANY and an unknown type, including a
		// real class ANY TTL 0 delete.
		{packet: []byte{0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0}, off: 0},
		{packet: []byte{0, 0, 1, 0, 255, 0, 0, 0, 0, 0, 0}, off: 0},
		{packet: []byte{0, 0, 16, 0, 1, 0, 0, 0, 1, 0, 0}, off: 0},
		{packet: []byte{0, 0, 255, 0, 255, 0, 0, 0, 0, 0, 0}, off: 0},
		{packet: []byte{0, 0xea, 0x60, 0, 1, 0, 0, 0, 1, 0, 0}, off: 0},
		// Trailing octets after the record are ignored.
		{packet: append(append([]byte{}, basic...), 9, 9), off: 0},
		// Truncated header fields, RDATA, and RDLENGTH over the packet.
		{packet: []byte{3, 'a'}, off: 0, bloodErr: "ShortPacket"},
		{packet: []byte{0}, off: 0, bloodErr: "ShortPacket"},
		{packet: basic[:3], off: 0, bloodErr: "ShortPacket"},
		{packet: basic[:5], off: 0, bloodErr: "ShortPacket"},
		{packet: basic[:9], off: 0, bloodErr: "ShortPacket"},
		{packet: basic[:10], off: 0, bloodErr: "ShortPacket"},
		{packet: basic[:11], off: 0, bloodErr: "ShortPacket"},
		{packet: basic[:13], off: 0, bloodErr: "ShortPacket"},
		// RDATA must consume RDLENGTH exactly.
		{packet: []byte{0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 5, 1, 2, 3, 4, 5}, off: 0, bloodErr: "InvalidRecord"},
		{packet: []byte{0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3}, off: 0, bloodErr: "ShortPacket"},
		// Owner pointer rules and a RDATA pointer past the RDATA end.
		{packet: []byte{0xc0, 0}, off: 0, bloodErr: "BadPointer"},
		{packet: []byte{0x40, 0}, off: 0, bloodErr: "InvalidName"},
		{packet: []byte{0, 0, 2, 0, 1, 0, 0, 0, 1, 0, 2, 0xc0, 13, 1, 'x', 0}, off: 0, bloodErr: "BadPointer"},
		// A forward owner pointer: miekg follows it to "x." at offset 16.
		{packet: []byte{0xc0, 16, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4, 1, 'x', 0}, off: 0, bloodErr: "BadPointer", bucket: "forward"},
		// Offset at the packet end: miekg returns a zero-header RFC 3597.
		{packet: basic, off: len(basic), bloodErr: "ShortPacket", bucket: "zero"},
		{packet: []byte{}, off: 0, bloodErr: "ShortPacket", bucket: "zero"},
		// Offset past the packet: miekg errors too.
		{packet: basic, off: len(basic) + 1, bloodErr: "ShortPacket"},
		{packet: basic, off: 1 << 30, bloodErr: "ShortPacket"},
		{packet: basic, off: int(^uint(0) >> 1), bloodErr: "ShortPacket"},
		// MX cut after its preference: miekg keeps Preference 10 and a zero Mx.
		{packet: []byte{0, 0, 15, 0, 1, 0, 0, 0, 1, 0, 2, 0, 10}, off: 0, bloodErr: "ShortPacket", bucket: "partial"},
		// ANY with RDATA is an error on both sides.
		{packet: []byte{0, 0, 255, 0, 255, 0, 0, 0, 0, 0, 1, 7}, off: 0, bloodErr: "InvalidRecord"},
	}
	var lines, want []string
	for i, c := range cases {
		lines = append(lines, fmt.Sprintf("u\t%x\t%d", c.packet, c.off))
		rr, next, err := dns.UnpackRR(c.packet, c.off)
		switch c.bucket {
		case "forward":
			if err != nil || rr.Header().Name != "x." || next != 16 {
				t.Fatalf("case %d: miekg forward pointer gave %v, %d, %v", i, rr, next, err)
			}
			want = append(want, "err\t"+c.bloodErr)
		case "zero":
			if err != nil {
				t.Fatalf("case %d: miekg error %v", i, err)
			}
			h := rr.Header()
			if _, ok := rr.(*dns.RFC3597); !ok || h.Name != "" || h.Rrtype != 0 || h.Class != 0 || h.Ttl != 0 || h.Rdlength != 0 || next != c.off {
				t.Fatalf("case %d: miekg zero-header record = %T %+v next=%d", i, rr, h, next)
			}
			want = append(want, "err\t"+c.bloodErr)
		case "partial":
			mx, ok := rr.(*dns.MX)
			if err != nil || !ok || mx.Preference != 10 || mx.Mx != "" || next != 13 {
				t.Fatalf("case %d: miekg partial MX = %v, %d, %v", i, rr, next, err)
			}
			want = append(want, "err\t"+c.bloodErr)
		default:
			if c.bloodErr != "" {
				if err == nil {
					t.Fatalf("case %d: miekg accepted %v at %d", i, rr, next)
				}
				want = append(want, "err\t"+c.bloodErr)
				continue
			}
			if err != nil {
				t.Fatalf("case %d: miekg error %v", i, err)
			}
			want = append(want, fmt.Sprintf("ok\t%d\t%x", next, rr.String()))
		}
	}
	got := runRRApi(t, lines)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s\n want %q\n  got %q", lines[i], want[i], got[i])
		}
	}
}
