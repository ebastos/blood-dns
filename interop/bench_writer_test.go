package interop

// Paired with bench/writer.blood: miekg PackRR packing deterministic
// records with a shared compression map, for 1, 10, 100 and 1000 records.
// Each batch allocates its output buffer and a fresh compression map; the
// records and expected output length are prepared before the timed loop.
// TestBenchWriterInputs pins the same length and SHA-256 as the Blood test.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/miekg/dns"
)

func wireWriterText(i int) string {
	group := i / 4
	owner := fmt.Sprintf("h%d.example.org.", group)
	switch i % 4 {
	case 0:
		return fmt.Sprintf("%s 60 IN A 192.0.2.%d", owner, (i%250)+1)
	case 1:
		return fmt.Sprintf("%s 60 IN AAAA 2001:db8::%d", owner, (i%250)+1)
	case 2:
		return fmt.Sprintf("%s 60 IN TXT \"record %d\"", owner, i)
	default:
		return fmt.Sprintf("%s 60 IN MX %d mail%d.example.org.", owner, 10+(group%20), group%8)
	}
}

func wireWriterRecords(tb testing.TB, n int) []dns.RR {
	tb.Helper()
	rrs := make([]dns.RR, 0, n)
	for i := 0; i < n; i++ {
		rr, err := dns.NewRR(wireWriterText(i))
		if err != nil {
			tb.Fatalf("record %d: %v", i, err)
		}
		if rr == nil {
			tb.Fatalf("record %d: nil RR", i)
		}
		rrs = append(rrs, rr)
	}
	return rrs
}

func packWireWriter(records []dns.RR, buf []byte) (int, error) {
	comp := make(map[string]int)
	off := 0
	for _, rr := range records {
		var err error
		off, err = dns.PackRR(rr, buf, off, comp, true)
		if err != nil {
			return off, err
		}
	}
	return off, nil
}

var benchWireWriterSink uint64

const wireWriterHeadroom = 64

type wireWriterCase struct {
	n       int
	wantLen int
	wantSHA string
}

var wireWriterCases = []wireWriterCase{
	{n: 1, wantLen: 30, wantSHA: "4ec8d0025c8238f68d24f836e2bcf5d3cf88e6a2886e14265d11330f24d630bf"},
	{n: 10, wantLen: 238, wantSHA: "e49daf35b2ccc19c4d98eca5cac7eaea52b71ec3ac783372d1b687872bb09dee"},
	{n: 100, wantLen: 2197, wantSHA: "ed6128c925231e08e2aeb72d04d5ffe0b2eacc11c7e26ed0ea8ec3c3a3d29399"},
	{n: 1000, wantLen: 22852, wantSHA: "cd6ce5380de91873144e5ae425f5970e78ae7d07de4bab5e9918eacbc94f40c1"},
}

func TestBenchWriterInputs(t *testing.T) {
	for _, c := range wireWriterCases {
		records := wireWriterRecords(t, c.n)
		if len(records) != c.n {
			t.Errorf("n=%d: got %d records", c.n, len(records))
			continue
		}
		buf := make([]byte, c.wantLen+wireWriterHeadroom)
		gotLen, err := packWireWriter(records, buf)
		if err != nil {
			t.Errorf("n=%d: %v", c.n, err)
			continue
		}
		sum := sha256.Sum256(buf[:gotLen])
		gotSHA := hex.EncodeToString(sum[:])
		if gotLen != c.wantLen || gotLen >= 65535 {
			t.Errorf("n=%d: length %d, want %d (below 65535)", c.n, gotLen, c.wantLen)
		}
		if gotSHA != c.wantSHA {
			t.Errorf("n=%d: sha256 %s, want %s", c.n, gotSHA, c.wantSHA)
		}
	}
}

func benchWireWriter(b *testing.B, n int) {
	records := wireWriterRecords(b, n)
	probe := make([]byte, 65535)
	need, err := packWireWriter(records, probe)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	var acc uint64
	for i := 0; i < b.N; i++ {
		buf := make([]byte, need+wireWriterHeadroom)
		off, err := packWireWriter(records, buf)
		if err != nil {
			b.Fatal(err)
		}
		acc += uint64(off)
	}
	benchWireWriterSink = acc
}

func BenchmarkWireWriter1(b *testing.B)    { benchWireWriter(b, 1) }
func BenchmarkWireWriter10(b *testing.B)   { benchWireWriter(b, 10) }
func BenchmarkWireWriter100(b *testing.B)  { benchWireWriter(b, 100) }
func BenchmarkWireWriter1000(b *testing.B) { benchWireWriter(b, 1000) }
