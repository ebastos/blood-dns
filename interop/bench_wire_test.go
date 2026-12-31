package interop

// miekg v1.1.57 on the standalone wire fixtures in bench/wire.blood, for
// comparison with the blood benchmarks. The inputs are read from the Blood
// source so the two sides cannot drift. TestBenchWireInputs and
// TestBenchWireNames run in the normal interop suite; the benchmarks have no
// thresholds.
//
// Allocation labels for the comparative baselines: Go reuses a preallocated
// buffer for PackDomainName/PackRR and a reusable RFC3597 receiver for
// ToRFC3597, while Blood allocates a fresh Vec for pack_domain_name and
// RR.pack(false) and a fresh RR for to_rfc3597. Unpack and Len allocation
// follows each library's public API on both sides.

import (
	"bytes"
	"encoding/hex"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

type wireBenchInputs struct {
	domainShort, domainLong, domainEscaped, domainMax string
	compressed                                        []byte
	compressedOffset                                  int
	rrA, rrAAAA, rrMX, rrTXT, rrSOA                   dns.RR
	rrDNSKEY, rrHTTPS                                 dns.RR
}

func loadWireBench(tb testing.TB) wireBenchInputs {
	tb.Helper()
	src, err := os.ReadFile("../bench/wire.blood")
	if err != nil {
		tb.Fatal(err)
	}
	s := string(src)
	str := func(name string) string {
		plain := regexp.MustCompile(`(?m)^pub const ` + name + `: str = "([^"\\]*)"$`).FindStringSubmatch(s)
		if plain != nil {
			return plain[1]
		}
		raw := regexp.MustCompile(`(?m)^pub const ` + name + `: str = r#"(.*)"#$`).FindStringSubmatch(s)
		if raw == nil {
			tb.Fatalf("no str const %s in bench/wire.blood", name)
		}
		return raw[1]
	}
	offMatch := regexp.MustCompile(`(?m)^pub const WIRE_COMPRESSED_NAME_OFFSET: u64 = ([0-9]+)$`).FindStringSubmatch(s)
	if offMatch == nil {
		tb.Fatal("no WIRE_COMPRESSED_NAME_OFFSET in bench/wire.blood")
	}
	off, err := strconv.Atoi(offMatch[1])
	if err != nil {
		tb.Fatal(err)
	}
	compressed, err := hex.DecodeString(str("WIRE_COMPRESSED_NAME_HEX"))
	if err != nil {
		tb.Fatal(err)
	}
	rr := func(name string) dns.RR {
		r, err := dns.NewRR(str(name))
		if err != nil {
			tb.Fatalf("%s: %v", name, err)
		}
		return r
	}
	return wireBenchInputs{
		domainShort:      str("WIRE_DOMAIN_SHORT"),
		domainLong:       str("WIRE_DOMAIN_LONG"),
		domainEscaped:    str("WIRE_DOMAIN_ESCAPED"),
		domainMax:        str("WIRE_DOMAIN_MAX"),
		compressed:       compressed,
		compressedOffset: off,
		rrA:              rr("WIRE_RR_A"),
		rrAAAA:           rr("WIRE_RR_AAAA"),
		rrMX:             rr("WIRE_RR_MX"),
		rrTXT:            rr("WIRE_RR_TXT"),
		rrSOA:            rr("WIRE_RR_SOA"),
		rrDNSKEY:         rr("WIRE_RR_DNSKEY"),
		rrHTTPS:          rr("WIRE_RR_HTTPS"),
	}
}

func wireBenchPack(tb testing.TB, rr dns.RR) []byte {
	tb.Helper()
	buf := make([]byte, 131072)
	n, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		tb.Fatalf("PackRR(%s): %v", rr, err)
	}
	return append([]byte(nil), buf[:n]...)
}

func TestBenchWireInputs(t *testing.T) {
	in := loadWireBench(t)
	buf := make([]byte, 512)
	for _, tc := range []struct {
		name    string
		wireLen int
	}{
		{in.domainShort, 13},
		{in.domainLong, 90},
		{in.domainEscaped, 16},
		{in.domainMax, 255},
	} {
		n, err := dns.PackDomainName(tc.name, buf, 0, nil, false)
		if err != nil {
			t.Fatalf("PackDomainName(%q): %v", tc.name, err)
		}
		if n != tc.wireLen {
			t.Fatalf("PackDomainName(%q) = %d bytes, want %d", tc.name, n, tc.wireLen)
		}
		wire := append([]byte(nil), buf[:n]...)
		got, next, err := dns.UnpackDomainName(wire, 0)
		if err != nil || next != n || got != tc.name {
			t.Fatalf("UnpackDomainName(%q) = %q, %d, %v; want %q, %d", tc.name, got, next, err, tc.name, n)
		}
	}
	if len(in.domainMax) != 254 {
		t.Fatalf("max name presentation length = %d, want 254", len(in.domainMax))
	}

	if len(in.compressed) != 25 || in.compressedOffset != 19 {
		t.Fatalf("compressed fixture: %d bytes at offset %d, want 25 at 19", len(in.compressed), in.compressedOffset)
	}
	if got, next, err := dns.UnpackDomainName(in.compressed, 0); err != nil || got != "example.org." || next != 13 {
		t.Fatalf("compressed fixture plain at 0: %q, %d, %v", got, next, err)
	}
	if got, next, err := dns.UnpackDomainName(in.compressed, 13); err != nil || got != "www.example.org." || next != 19 {
		t.Fatalf("compressed fixture at 13: %q, %d, %v", got, next, err)
	}
	if got, next, err := dns.UnpackDomainName(in.compressed, in.compressedOffset); err != nil || got != "api.www.example.org." || next != len(in.compressed) {
		t.Fatalf("compressed fixture at %d: %q, %d, %v", in.compressedOffset, got, next, err)
	}

	for _, tc := range []struct {
		name string
		rr   dns.RR
		want uint16
	}{
		{"WIRE_RR_A", in.rrA, dns.TypeA},
		{"WIRE_RR_AAAA", in.rrAAAA, dns.TypeAAAA},
		{"WIRE_RR_MX", in.rrMX, dns.TypeMX},
		{"WIRE_RR_TXT", in.rrTXT, dns.TypeTXT},
		{"WIRE_RR_SOA", in.rrSOA, dns.TypeSOA},
		{"WIRE_RR_DNSKEY", in.rrDNSKEY, dns.TypeDNSKEY},
		{"WIRE_RR_HTTPS", in.rrHTTPS, dns.TypeHTTPS},
	} {
		hdr := tc.rr.Header()
		if hdr.Rrtype != tc.want {
			t.Fatalf("%s parsed as type %d, want %d", tc.name, hdr.Rrtype, tc.want)
		}
		wire := wireBenchPack(t, tc.rr)
		wantLen := len(wire)
		if tc.want == dns.TypeDNSKEY {
			// miekg's DNSKEY len uses base64.StdEncoding.DecodedLen, which
			// counts the two "=" padding characters of this 64-byte key;
			// PackRR emits the 64 decoded bytes. Blood's Len is exact.
			wantLen += 2
		}
		if n := dns.Len(tc.rr); n != wantLen {
			t.Fatalf("Len(%s) = %d, want %d (PackRR = %d)", tc.name, n, wantLen, len(wire))
		}
		back, next, err := dns.UnpackRR(wire, 0)
		if err != nil {
			t.Fatalf("UnpackRR(%s): %v", tc.name, err)
		}
		if next != len(wire) {
			t.Fatalf("UnpackRR(%s) next = %d, want %d", tc.name, next, len(wire))
		}
		bh := back.Header()
		if bh.Name != hdr.Name || bh.Rrtype != hdr.Rrtype || bh.Class != hdr.Class || bh.Ttl != hdr.Ttl {
			t.Fatalf("UnpackRR(%s) header = %+v, want %+v", tc.name, *bh, *hdr)
		}
		if repacked := wireBenchPack(t, back); !bytes.Equal(repacked, wire) {
			t.Fatalf("UnpackRR(%s) repacks to %x, want %x", tc.name, repacked, wire)
		}
	}

	rr := in.rrSOA
	wire := wireBenchPack(t, rr)
	_, ownerEnd, err := dns.UnpackDomainName(wire, 0)
	if err != nil {
		t.Fatal(err)
	}
	off := ownerEnd + 10
	if off > len(wire) || len(wire)-off > 65535 {
		t.Fatalf("SOA rdata offset %d in %d-byte wire", off, len(wire))
	}
	h := *rr.Header()
	h.Rdlength = uint16(len(wire) - off)
	back, next, err := dns.UnpackRRWithHeader(h, wire, off)
	if err != nil {
		t.Fatalf("UnpackRRWithHeader(SOA): %v", err)
	}
	bh := back.Header()
	if next != len(wire) || bh.Name != h.Name || bh.Rrtype != dns.TypeSOA || bh.Class != h.Class || bh.Ttl != h.Ttl {
		t.Fatalf("UnpackRRWithHeader(SOA) = %s, %d; want %s, %d", back, next, rr, len(wire))
	}
	if repacked := wireBenchPack(t, back); !bytes.Equal(repacked, wire) {
		t.Fatalf("UnpackRRWithHeader(SOA) repacks to %x, want %x", repacked, wire)
	}

	var rfc dns.RFC3597
	if err := rfc.ToRFC3597(in.rrMX); err != nil {
		t.Fatalf("ToRFC3597(MX): %v", err)
	}
	hdr := in.rrMX.Header()
	if rfc.Hdr.Name != hdr.Name || rfc.Hdr.Rrtype != dns.TypeMX || rfc.Hdr.Class != hdr.Class || rfc.Hdr.Ttl != hdr.Ttl {
		t.Fatalf("ToRFC3597(MX) header = %+v, want %+v", rfc.Hdr, *hdr)
	}
	const wantMX = "000a046d61696c076578616d706c65036f726700"
	if rfc.Rdata != wantMX || rfc.Hdr.Rdlength != 20 {
		t.Fatalf("ToRFC3597(MX) rdata = %q, rdlength = %d; want %q, 20", rfc.Rdata, rfc.Hdr.Rdlength, wantMX)
	}
}

func TestBenchWireNames(t *testing.T) {
	bloodSrc, err := os.ReadFile("../bench/wire.blood")
	if err != nil {
		t.Fatal(err)
	}
	goSrc, err := os.ReadFile("bench_wire_test.go")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"packdomainshort": true, "packdomainlong": true, "packdomainescaped": true,
		"packdomainmax": true, "unpackdomainplain": true,
		"unpackdomainsimplepointer": true, "unpackdomainnestedpointer": true,
		"packrra": true, "unpackrra": true, "packrraaaa": true, "unpackrraaaa": true,
		"packrrmx": true, "unpackrrmx": true, "packrrtxt": true, "unpackrrtxt": true,
		"packrrsoa": true, "unpackrrsoa": true, "packrrdnskey": true, "unpackrrdnskey": true,
		"packrrhttps": true, "unpackrrhttps": true, "unpackrrwithheader": true,
		"rrlen": true, "rrtorfc3597": true,
	}
	collect := func(src, re string, trim string) map[string]bool {
		names := map[string]bool{}
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(src, -1) {
			names[strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(m[1], trim), "_", ""))] = true
		}
		return names
	}
	blood := collect(string(bloodSrc), `(?m)^pub fn (bench_wire_[a-z0-9_]+)\(mut b: std\.perf\.Bencher\) -> u64 \{`, "bench_wire_")
	goBench := collect(string(goSrc), `(?m)^func (BenchmarkWire[A-Za-z0-9_]+)\(b \*testing\.B\)`, "BenchmarkWire")
	for _, got := range []struct {
		side  string
		names map[string]bool
	}{{"blood", blood}, {"go", goBench}} {
		if len(got.names) != len(want) {
			t.Errorf("%s has %d wire benchmarks, want %d", got.side, len(got.names), len(want))
		}
		for name := range want {
			if !got.names[name] {
				t.Errorf("%s is missing wire benchmark %s", got.side, name)
			}
		}
		for name := range got.names {
			if !want[name] {
				t.Errorf("%s has unexpected wire benchmark %s", got.side, name)
			}
		}
	}
}

func benchWirePackDomain(b *testing.B, name string) {
	buf := make([]byte, 512)
	var acc uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := dns.PackDomainName(name, buf, 0, nil, false)
		if err != nil {
			b.Fatal(err)
		}
		acc += uint64(n)
	}
	wireBenchSink = acc
}

func BenchmarkWirePackDomainShort(b *testing.B) {
	benchWirePackDomain(b, loadWireBench(b).domainShort)
}

func BenchmarkWirePackDomainLong(b *testing.B) {
	benchWirePackDomain(b, loadWireBench(b).domainLong)
}

func BenchmarkWirePackDomainEscaped(b *testing.B) {
	benchWirePackDomain(b, loadWireBench(b).domainEscaped)
}

func BenchmarkWirePackDomainMax(b *testing.B) {
	benchWirePackDomain(b, loadWireBench(b).domainMax)
}

var wireBenchSink uint64

func benchWireUnpackDomain(b *testing.B, wire []byte, off int) {
	var acc uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		name, next, err := dns.UnpackDomainName(wire, off)
		if err != nil {
			b.Fatal(err)
		}
		acc += uint64(len(name) + next)
	}
	wireBenchSink = acc
}

func BenchmarkWireUnpackDomainPlain(b *testing.B) {
	in := loadWireBench(b)
	buf := make([]byte, 512)
	n, err := dns.PackDomainName(in.domainShort, buf, 0, nil, false)
	if err != nil {
		b.Fatal(err)
	}
	wire := append([]byte(nil), buf[:n]...)
	benchWireUnpackDomain(b, wire, 0)
}

func BenchmarkWireUnpackDomainSimplePointer(b *testing.B) {
	in := loadWireBench(b)
	benchWireUnpackDomain(b, in.compressed, 13)
}

func BenchmarkWireUnpackDomainNestedPointer(b *testing.B) {
	in := loadWireBench(b)
	benchWireUnpackDomain(b, in.compressed, in.compressedOffset)
}

func benchWirePackRR(b *testing.B, rr dns.RR) {
	buf := make([]byte, 131072)
	var acc uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			b.Fatal(err)
		}
		acc += uint64(n)
	}
	wireBenchSink = acc
}

func BenchmarkWirePackRRA(b *testing.B) {
	benchWirePackRR(b, loadWireBench(b).rrA)
}

func benchWireUnpackRR(b *testing.B, rr dns.RR) {
	wire := wireBenchPack(b, rr)
	var acc uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got, next, err := dns.UnpackRR(wire, 0)
		if err != nil {
			b.Fatal(err)
		}
		acc += uint64(got.Header().Ttl) + uint64(next)
	}
	wireBenchSink = acc
}

func BenchmarkWirePackRRAAAA(b *testing.B) {
	benchWirePackRR(b, loadWireBench(b).rrAAAA)
}

func BenchmarkWireUnpackRRA(b *testing.B) {
	benchWireUnpackRR(b, loadWireBench(b).rrA)
}

func BenchmarkWireUnpackRRAAAA(b *testing.B) {
	benchWireUnpackRR(b, loadWireBench(b).rrAAAA)
}

func BenchmarkWirePackRRMX(b *testing.B) {
	benchWirePackRR(b, loadWireBench(b).rrMX)
}

func BenchmarkWireUnpackRRMX(b *testing.B) {
	benchWireUnpackRR(b, loadWireBench(b).rrMX)
}

func BenchmarkWirePackRRTXT(b *testing.B) {
	benchWirePackRR(b, loadWireBench(b).rrTXT)
}

func BenchmarkWireUnpackRRTXT(b *testing.B) {
	benchWireUnpackRR(b, loadWireBench(b).rrTXT)
}

func BenchmarkWirePackRRSOA(b *testing.B) {
	benchWirePackRR(b, loadWireBench(b).rrSOA)
}

func BenchmarkWireUnpackRRSOA(b *testing.B) {
	benchWireUnpackRR(b, loadWireBench(b).rrSOA)
}

func BenchmarkWirePackRRDNSKEY(b *testing.B) {
	benchWirePackRR(b, loadWireBench(b).rrDNSKEY)
}

func BenchmarkWireUnpackRRDNSKEY(b *testing.B) {
	benchWireUnpackRR(b, loadWireBench(b).rrDNSKEY)
}

func BenchmarkWirePackRRHTTPS(b *testing.B) {
	benchWirePackRR(b, loadWireBench(b).rrHTTPS)
}

func BenchmarkWireUnpackRRHTTPS(b *testing.B) {
	benchWireUnpackRR(b, loadWireBench(b).rrHTTPS)
}

func BenchmarkWireUnpackRRWithHeader(b *testing.B) {
	rr := loadWireBench(b).rrSOA
	wire := wireBenchPack(b, rr)
	_, ownerEnd, err := dns.UnpackDomainName(wire, 0)
	if err != nil {
		b.Fatal(err)
	}
	off := ownerEnd + 10
	if off > len(wire) || len(wire)-off > 65535 {
		b.Fatalf("SOA rdata offset %d in %d-byte wire", off, len(wire))
	}
	h := *rr.Header()
	h.Rdlength = uint16(len(wire) - off)
	var acc uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got, next, err := dns.UnpackRRWithHeader(h, wire, off)
		if err != nil {
			b.Fatal(err)
		}
		acc += uint64(got.Header().Ttl) + uint64(next)
	}
	wireBenchSink = acc
}

func BenchmarkWireRRLen(b *testing.B) {
	rr := loadWireBench(b).rrHTTPS
	var acc uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		acc += uint64(dns.Len(rr))
	}
	wireBenchSink = acc
}

func BenchmarkWireRRToRFC3597(b *testing.B) {
	rr := loadWireBench(b).rrMX
	var out dns.RFC3597
	var acc uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := out.ToRFC3597(rr); err != nil {
			b.Fatal(err)
		}
		acc += uint64(len(out.Rdata))
	}
	wireBenchSink = acc
}
