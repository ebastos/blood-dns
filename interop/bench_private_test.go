package interop

// miekg v1.1.57 on the inputs of bench/private.blood, for comparison with
// `blood bench bench`: an ISBN private codec over 16, 256 and 4096-octet
// payloads, unpack and pack, zone parsing, presentation, registration and
// lookup. TestBenchPrivateFixtures, run by make check, checks the fixtures
// and that miekg's global private-handle tables are restored.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

type bpvConfig struct {
	code  uint16
	name  string
	owner string
	sizes []int
}

func (c bpvConfig) hasSize(n int) bool {
	for _, s := range c.sizes {
		if s == n {
			return true
		}
	}
	return false
}

func bpvLoad(tb testing.TB) bpvConfig {
	tb.Helper()
	src, err := os.ReadFile("../bench/private.blood")
	if err != nil {
		tb.Fatal(err)
	}
	s := string(src)
	str := func(name string) string {
		re := regexp.MustCompile(`(?m)^pub const ` + name + `: str = "([^"\\]*)"$`)
		m := re.FindStringSubmatch(s)
		if m == nil {
			tb.Fatalf("no plain str const %s in bench/private.blood", name)
		}
		return m[1]
	}
	num := func(name string) uint64 {
		re := regexp.MustCompile(`(?m)^pub const ` + name + `: (?:u16|u64) = ([0-9]+)$`)
		m := re.FindStringSubmatch(s)
		if m == nil {
			tb.Fatalf("no numeric const %s in bench/private.blood", name)
		}
		n, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil {
			tb.Fatal(err)
		}
		return n
	}
	code := num("PRIVATE_BENCH_CODE")
	if code > 0xffff {
		tb.Fatalf("PRIVATE_BENCH_CODE %d does not fit u16", code)
	}
	return bpvConfig{
		code:  uint16(code),
		name:  str("PRIVATE_BENCH_NAME"),
		owner: str("PRIVATE_BENCH_OWNER"),
		sizes: []int{
			int(num("PRIVATE_BENCH_SIZE_16")),
			int(num("PRIVATE_BENCH_SIZE_256")),
			int(num("PRIVATE_BENCH_SIZE_4096")),
		},
	}
}

func bpvPayload(n int) string { return strings.Repeat("a", n) }

// bpvWire is the same single-answer message as pvbench_wire: ID 7, root
// owner, IN, TTL 0, the private type and n 'a' octets of RDATA.
func bpvWire(code uint16, n int) []byte {
	w := make([]byte, 0, 23+n)
	w = append(w, 0, 7, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0)
	w = append(w, 0)
	w = append(w, byte(code>>8), byte(code))
	w = append(w, 0, 1)
	w = append(w, 0, 0, 0, 0)
	var rdlen [2]byte
	binary.BigEndian.PutUint16(rdlen[:], uint16(n))
	w = append(w, rdlen[:]...)
	w = append(w, bytes.Repeat([]byte{'a'}, n)...)
	return w
}

func bpvZoneText(cfg bpvConfig, n int) string {
	return fmt.Sprintf("%s 3600 IN %s %s\n", cfg.owner, cfg.name, bpvPayload(n))
}

func bpvZoneRecordsText(cfg bpvConfig, count int) string {
	payload := bpvPayload(16)
	var b strings.Builder
	for i := 0; i < count; i++ {
		fmt.Fprintf(&b, "h%d.example. 3600 IN %s %s\n", i, cfg.name, payload)
	}
	return b.String()
}

// bpvText mirrors the ISBN codec: wire bytes are kept as-is, text tokens
// are joined with spaces and trimmed, and presentation is the UTF-8 text.
type bpvText struct{ x string }

func (rd *bpvText) Len() int       { return len(rd.x) }
func (rd *bpvText) String() string { return rd.x }
func (rd *bpvText) Parse(txt []string) error {
	rd.x = strings.TrimSpace(strings.Join(txt, " "))
	return nil
}
func (rd *bpvText) Pack(buf []byte) (int, error) {
	n := copy(buf, rd.x)
	if n != len(rd.x) {
		return n, dns.ErrBuf
	}
	return n, nil
}
func (rd *bpvText) Unpack(buf []byte) (int, error) {
	rd.x = string(buf)
	return len(buf), nil
}
func (rd *bpvText) Copy(dest dns.PrivateRdata) error {
	d, ok := dest.(*bpvText)
	if !ok {
		return dns.ErrRdata
	}
	d.x = rd.x
	return nil
}

func bpvGen() dns.PrivateRdata { return &bpvText{} }

// bpvGlobals snapshots the three miekg tables PrivateHandle writes, so
// benchmarks and fixture tests restore whatever was there before.
type bpvGlobals struct {
	code uint16
	name string

	stringToType    uint16
	hasStringToType bool
	typeToRR        func() dns.RR
	hasTypeToRR     bool
	typeToString    string
	hasTypeToString bool

	stringToTypeLen int
	typeToRRLen     int
	typeToStringLen int
}

func bpvSnapshot(cfg bpvConfig) bpvGlobals {
	key := strings.ToUpper(cfg.name)
	g := bpvGlobals{
		code:            cfg.code,
		name:            key,
		stringToTypeLen: len(dns.StringToType),
		typeToRRLen:     len(dns.TypeToRR),
		typeToStringLen: len(dns.TypeToString),
	}
	g.stringToType, g.hasStringToType = dns.StringToType[key]
	g.typeToRR, g.hasTypeToRR = dns.TypeToRR[cfg.code]
	g.typeToString, g.hasTypeToString = dns.TypeToString[cfg.code]
	return g
}

func (g bpvGlobals) restore() {
	if g.hasStringToType {
		dns.StringToType[g.name] = g.stringToType
	} else {
		delete(dns.StringToType, g.name)
	}
	if g.hasTypeToRR {
		dns.TypeToRR[g.code] = g.typeToRR
	} else {
		delete(dns.TypeToRR, g.code)
	}
	if g.hasTypeToString {
		dns.TypeToString[g.code] = g.typeToString
	} else {
		delete(dns.TypeToString, g.code)
	}
}

func (g bpvGlobals) checkRestored(t *testing.T) {
	t.Helper()
	if got, ok := dns.StringToType[g.name]; ok != g.hasStringToType || (ok && got != g.stringToType) {
		t.Fatalf("StringToType[%q] = %d, %v; want %d, %v", g.name, got, ok, g.stringToType, g.hasStringToType)
	}
	if got, ok := dns.TypeToRR[g.code]; ok != g.hasTypeToRR || (ok && got == nil) {
		t.Fatalf("TypeToRR[%d] present=%v nil=%v; want present=%v", g.code, ok, got == nil, g.hasTypeToRR)
	}
	if got, ok := dns.TypeToString[g.code]; ok != g.hasTypeToString || (ok && got != g.typeToString) {
		t.Fatalf("TypeToString[%d] = %q, %v; want %q, %v", g.code, got, ok, g.typeToString, g.hasTypeToString)
	}
	if len(dns.StringToType) != g.stringToTypeLen || len(dns.TypeToRR) != g.typeToRRLen || len(dns.TypeToString) != g.typeToStringLen {
		t.Fatalf("global table lengths %d/%d/%d, want %d/%d/%d",
			len(dns.StringToType), len(dns.TypeToRR), len(dns.TypeToString),
			g.stringToTypeLen, g.typeToRRLen, g.typeToStringLen)
	}
}

// bpvEntry is the i-th codec of pvbench_registry_n: code 65280+i, name PVi.
func bpvEntry(cfg bpvConfig, i int) bpvConfig {
	return bpvConfig{
		code:  cfg.code + uint16(i),
		name:  fmt.Sprintf("PV%d", i),
		owner: cfg.owner,
		sizes: cfg.sizes,
	}
}

// bpvRegisterMany snapshots every key before registering all count handles,
// so restore puts back the exact prior tables. The private-use range caps
// count at 255.
func bpvRegisterMany(cfg bpvConfig, count int) ([]bpvGlobals, func()) {
	snaps := make([]bpvGlobals, count)
	for i := 0; i < count; i++ {
		snaps[i] = bpvSnapshot(bpvEntry(cfg, i))
	}
	for i := 0; i < count; i++ {
		e := bpvEntry(cfg, i)
		dns.PrivateHandle(e.name, e.code, bpvGen)
	}
	restore := func() {
		for i := len(snaps) - 1; i >= 0; i-- {
			snaps[i].restore()
		}
	}
	return snaps, restore
}

func TestBenchPrivateFixtures(t *testing.T) {
	cfg := bpvLoad(t)
	if len(cfg.sizes) != 3 || cfg.sizes[0] != 16 || cfg.sizes[1] != 256 || cfg.sizes[2] != 4096 {
		t.Fatalf("benchmark sizes %v, want [16 256 4096]", cfg.sizes)
	}
	for _, size := range cfg.sizes {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			snap := bpvSnapshot(cfg)
			defer snap.restore()
			dns.PrivateHandle(cfg.name, cfg.code, bpvGen)

			wire := bpvWire(cfg.code, size)
			if len(wire) != 23+size {
				t.Fatalf("wire length %d, want %d", len(wire), 23+size)
			}
			payload := bpvPayload(size)
			m := new(dns.Msg)
			if err := m.Unpack(wire); err != nil {
				t.Fatal(err)
			}
			if len(m.Answer) != 1 {
				t.Fatalf("answer count %d, want 1", len(m.Answer))
			}
			pr, ok := m.Answer[0].(*dns.PrivateRR)
			if !ok {
				t.Fatalf("answer type %T, want *dns.PrivateRR", m.Answer[0])
			}
			if pr.Hdr.Name != "." || pr.Hdr.Rrtype != cfg.code || pr.Hdr.Class != dns.ClassINET ||
				pr.Hdr.Ttl != 0 || pr.Hdr.Rdlength != uint16(size) {
				t.Fatalf("header %+v", pr.Hdr)
			}
			rd, ok := pr.Data.(*bpvText)
			if !ok || rd.x != payload || rd.Len() != size {
				t.Fatalf("private data %T len=%d, want %d octets", pr.Data, pr.Data.Len(), size)
			}
			if got, want := pr.String(), fmt.Sprintf(".\t0\tIN\t%s\t%s", cfg.name, payload); got != want {
				t.Fatalf("presentation mismatch: got %q want %q", got, want)
			}
			m.Compress = false
			packed, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(packed, wire) {
				t.Fatalf("repacked wire differs at %d octets", size)
			}

			text := bpvZoneText(cfg, size)
			zp := dns.NewZoneParser(strings.NewReader(text), ".", "bench.zone")
			var parsedRR dns.RR
			count := 0
			for rr, more := zp.Next(); more; rr, more = zp.Next() {
				parsedRR = rr
				count++
			}
			if err := zp.Err(); err != nil {
				t.Fatal(err)
			}
			if count != 1 {
				t.Fatalf("zone records %d, want 1", count)
			}
			parsed, ok := parsedRR.(*dns.PrivateRR)
			if !ok {
				t.Fatalf("zone record type %T, want *dns.PrivateRR", parsedRR)
			}
			if parsed.Hdr.Name != cfg.owner || parsed.Hdr.Ttl != 3600 || parsed.Hdr.Class != dns.ClassINET || parsed.Hdr.Rrtype != cfg.code {
				t.Fatalf("zone header %+v", parsed.Hdr)
			}
			parsedData, ok := parsed.Data.(*bpvText)
			if !ok || parsedData.x != payload {
				t.Fatalf("zone private data %T", parsed.Data)
			}
			wantZone := fmt.Sprintf("%s\t3600\tIN\t%s\t%s", cfg.owner, cfg.name, payload)
			if got := parsed.String(); got != wantZone {
				t.Fatalf("zone presentation mismatch: got %q want %q", got, wantZone)
			}
			direct, err := dns.NewRR(text)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := direct.(*dns.PrivateRR); !ok || direct.String() != wantZone {
				t.Fatalf("NewRR result %T %q", direct, direct.String())
			}

			if got, ok := dns.TypeToString[cfg.code]; !ok || got != cfg.name {
				t.Fatalf("TypeToString[%d] = %q, %v", cfg.code, got, ok)
			}
			if got, ok := dns.StringToType[cfg.name]; !ok || got != cfg.code {
				t.Fatalf("StringToType[%q] = %d, %v", cfg.name, got, ok)
			}
			gen, ok := dns.TypeToRR[cfg.code]
			if !ok || gen == nil {
				t.Fatalf("TypeToRR[%d] missing", cfg.code)
			}
			if _, ok := gen().(*dns.PrivateRR); !ok {
				t.Fatalf("TypeToRR[%d] generator did not return *PrivateRR", cfg.code)
			}

			snap.restore()
			snap.checkRestored(t)
			if !snap.hasTypeToRR && !snap.hasTypeToString && !snap.hasStringToType {
				after := new(dns.Msg)
				if err := after.Unpack(wire); err != nil {
					t.Fatal(err)
				}
				if len(after.Answer) != 1 {
					t.Fatalf("post-restore answer count %d", len(after.Answer))
				}
				if _, ok := after.Answer[0].(*dns.RFC3597); !ok {
					t.Fatalf("post-restore answer type %T, want *dns.RFC3597", after.Answer[0])
				}
			}
		})
	}
}

func TestBenchPrivateCardinalityFixtures(t *testing.T) {
	cfg := bpvLoad(t)
	for _, count := range []int{1, 10, 100, 255} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			snaps, restore := bpvRegisterMany(cfg, count)
			defer restore()
			lastCode := cfg.code + uint16(count-1)
			lastName := fmt.Sprintf("PV%d", count-1)
			for i := 0; i < count; i++ {
				e := bpvEntry(cfg, i)
				wantName := strings.ToUpper(e.name)
				if got, ok := dns.StringToType[wantName]; !ok || got != e.code {
					t.Fatalf("StringToType[%q] = %d, %v; want %d", wantName, got, ok, e.code)
				}
				if got, ok := dns.TypeToString[e.code]; !ok || got != wantName {
					t.Fatalf("TypeToString[%d] = %q, %v; want %q", e.code, got, ok, wantName)
				}
				gen, ok := dns.TypeToRR[e.code]
				if !ok || gen == nil {
					t.Fatalf("TypeToRR[%d] missing", e.code)
				}
				if _, ok := gen().(*dns.PrivateRR); !ok {
					t.Fatalf("TypeToRR[%d] generator did not return *PrivateRR", e.code)
				}
			}
			if got, ok := dns.StringToType[lastName]; !ok || got != lastCode {
				t.Fatalf("last name %q maps to %d, %v; want %d", lastName, got, ok, lastCode)
			}
			restore()
			for _, snap := range snaps {
				snap.checkRestored(t)
			}
		})
	}
}

func TestBenchPrivateZoneScalingFixtures(t *testing.T) {
	cfg := bpvLoad(t)
	snap := bpvSnapshot(cfg)
	defer snap.restore()
	dns.PrivateHandle(cfg.name, cfg.code, bpvGen)
	for _, count := range []int{100, 1000, 10000} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			text := bpvZoneRecordsText(cfg, count)
			zp := dns.NewZoneParser(strings.NewReader(text), ".", "bench.zone")
			got := 0
			var first, last dns.RR
			for rr, more := zp.Next(); more; rr, more = zp.Next() {
				if got == 0 {
					first = rr
				}
				last = rr
				got++
			}
			if err := zp.Err(); err != nil {
				t.Fatal(err)
			}
			if got != count {
				t.Fatalf("zone records %d, want %d", got, count)
			}
			check := func(rr dns.RR, name string) {
				t.Helper()
				pr, ok := rr.(*dns.PrivateRR)
				if !ok {
					t.Fatalf("zone record %q type %T, want *dns.PrivateRR", name, rr)
				}
				if pr.Hdr.Name != name || pr.Hdr.Ttl != 3600 || pr.Hdr.Class != dns.ClassINET || pr.Hdr.Rrtype != cfg.code {
					t.Fatalf("zone record header %+v, want name %q", pr.Hdr, name)
				}
				data, ok := pr.Data.(*bpvText)
				if !ok || data.x != bpvPayload(16) {
					t.Fatalf("zone record %q data %T", name, pr.Data)
				}
			}
			check(first, "h0.example.")
			check(last, fmt.Sprintf("h%d.example.", count-1))
		})
	}
	snap.restore()
	snap.checkRestored(t)
}

func bpvUnpack(b *testing.B, size int) {
	cfg := bpvLoad(b)
	if !cfg.hasSize(size) {
		b.Fatalf("size %d missing from bench/private.blood", size)
	}
	wire := bpvWire(cfg.code, size)
	snap := bpvSnapshot(cfg)
	b.Cleanup(snap.restore)
	dns.PrivateHandle(cfg.name, cfg.code, bpvGen)
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		m := new(dns.Msg)
		if err := m.Unpack(wire); err != nil {
			b.Fatal(err)
		}
		acc += len(m.Answer)
	}
	runtime.KeepAlive(acc)
}

func BenchmarkPrivateUnpack16(b *testing.B)   { bpvUnpack(b, 16) }
func BenchmarkPrivateUnpack256(b *testing.B)  { bpvUnpack(b, 256) }
func BenchmarkPrivateUnpack4096(b *testing.B) { bpvUnpack(b, 4096) }

func bpvPack(b *testing.B, size int) {
	cfg := bpvLoad(b)
	if !cfg.hasSize(size) {
		b.Fatalf("size %d missing from bench/private.blood", size)
	}
	wire := bpvWire(cfg.code, size)
	snap := bpvSnapshot(cfg)
	b.Cleanup(snap.restore)
	dns.PrivateHandle(cfg.name, cfg.code, bpvGen)
	m := new(dns.Msg)
	if err := m.Unpack(wire); err != nil {
		b.Fatal(err)
	}
	if len(m.Answer) != 1 {
		b.Fatalf("answer count %d, want 1", len(m.Answer))
	}
	m.Compress = false
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		packed, err := m.Pack()
		if err != nil {
			b.Fatal(err)
		}
		acc += len(packed)
	}
	runtime.KeepAlive(acc)
}

func BenchmarkPrivatePack16(b *testing.B)   { bpvPack(b, 16) }
func BenchmarkPrivatePack256(b *testing.B)  { bpvPack(b, 256) }
func BenchmarkPrivatePack4096(b *testing.B) { bpvPack(b, 4096) }

func bpvZoneParse(b *testing.B, size int) {
	cfg := bpvLoad(b)
	if !cfg.hasSize(size) {
		b.Fatalf("size %d missing from bench/private.blood", size)
	}
	text := bpvZoneText(cfg, size)
	snap := bpvSnapshot(cfg)
	b.Cleanup(snap.restore)
	dns.PrivateHandle(cfg.name, cfg.code, bpvGen)
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		zp := dns.NewZoneParser(strings.NewReader(text), ".", "bench.zone")
		for rr, more := zp.Next(); more; rr, more = zp.Next() {
			acc += int(rr.Header().Ttl)
		}
		if err := zp.Err(); err != nil {
			b.Fatal(err)
		}
	}
	runtime.KeepAlive(acc)
}

func BenchmarkPrivateZoneParse16(b *testing.B)   { bpvZoneParse(b, 16) }
func BenchmarkPrivateZoneParse256(b *testing.B)  { bpvZoneParse(b, 256) }
func BenchmarkPrivateZoneParse4096(b *testing.B) { bpvZoneParse(b, 4096) }

func bpvZoneScale(b *testing.B, count int) {
	cfg := bpvLoad(b)
	text := bpvZoneRecordsText(cfg, count)
	snap := bpvSnapshot(cfg)
	b.Cleanup(snap.restore)
	dns.PrivateHandle(cfg.name, cfg.code, bpvGen)
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		zp := dns.NewZoneParser(strings.NewReader(text), ".", "bench.zone")
		for rr, more := zp.Next(); more; rr, more = zp.Next() {
			acc += int(rr.Header().Ttl)
		}
		if err := zp.Err(); err != nil {
			b.Fatal(err)
		}
	}
	runtime.KeepAlive(acc)
}

func BenchmarkPrivateZoneScale100(b *testing.B)   { bpvZoneScale(b, 100) }
func BenchmarkPrivateZoneScale1000(b *testing.B)  { bpvZoneScale(b, 1000) }
func BenchmarkPrivateZoneScale10000(b *testing.B) { bpvZoneScale(b, 10000) }

func bpvPresent(b *testing.B, size int) {
	cfg := bpvLoad(b)
	if !cfg.hasSize(size) {
		b.Fatalf("size %d missing from bench/private.blood", size)
	}
	snap := bpvSnapshot(cfg)
	b.Cleanup(snap.restore)
	dns.PrivateHandle(cfg.name, cfg.code, bpvGen)
	rr, err := dns.NewRR(bpvZoneText(cfg, size))
	if err != nil {
		b.Fatal(err)
	}
	if _, ok := rr.(*dns.PrivateRR); !ok {
		b.Fatalf("presentation setup type %T, want *dns.PrivateRR", rr)
	}
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		acc += len(rr.String())
	}
	runtime.KeepAlive(acc)
}

func BenchmarkPrivatePresent16(b *testing.B)   { bpvPresent(b, 16) }
func BenchmarkPrivatePresent256(b *testing.B)  { bpvPresent(b, 256) }
func BenchmarkPrivatePresent4096(b *testing.B) { bpvPresent(b, 4096) }

func BenchmarkPrivateRegister(b *testing.B) {
	cfg := bpvLoad(b)
	snap := bpvSnapshot(cfg)
	b.Cleanup(snap.restore)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dns.PrivateHandle(cfg.name, cfg.code, bpvGen)
	}
}

func bpvLookup(b *testing.B, count int) {
	cfg := bpvLoad(b)
	if count < 1 || count > 255 {
		b.Fatalf("registry cardinality %d out of private-use range 1..255", count)
	}
	_, restore := bpvRegisterMany(cfg, count)
	b.Cleanup(restore)
	target := cfg.code + uint16(count-1)
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		if dns.TypeToRR[target] != nil {
			acc++
		}
	}
	runtime.KeepAlive(acc)
}

func BenchmarkPrivateLookup1(b *testing.B)   { bpvLookup(b, 1) }
func BenchmarkPrivateLookup10(b *testing.B)  { bpvLookup(b, 10) }
func BenchmarkPrivateLookup100(b *testing.B) { bpvLookup(b, 100) }
func BenchmarkPrivateLookup255(b *testing.B) { bpvLookup(b, 255) }

func bpvLookupName(b *testing.B, count int) {
	cfg := bpvLoad(b)
	if count < 1 || count > 255 {
		b.Fatalf("registry cardinality %d out of private-use range 1..255", count)
	}
	_, restore := bpvRegisterMany(cfg, count)
	b.Cleanup(restore)
	target := fmt.Sprintf("PV%d", count-1)
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		if _, ok := dns.StringToType[target]; ok {
			acc++
		}
	}
	runtime.KeepAlive(acc)
}

func BenchmarkPrivateLookupName1(b *testing.B)   { bpvLookupName(b, 1) }
func BenchmarkPrivateLookupName10(b *testing.B)  { bpvLookupName(b, 10) }
func BenchmarkPrivateLookupName100(b *testing.B) { bpvLookupName(b, 100) }
func BenchmarkPrivateLookupName255(b *testing.B) { bpvLookupName(b, 255) }
