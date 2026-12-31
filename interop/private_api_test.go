package interop

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// pvText is the miekg PrivateRdata matching the oracle's ISBN, VERSION and
// ALT codecs. miekg's PrivateRR.unpack passes the rest of the message to
// Unpack, which is exactly the RDATA for the single-record messages used
// here unless upper is set (ALT upper-cases it instead).
type pvText struct {
	x     string
	upper bool
}

func (rd *pvText) Len() int       { return len(rd.x) }
func (rd *pvText) String() string { return rd.x }
func (rd *pvText) Parse(txt []string) error {
	s := strings.TrimSpace(strings.Join(txt, " "))
	if rd.upper {
		s = strings.ToUpper(s)
	}
	rd.x = s
	return nil
}
func (rd *pvText) Pack(buf []byte) (int, error) {
	b := []byte(rd.x)
	n := copy(buf, b)
	if n != len(b) {
		return n, dns.ErrBuf
	}
	return n, nil
}
func (rd *pvText) Unpack(buf []byte) (int, error) {
	s := string(buf)
	if rd.upper {
		s = strings.ToUpper(s)
	}
	rd.x = s
	return len(buf), nil
}
func (rd *pvText) Copy(dest dns.PrivateRdata) error {
	d, ok := dest.(*pvText)
	if !ok {
		return dns.ErrRdata
	}
	d.x, d.upper = rd.x, rd.upper
	return nil
}
func (rd *pvText) rawBytes() []byte { return []byte(rd.x) }

func pvISBNGen() dns.PrivateRdata    { return &pvText{} }
func pvVersionGen() dns.PrivateRdata { return &pvText{} }
func pvAltGen() dns.PrivateRdata     { return &pvText{upper: true} }
func pvFailGen() dns.PrivateRdata    { return &pvFail{} }
func pvZeroFailGen() dns.PrivateRdata { return &pvZeroFail{} }
func pvExpandGen() dns.PrivateRdata  { return &pvExpand{} }
func pvBombGen() dns.PrivateRdata    { return &pvBomb{} }

type pvFail struct{}

func (rd *pvFail) Len() int                   { return 0 }
func (rd *pvFail) String() string             { return "" }
func (rd *pvFail) Parse([]string) error       { return errors.New("private codec failed") }
func (rd *pvFail) Pack([]byte) (int, error)   { return 0, errors.New("private codec failed") }
func (rd *pvFail) Unpack([]byte) (int, error) { return 0, errors.New("private codec failed") }
func (rd *pvFail) Copy(dest dns.PrivateRdata) error {
	if _, ok := dest.(*pvFail); !ok {
		return dns.ErrRdata
	}
	return nil
}

// pvZeroFail rejects nonempty RDATA like pvFail, but its zero-value record
// (the result of miekg's RDLENGTH 0 bypass) can still be copied, formatted
// and repacked for the direct comparison row.
type pvZeroFail struct{}

func (rd *pvZeroFail) Len() int                   { return 0 }
func (rd *pvZeroFail) String() string             { return "" }
func (rd *pvZeroFail) Parse([]string) error       { return errors.New("private codec failed") }
func (rd *pvZeroFail) Pack([]byte) (int, error)   { return 0, nil }
func (rd *pvZeroFail) Unpack([]byte) (int, error) { return 0, errors.New("private codec failed") }
func (rd *pvZeroFail) Copy(dest dns.PrivateRdata) error {
	if _, ok := dest.(*pvZeroFail); !ok {
		return dns.ErrRdata
	}
	return nil
}
func (rd *pvZeroFail) rawBytes() []byte { return nil }

type pvExpand struct{ x []byte }

func (rd *pvExpand) Len() int       { return len(rd.x) }
func (rd *pvExpand) String() string { return string(rd.x) }
func (rd *pvExpand) Parse([]string) error {
	rd.x = []byte{1, 2, 3, 4, 5, 6}
	return nil
}
func (rd *pvExpand) Pack(buf []byte) (int, error) {
	n := copy(buf, rd.x)
	if n != len(rd.x) {
		return n, dns.ErrBuf
	}
	return n, nil
}
func (rd *pvExpand) Unpack(buf []byte) (int, error) {
	rd.x = []byte{1, 2, 3, 4, 5, 6}
	return len(buf), nil // single last record: buf is the input RDATA
}
func (rd *pvExpand) Copy(dest dns.PrivateRdata) error {
	d, ok := dest.(*pvExpand)
	if !ok {
		return dns.ErrRdata
	}
	d.x = append([]byte(nil), rd.x...)
	return nil
}
func (rd *pvExpand) rawBytes() []byte { return append([]byte(nil), rd.x...) }

type pvBomb struct{ x []byte }

func (rd *pvBomb) Len() int       { return len(rd.x) }
func (rd *pvBomb) String() string { return string(rd.x) }
func (rd *pvBomb) Parse([]string) error {
	rd.x = bytes.Repeat([]byte{0x42}, 255)
	return nil
}
func (rd *pvBomb) Pack(buf []byte) (int, error) {
	n := copy(buf, rd.x)
	if n != len(rd.x) {
		return n, dns.ErrBuf
	}
	return n, nil
}
func (rd *pvBomb) Unpack([]byte) (int, error) {
	rd.x = bytes.Repeat([]byte{0x42}, 255)
	return 1, nil // one-octet input RDATA; 255 canonical octets
}
func (rd *pvBomb) Copy(dest dns.PrivateRdata) error {
	d, ok := dest.(*pvBomb)
	if !ok {
		return dns.ErrRdata
	}
	d.x = append([]byte(nil), rd.x...)
	return nil
}
func (rd *pvBomb) rawBytes() []byte { return append([]byte(nil), rd.x...) }

type pvRegSpec struct {
	name string
	code uint16
	gen  func() dns.PrivateRdata
}

func pvCleanupSpecs(specs []pvRegSpec) {
	seen := map[uint16]bool{}
	for _, s := range specs {
		if s.name != "" {
			delete(dns.StringToType, strings.ToUpper(s.name))
		}
		if !seen[s.code] {
			// Exercise the public removal API, then also clear aliases an
			// overwrite leaves behind (miekg leaves the old name in StringToType).
			dns.PrivateHandleRemove(s.code)
			delete(dns.TypeToRR, s.code)
			delete(dns.TypeToString, s.code)
			seen[s.code] = true
		}
	}
}

func pvMiekgUnpack(wire []byte, specs []pvRegSpec) (*dns.Msg, error) {
	pvCleanupSpecs(specs)
	for _, s := range specs {
		dns.PrivateHandle(s.name, s.code, s.gen)
	}
	defer pvCleanupSpecs(specs)
	m := new(dns.Msg)
	err := m.Unpack(wire)
	return m, err
}

func pvCanonicalBytes(rr dns.RR) ([]byte, error) {
	switch r := rr.(type) {
	case *dns.RFC3597:
		return hex.DecodeString(strings.ToLower(r.Rdata))
	case *dns.PrivateRR:
		if raw, ok := r.Data.(interface{ rawBytes() []byte }); ok {
			return raw.rawBytes(), nil
		}
		return nil, fmt.Errorf("private data %T has no raw bytes", r.Data)
	default:
		return nil, fmt.Errorf("unexpected answer RR type %T", rr)
	}
}

func pvExactRow(t *testing.T, wire []byte, specs []pvRegSpec) string {
	t.Helper()
	msg, err := pvMiekgUnpack(wire, specs)
	if err != nil {
		t.Fatalf("miekg unpack: %v", err)
	}
	if len(msg.Answer) != 1 {
		t.Fatalf("miekg answer count %d, want 1", len(msg.Answer))
	}
	rr := msg.Answer[0]
	raw, err := pvCanonicalBytes(rr)
	if err != nil {
		t.Fatal(err)
	}
	// Blood's ordinary RR.to_string has no registry, so it prints the
	// canonical RDATA as RFC 3597. Build that expected text with miekg.
	generic := &dns.RFC3597{
		Hdr:   *rr.Header(),
		Rdata: strings.ToLower(hex.EncodeToString(raw)),
	}
	text := generic.String()
	msg.Compress = false
	packed, err := msg.Pack()
	if err != nil {
		t.Fatalf("miekg repack: %v", err)
	}
	return fmt.Sprintf("ok\t%d\t%s\t%s\t%s",
		rr.Header().Rrtype,
		hex.EncodeToString(raw),
		hex.EncodeToString([]byte(text)),
		hex.EncodeToString(packed))
}

func pvCanonicalHex(t *testing.T, wire []byte, specs []pvRegSpec) string {
	t.Helper()
	msg, err := pvMiekgUnpack(wire, specs)
	if err != nil {
		t.Fatalf("miekg unpack: %v", err)
	}
	if len(msg.Answer) != 1 {
		t.Fatalf("miekg answer count %d, want 1", len(msg.Answer))
	}
	raw, err := pvCanonicalBytes(msg.Answer[0])
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

func pvWire(t *testing.T, code uint16, rdata []byte) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.Id = 7
	m.Answer = []dns.RR{&dns.RFC3597{
		Hdr:   dns.RR_Header{Name: ".", Rrtype: code, Class: dns.ClassINET, Ttl: 0},
		Rdata: strings.ToLower(hex.EncodeToString(rdata)),
	}}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func pvWireQuestion(t *testing.T, code uint16, rdata []byte) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.Id = 9
	m.Question = []dns.Question{{Name: "example.org.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
	m.Answer = []dns.RR{&dns.RFC3597{
		Hdr:   dns.RR_Header{Name: ".", Rrtype: code, Class: dns.ClassINET, Ttl: 0},
		Rdata: strings.ToLower(hex.EncodeToString(rdata)),
	}}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// pvOneByteAnswers builds a message with n root-owner, IN, TTL 0 records of
// code, each holding the one octet 0x61 in its RDATA.
func pvOneByteAnswers(code uint16, n int) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], 11)
	binary.BigEndian.PutUint16(b[6:8], uint16(n))
	for i := 0; i < n; i++ {
		b = append(b, 0) // root owner
		b = append(b, byte(code>>8), byte(code))
		b = append(b, 0, 1)       // IN
		b = append(b, 0, 0, 0, 0) // TTL 0
		b = append(b, 0, 1, 0x61) // RDLENGTH 1, RDATA "a"
	}
	return b
}

func pvErrRow(kind string) string { return "err\t" + kind }

func TestPrivateAPIWire(t *testing.T) {
	all := []pvRegSpec{
		{name: "ISBN", code: 65280, gen: pvISBNGen},
		{name: "ALT", code: 65280, gen: pvAltGen},
		{name: "VERSION", code: 65281, gen: pvVersionGen},
		{name: "FAIL", code: 65280, gen: pvFailGen},
		{name: "EXPAND", code: 65280, gen: pvExpandGen},
		{name: "BOMB", code: 65280, gen: pvBombGen},
	}
	pvCleanupSpecs(all)
	defer pvCleanupSpecs(all)

	lower := pvWire(t, 65280, []byte("abc"))
	versionWire := pvWire(t, 65281, []byte("v1"))
	questionWire := pvWireQuestion(t, 65280, []byte("abc"))

	type rowCase struct {
		name string
		line string
		want string
	}
	var cases []rowCase
	add := func(name, prefix string, wire []byte, specs []pvRegSpec) {
		cases = append(cases, rowCase{
			name: name,
			line: prefix + hex.EncodeToString(wire),
			want: pvExactRow(t, wire, specs),
		})
	}

	// No registry and an empty registry both leave private codes as Unknown;
	// direct compare with miekg's RFC 3597 fallback.
	add("none", "unpack\tnone\t", lower, nil)
	add("empty", "unpack\tempty\t", lower, nil)
	add("isbn", "unpack\tisbn\t", lower, []pvRegSpec{{name: "ISBN", code: 65280, gen: pvISBNGen}})
	add("isbn-question", "unpack\tisbn\t", questionWire, []pvRegSpec{{name: "ISBN", code: 65280, gen: pvISBNGen}})
	add("version", "unpack\tversion\t", versionWire, []pvRegSpec{{name: "VERSION", code: 65281, gen: pvVersionGen}})
	add("alt", "unpack\talt\t", lower, []pvRegSpec{{name: "ALT", code: 65280, gen: pvAltGen}})
	// RDLENGTH 0 bypasses the codec even when it rejects every nonempty input,
	// matching miekg's noRdata (dynamic UPDATE deletes and prerequisites).
	emptyWire := pvWire(t, 65280, nil)
	add("zero-fail", "unpack\tfail\t", emptyWire, []pvRegSpec{{name: "FAIL", code: 65280, gen: pvZeroFailGen}})
	zeroMsg, zeroErr := pvMiekgUnpack(emptyWire, []pvRegSpec{{name: "FAIL", code: 65280, gen: pvZeroFailGen}})
	if zeroErr != nil || len(zeroMsg.Answer) != 1 {
		t.Fatalf("zero-fail bucket: miekg answer=%d err=%v", len(zeroMsg.Answer), zeroErr)
	}
	if _, ok := zeroMsg.Answer[0].(*dns.PrivateRR); !ok || zeroMsg.Answer[0].Header().Rdlength != 0 {
		t.Fatalf("zero-fail bucket: miekg record %T rdlength %d", zeroMsg.Answer[0], zeroMsg.Answer[0].Header().Rdlength)
	}
	// Replace matches miekg's overwrite of the code's handler.
	add("replace", "unpack\treplace\t", lower, []pvRegSpec{
		{name: "ISBN", code: 65280, gen: pvISBNGen},
		{name: "ALT", code: 65280, gen: pvAltGen},
	})
	// Remove returns the code to the RFC 3597 fallback, as in miekg.
	pvCleanupSpecs(all)
	dns.PrivateHandle("ISBN", 65280, pvISBNGen)
	dns.PrivateHandleRemove(65280)
	removedMsg := new(dns.Msg)
	err := removedMsg.Unpack(lower)
	pvCleanupSpecs(all)
	if err != nil || len(removedMsg.Answer) != 1 {
		t.Fatalf("miekg after remove: answer=%d err=%v", len(removedMsg.Answer), err)
	}
	removedRaw, err := pvCanonicalBytes(removedMsg.Answer[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(removedRaw, []byte("abc")) {
		t.Fatalf("miekg after remove raw %x, want 616263", removedRaw)
	}
	add("removed", "unpack\tremoved\t", lower, nil)

	// Isolated registries: two Blood registries decode the same code and wire
	// in one process. miekg has one global table, so compare each sequential
	// registration separately.
	q1 := pvCanonicalHex(t, lower, []pvRegSpec{{name: "ISBN", code: 65280, gen: pvISBNGen}})
	q2 := pvCanonicalHex(t, lower, []pvRegSpec{{name: "ALT", code: 65280, gen: pvAltGen}})
	cases = append(cases, rowCase{
		name: "isolated",
		line: "iso\t" + hex.EncodeToString(lower),
		want: "ok\t" + q1 + "\t" + q2,
	})

	// Duplicate policy bucket: default .Reject keeps the first codec while
	// miekg's PrivateHandle overwrites; Blood matches miekg with only the
	// first codec registered.
	rejectWant := pvExactRow(t, lower, []pvRegSpec{{name: "ISBN", code: 65280, gen: pvISBNGen}})
	overwriteWant := pvExactRow(t, lower, []pvRegSpec{
		{name: "ISBN", code: 65280, gen: pvISBNGen},
		{name: "ALT", code: 65280, gen: pvAltGen},
	})
	if overwriteWant == rejectWant {
		t.Fatal("replace bucket: miekg overwrite did not differ from first codec")
	}
	if q2 == q1 {
		t.Fatal("replace bucket: upper-casing codec did not change canonical bytes")
	}
	cases = append(cases, rowCase{name: "reject", line: "unpack\treject\t" + hex.EncodeToString(lower), want: rejectWant})

	// Codec failure bucket: both reject, but Blood returns typed InvalidRecord
	// while miekg returns the codec's plain error.
	five := pvWire(t, 65280, []byte("abcde"))
	failWire := pvWire(t, 65280, []byte("a"))
	_, failErr := pvMiekgUnpack(failWire, []pvRegSpec{{name: "FAIL", code: 65280, gen: pvFailGen}})
	if failErr == nil || !strings.Contains(failErr.Error(), "private codec failed") {
		t.Fatalf("fail bucket: miekg err %v, want codec failure", failErr)
	}
	cases = append(cases, rowCase{name: "fail", line: "unpack\tfail\t" + hex.EncodeToString(failWire), want: pvErrRow("InvalidRecord")})

	// Per-record input bound bucket: Blood rejects RDATA over max_rdata (4)
	// before the codec; miekg accepts it.
	tinyWire := five
	tinyRaw := pvCanonicalHex(t, tinyWire, []pvRegSpec{{name: "ISBN", code: 65280, gen: pvISBNGen}})
	if tinyRaw != hex.EncodeToString([]byte("abcde")) {
		t.Fatalf("tiny bucket: miekg accepted %s", tinyRaw)
	}
	cases = append(cases, rowCase{name: "tiny", line: "unpack\ttiny\t" + hex.EncodeToString(tinyWire), want: pvErrRow("InvalidRecord")})

	// Per-record output bound bucket: Blood rejects codec output over
	// max_rdata (4); miekg accepts the six-octet expansion.
	expandWire := pvWire(t, 65280, []byte("a"))
	expandMsg, expandErr := pvMiekgUnpack(expandWire, []pvRegSpec{{name: "EXPAND", code: 65280, gen: pvExpandGen}})
	if expandErr != nil || len(expandMsg.Answer) != 1 {
		t.Fatalf("expand bucket: miekg answer=%d err=%v", len(expandMsg.Answer), expandErr)
	}
	expandRaw, err := pvCanonicalBytes(expandMsg.Answer[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expandRaw, []byte{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("expand bucket: miekg raw %x", expandRaw)
	}
	cases = append(cases, rowCase{name: "expand", line: "unpack\texpand\t" + hex.EncodeToString(expandWire), want: pvErrRow("InvalidRecord")})

	// Cumulative canonical output cap bucket: 258 one-octet records expand
	// to 65790 octets; Blood bounds the message at 65535, miekg accepts all.
	bombWire := pvOneByteAnswers(65280, 258)
	bombMsg, bombErr := pvMiekgUnpack(bombWire, []pvRegSpec{{name: "BOMB", code: 65280, gen: pvBombGen}})
	if bombErr != nil || len(bombMsg.Answer) != 258 {
		t.Fatalf("bomb bucket: miekg answer=%d err=%v", len(bombMsg.Answer), bombErr)
	}
	bombRaw, err := pvCanonicalBytes(bombMsg.Answer[257])
	if err != nil {
		t.Fatal(err)
	}
	if len(bombRaw) != 255 || !bytes.Equal(bombRaw, bytes.Repeat([]byte{0x42}, 255)) {
		t.Fatalf("bomb bucket: miekg last raw len=%d", len(bombRaw))
	}
	cases = append(cases, rowCase{name: "bomb", line: "unpack\tbomb\t" + hex.EncodeToString(bombWire), want: pvErrRow("InvalidRecord")})

	lines := make([]string, 0, len(cases))
	for _, c := range cases {
		lines = append(lines, c.line)
	}
	cmd := oracle(t, "private")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("oracle private: %s: %v", out, err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(cases) {
		t.Fatalf("oracle rows %d, want %d:\n%s", len(got), len(cases), out)
	}
	for i, c := range cases {
		if got[i] != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got[i], c.want)
		}
	}
}
