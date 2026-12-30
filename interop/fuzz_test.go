package interop

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/miekg/dns"
)

// fuzzCases is how many random inputs each fuzz test tries: a small
// default for make check, DNS_FUZZ_N=<n> for a longer run (make fuzz).
func fuzzCases(t *testing.T, def int) int {
	if s := os.Getenv("DNS_FUZZ_N"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 {
			t.Fatalf("bad DNS_FUZZ_N %q", s)
		}
		return n
	}
	return def
}

// fuzzRand is seeded by DNS_FUZZ_SEED, if set, else by seed.
func fuzzRand(t *testing.T, seed int64) *rand.Rand {
	if s := os.Getenv("DNS_FUZZ_SEED"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			t.Fatalf("bad DNS_FUZZ_SEED %q", s)
		}
		seed = n
	}
	t.Logf("seed %d", seed)
	return rand.New(rand.NewSource(seed))
}

// wireMutate damages a message: byte flips, inserts, deletes, a cut, a
// section count or RDLENGTH-like 16-bit field rewritten, a pointer
// planted, or a splice from another message.
func wireMutate(r *rand.Rand, b []byte, other []byte) []byte {
	b = append([]byte(nil), b...)
	for n := 1 + r.Intn(3); n > 0; n-- {
		switch k := r.Intn(9); {
		case k == 0 && len(b) > 0:
			b[r.Intn(len(b))] ^= byte(1 << r.Intn(8))
		case k == 1 && len(b) > 0:
			b[r.Intn(len(b))] = byte(r.Intn(256))
		case k == 2:
			i := r.Intn(len(b) + 1)
			b = append(b[:i], append([]byte{byte(r.Intn(256))}, b[i:]...)...)
		case k == 3 && len(b) > 0:
			i := r.Intn(len(b))
			b = append(b[:i], b[i+1:]...)
		case k == 4 && len(b) > 0:
			b = b[:r.Intn(len(b))]
		case k == 5 && len(b) >= 12:
			i := 4 + 2*r.Intn(4)
			v := []int{0, 1, 2, 3, 0xffff, r.Intn(65536)}[r.Intn(6)]
			b[i], b[i+1] = byte(v>>8), byte(v)
		case k == 6 && len(b) >= 2:
			i := r.Intn(len(b) - 1)
			v := []int{0, 1, 2, 4, 16, 0xffff, int(b[i])<<8 | int(b[i+1]) + 1, int(b[i])<<8 | int(b[i+1]) - 1}[r.Intn(8)]
			b[i], b[i+1] = byte(v>>8), byte(v)
		case k == 7 && len(b) >= 2:
			i := r.Intn(len(b) - 1)
			p := []int{12, r.Intn(len(b) + 4), i, i + 2}[r.Intn(4)]
			b[i], b[i+1] = byte(0xC0|p>>8&0x3F), byte(p)
		case k == 8 && len(other) > 0:
			i, j := r.Intn(len(b)+1), r.Intn(len(other))
			b = append(append([]byte(nil), b[:i]...), other[j:]...)
		}
	}
	if len(b) > 65535 {
		b = b[:65535]
	}
	return b
}

// wireRec is where a record sits in a message: its first octet, its
// RDATA and its end, with its section (0 answer, 1 authority, 2
// additional).
type wireRec struct {
	start, rdata, end, section int
	rtype                      uint16
}

// wireRecords walks a message miekg accepted, as miekg's unpack does,
// finding each record.
func wireRecords(b []byte) []wireRec {
	off := 12
	for q := int(b[4])<<8 | int(b[5]); q > 0; q-- {
		_, o, err := dns.UnpackDomainName(b, off)
		if err != nil {
			return nil
		}
		off = o + 4
	}
	var recs []wireRec
	for sec, i := 0, 6; sec < 3; sec, i = sec+1, i+2 {
		for n := int(b[i])<<8 | int(b[i+1]); n > 0; n-- {
			_, o, err := dns.UnpackDomainName(b, off)
			if err != nil || o+10 > len(b) {
				return recs
			}
			rd := o + 10
			end := rd + (int(b[o+8])<<8 | int(b[o+9]))
			if end > len(b) {
				return recs
			}
			recs = append(recs, wireRec{off, rd, end, sec, uint16(b[o])<<8 | uint16(b[o+1])})
			off = end
		}
	}
	return recs
}

// wirePrefix is the message cut after record k, with the counts to match.
func wirePrefix(b []byte, recs []wireRec, k int) []byte {
	p := append([]byte(nil), b[:recs[k].end]...)
	var counts [3]int
	for _, rec := range recs[:k+1] {
		counts[rec.section]++
	}
	for sec, c := range counts {
		p[6+2*sec], p[7+2*sec] = byte(c>>8), byte(c)
	}
	return p
}

// cutOffTypes are the types whose RDATA Blood refuses when it ends
// between two fields, where miekg zeroes the rest (an API.md divergence).
var cutOffTypes = map[uint16]bool{}

func init() {
	for _, name := range strings.Fields("MX SRV SOA HINFO RP AFSDB SSHFP TLSA SMIMEA URI NAPTR CERT LOC SVCB HTTPS DS CDS DNSKEY CDNSKEY RRSIG NSEC3 NSEC3PARAM KEY SIG DLV TA CSYNC ZONEMD MINFO TALINK KX PX RT LP L32 L64 NID GPOS HIP IPSECKEY AMTRELAY RKEY TKEY TSIG") {
		cutOffTypes[dns.StringToType[name]] = true
	}
}

// zeroedLike reports whether b is a with its zeroed fields read: equal
// field by field (the headers aside, embedded types such as HTTPS's SVCB
// compared through), but that a missing name ("") may have read as the
// root and a missing list or address as zeros.
func zeroedLike(a, b dns.RR) bool {
	va, vb := reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem()
	return va.Type() == vb.Type() && zeroedFields(va, vb)
}

var headerType = reflect.TypeOf(dns.RR_Header{})

func zeroedFields(va, vb reflect.Value) bool {
	for i := 0; i < va.NumField(); i++ {
		fa, fb := va.Field(i), vb.Field(i)
		switch {
		case fa.Type() == headerType:
		case va.Type().Field(i).Anonymous && fa.Kind() == reflect.Struct:
			if !zeroedFields(fa, fb) {
				return false
			}
		case fa.Kind() == reflect.String && fa.String() == "" && fb.String() == ".":
		case fa.Kind() == reflect.Slice && fa.Len() == 0 && allZero(fb):
			// No address (a nil net.IP), or an empty list.
		case !reflect.DeepEqual(fa.Interface(), fb.Interface()):
			return false
		}
	}
	return true
}

// allZero reports a slice of zero values.
func allZero(v reflect.Value) bool {
	for i := 0; i < v.Len(); i++ {
		if !v.Index(i).IsZero() {
			return false
		}
	}
	return true
}

// lengthWithoutData reports a record whose RDATA ends right after a
// length field: miekg keeps the length and no data.
func lengthWithoutData(rr dns.RR) bool {
	switch x := rr.(type) {
	case *dns.TKEY:
		return x.KeySize > 0 && x.Key == "" && x.OtherLen == 0 || x.OtherLen > 0 && x.OtherData == ""
	case *dns.TSIG:
		return x.MACSize > 0 && x.MAC == "" && x.OrigId == 0 && x.Error == 0 && x.OtherLen == 0 || x.OtherLen > 0 && x.OtherData == ""
	case *dns.NSEC3PARAM:
		return x.SaltLength > 0 && x.Salt == ""
	case *dns.NSEC3:
		return x.SaltLength > 0 && x.Salt == "" && x.HashLength == 0 && x.NextDomain == "" ||
			x.HashLength > 0 && x.NextDomain == "" && len(x.TypeBitMap) == 0
	case *dns.AMTRELAY:
		return (x.GatewayType == 1 || x.GatewayType == 2) && x.GatewayAddr == nil
	case *dns.IPSECKEY:
		return (x.GatewayType == 1 || x.GatewayType == 2) && x.GatewayAddr == nil && x.PublicKey == ""
	case *dns.HIP:
		return (x.HitLength > 0 && x.Hit == "" || x.PublicKeyLength > 0) && x.PublicKey == "" && len(x.RendezvousServers) == 0
	}
	return false
}

// cutOffRdata reports whether record rec's RDATA stops between fields,
// which miekg reads with the missing fields zero and Blood refuses: with
// up to 64 zero octets inserted at its end miekg reads the same fields,
// or it ends right after a length field.
func cutOffRdata(b []byte, rec wireRec, rr dns.RR) bool {
	if !cutOffTypes[rec.rtype] {
		return false
	}
	if lengthWithoutData(rr) {
		return true
	}
	for z := 1; z <= 64; z++ {
		ext := append(append(append([]byte(nil), b[:rec.end]...), make([]byte, z)...), b[rec.end:]...)
		n := rec.end - rec.rdata + z
		ext[rec.rdata-2], ext[rec.rdata-1] = byte(n>>8), byte(n)
		if got, _, err := dns.UnpackRR(ext, rec.start); err == nil && zeroedLike(rr, got) {
			return true
		}
	}
	return false
}

// pointerBreak reports whether the name at off breaks Blood's pointer
// rule, which miekg does not have: a pointer must lead strictly back and
// the name it reaches must end before it (an API.md divergence).
func pointerBreak(msg []byte, off int) bool {
	at, ceiling, hops := off, len(msg), 0
	for at < len(msg) && hops <= 126 {
		c := int(msg[at])
		if c == 0 {
			return false
		}
		if c&0xC0 == 0xC0 {
			if at+2 > ceiling {
				return true
			}
			target := (c&0x3F)<<8 | int(msg[at+1])
			if target >= at {
				return true
			}
			at, ceiling, hops = target, at, hops+1
			continue
		}
		if c&0xC0 == 0 && at+1+c > ceiling {
			return true
		}
		at += 1 + c
	}
	return false
}

// recordPointer reports whether a record's owner breaks Blood's pointer
// rule, or, for a type with names in its RDATA, a compression pointer in
// the RDATA does.
func recordPointer(msg []byte, rec wireRec) bool {
	if pointerBreak(msg, rec.start) {
		return true
	}
	if !rdataNames[rec.rtype] {
		return false
	}
	for at := rec.rdata; at+1 < rec.end; at++ {
		if msg[at]&0xC0 == 0xC0 && pointerBreak(msg, at) {
			return true
		}
	}
	return false
}

// rdataNames are the types with names in their RDATA.
var rdataNames = map[uint16]bool{}

func init() {
	for _, name := range strings.Fields("NS MD MF CNAME SOA MB MG MR PTR MINFO MX RP AFSDB RT SIG PX NXT SRV NAPTR KX DNAME RRSIG NSEC HIP TALINK LP SVCB HTTPS TKEY TSIG IPSECKEY AMTRELAY NSAPPTR") {
		if t, ok := dns.StringToType[name]; ok {
			rdataNames[t] = true
		}
	}
}

// optMisplaced reports what Blood's unpack refuses and miekg's keeps: an
// OPT outside the additional section, a second OPT, or an OPT whose
// owner is not the root.
func optMisplaced(m *dns.Msg) bool {
	opts := 0
	for i, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if rr.Header().Rrtype != dns.TypeOPT {
				continue
			}
			if i < 2 || rr.Header().Name != "." {
				return true
			}
			opts++
		}
	}
	return opts > 1
}

// retypeOPT is the message with each OPT Blood refuses given type 65280:
// one outside the additional section, with an owner not the root, or
// after the first.
func retypeOPT(f []byte, m *dns.Msg) []byte {
	b := append([]byte(nil), f...)
	rrs := append(append(append([]dns.RR(nil), m.Answer...), m.Ns...), m.Extra...)
	kept := false
	for k, rec := range wireRecords(f) {
		if rec.rtype != dns.TypeOPT || k >= len(rrs) {
			continue
		}
		if rec.section == 2 && rrs[k].Header().Name == "." && !kept {
			kept = true
			continue
		}
		b[rec.rdata-10], b[rec.rdata-9] = 0xFF, 0x00
	}
	return b
}

// optLocal checks a message miekg refuses for its OPT record's options.
// The options miekg refuses alone must print in Blood as LOCAL OPT, and
// all else must match miekg's message with those options' codes made
// unknown and then restored. It is why not, or "".
func optLocal(f []byte, rec wireRec, row string, compare func([]byte, *dns.Msg, string) string) string {
	type option struct {
		at   int
		code uint16
	}
	var opts []option
	var refused []int
	for at := rec.rdata; at+4 <= rec.end; {
		code, n := uint16(f[at])<<8|uint16(f[at+1]), int(f[at+2])<<8|int(f[at+3])
		if at+4+n > rec.end {
			return fmt.Sprintf("OPT option at %d overruns the RDATA", at)
		}
		alone := append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0x29, 0x10, 0, 0, 0, 0, 0, byte((4 + n) >> 8), byte(4 + n)}, f[at:at+4+n]...)
		if err := new(dns.Msg).Unpack(alone); err != nil {
			refused = append(refused, len(opts))
		}
		opts = append(opts, option{at, code})
		at += 4 + n
	}
	if len(refused) == 0 {
		return "miekg refuses the OPT record but none of its options"
	}
	b := append([]byte(nil), f...)
	for _, j := range refused {
		b[opts[j].at], b[opts[j].at+1] = 0xFD, 0xE9 // 65001
	}
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return "miekg refuses with the options made unknown: " + err.Error()
	}
	opt := m.IsEdns0()
	if opt == nil || len(opt.Option) != len(opts) {
		return "miekg's OPT has other options"
	}
	text := presentText(row)
	for _, j := range refused {
		local, ok := opt.Option[j].(*dns.EDNS0_LOCAL)
		if !ok {
			return fmt.Sprintf("option %d is not LOCAL in miekg", j)
		}
		local.Code = opts[j].code
		if want := "; LOCAL OPT: " + local.String(); !strings.Contains(text, want) {
			return fmt.Sprintf("Blood's text lacks %q", want)
		}
	}
	return compare(f, m, row)
}

// presentRows runs frames through the oracle's present mode, in batches
// under its input limit, each within a deadline: an error exit is a trap,
// a kill a hang.
func presentRows(t *testing.T, frames [][]byte) []string {
	t.Helper()
	var rows []string
	for len(frames) > 0 {
		var in bytes.Buffer
		n := 0
		for n < len(frames) && in.Len()+2+len(frames[n]) <= 8<<20 {
			in.Write([]byte{byte(len(frames[n]) >> 8), byte(len(frames[n]))})
			in.Write(frames[n])
			n++
		}
		cmd := oracleWithin(t, 60*time.Second, "present")
		cmd.Stdin = &in
		out, err := cmd.CombinedOutput()
		if err != nil {
			bisectWire(t, frames[:n])
			t.Fatalf("present: %v (a trap or hang): %.2000s", err, out)
		}
		got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		if len(got) != n {
			t.Fatalf("want %d rows got %d", n, len(got))
		}
		rows = append(rows, got...)
		frames = frames[n:]
	}
	return rows
}

// bisectWire narrows a batch the oracle failed on to one frame, logged.
// The batch is kept in a temporary file, logged first, and each run has
// 5 s.
func bisectWire(t *testing.T, frames [][]byte) {
	t.Helper()
	input := func(fs [][]byte) []byte {
		var in bytes.Buffer
		for _, f := range fs {
			in.Write([]byte{byte(len(f) >> 8), byte(len(f))})
			in.Write(f)
		}
		return in.Bytes()
	}
	keepBatch(t, "present", input(frames))
	fails := func(fs [][]byte) bool {
		cmd := oracleWithin(t, 5*time.Second, "present")
		cmd.Stdin = bytes.NewReader(input(fs))
		_, err := cmd.CombinedOutput()
		return err != nil
	}
	for len(frames) > 1 {
		if h := frames[:len(frames)/2]; fails(h) {
			frames = h
		} else {
			frames = frames[len(frames)/2:]
		}
	}
	if len(frames) == 1 && fails(frames) {
		t.Logf("failing frame %x", frames[0])
	} else {
		t.Logf("no single frame fails alone")
	}
}

// keepBatch writes an oracle batch that failed to a temporary file and
// logs its path.
func keepBatch(t *testing.T, mode string, in []byte) {
	t.Helper()
	f, err := os.CreateTemp("", "blood-dns-"+mode+"-*.in")
	if err != nil {
		t.Logf("keeping the batch: %v", err)
		return
	}
	defer f.Close()
	if _, err := f.Write(in); err != nil {
		t.Logf("keeping the batch: %v", err)
		return
	}
	t.Logf("failing %s batch in %s (oracle %s < it)", mode, f.Name(), mode)
}

// rawOptions are the options of a message's OPT record as received.
func rawOptions(b []byte) []dns.EDNS0 {
	var opts []dns.EDNS0
	for _, rec := range wireRecords(b) {
		if rec.rtype != dns.TypeOPT {
			continue
		}
		for at := rec.rdata; at+4 <= rec.end; {
			code, n := uint16(b[at])<<8|uint16(b[at+1]), int(b[at+2])<<8|int(b[at+3])
			if at+4+n > rec.end {
				break
			}
			opts = append(opts, &dns.EDNS0_LOCAL{Code: code, Data: append([]byte(nil), b[at+4:at+4+n]...)})
			at += 4 + n
		}
		break
	}
	return opts
}

// repackDiff names the first record whose repack differs.
func repackDiff(want []byte, got string) string {
	g, err := hex.DecodeString(got)
	if err != nil {
		return "repack: " + got
	}
	wr, gr := wireRecords(want), wireRecords(g)
	if len(wr) != len(gr) {
		return fmt.Sprintf("repack: %d records, want %d", len(gr), len(wr))
	}
	for k := range wr {
		a, b := want[wr[k].start:wr[k].end], g[gr[k].start:gr[k].end]
		if !bytes.Equal(a, b) {
			return fmt.Sprintf("repack record %d %s\n want %x\n  got %x", k, dns.TypeToString[wr[k].rtype], a, b)
		}
	}
	return "repack: header or question"
}

// presentText is the message text of a present row.
func presentText(row string) string {
	f := strings.Split(row, "\t")
	if len(f) < 2 {
		return ""
	}
	b, _ := hex.DecodeString(f[1])
	return string(b)
}

func isCAA(rr dns.RR) bool {
	_, ok := rr.(*dns.CAA)
	return ok
}

// fuzzTypes are every type miekg knows, for randomRecords.
var fuzzTypes []uint16

func init() {
	for t := range dns.TypeToString {
		fuzzTypes = append(fuzzTypes, t)
	}
	sort.Slice(fuzzTypes, func(i, j int) bool { return fuzzTypes[i] < fuzzTypes[j] })
}

// randomRecords is a message of records of random types with RDATA of
// random octets, often of a plausible shape: short, zero-heavy, or with
// a name or pointer at the start.
func randomRecords(r *rand.Rand) []byte {
	b := []byte{byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256)), 0, byte(r.Intn(2))}
	n := [3]int{r.Intn(4), r.Intn(3), r.Intn(3)}
	for _, c := range n {
		b = append(b, 0, byte(c))
	}
	if b[5] == 1 {
		b = append(b, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1)
	}
	for sec := 0; sec < 3; sec++ {
		for j := 0; j < n[sec]; j++ {
			if len(b) > 12 && r.Intn(2) == 0 {
				b = append(b, 0xC0, 12)
			} else {
				b = append(b, 0)
			}
			t := fuzzTypes[r.Intn(len(fuzzTypes))]
			if r.Intn(10) == 0 {
				t = uint16(r.Intn(65536))
			}
			b = append(b, byte(t>>8), byte(t), 0, byte([]int{1, 1, 3, 254, 255}[r.Intn(5)]), 0, 0, 1, 0)
			rd := make([]byte, []int{0, 1, 2, 3, 4, 5, 8, 16, 20, 40}[r.Intn(10)])
			for x := range rd {
				switch r.Intn(4) {
				case 0:
				case 1:
					rd[x] = byte(r.Intn(8))
				default:
					rd[x] = byte(r.Intn(256))
				}
			}
			if len(rd) >= 2 && r.Intn(4) == 0 {
				rd[0], rd[1] = 0xC0, 12
			}
			b = append(b, byte(len(rd)>>8), byte(len(rd)))
			b = append(b, rd...)
		}
	}
	return b
}

// wireEdges are a frame for each TestWireFuzz bucket of a pointer or
// OPT, which random frames reach rarely.
var wireEdges = []string{
	// An owner pointing forward, to the root in its type. (miekg reads
	// RDATA names within the RDATA, where a forward pointer cannot end
	// the name at the RDATA's end.)
	"000000000000000100000000" + "c00e000100010000000000040a000001",
	// A question name pointing forward, to the root in its class.
	"000000000001000000000000" + "c0100001" + "0001",
	// OPT in the answer section.
	"000000000000000100000000" + "0000291000000000000000",
	// OPT with an ECS option too short for miekg: Blood prints it as
	// LOCAL OPT 8.
	"000000000000000000000001" + "0000291000000000000005" + "0008000100",
}

// TestWireFuzz unpacks random and damaged messages with both libraries.
// Blood must not trap or hang, and must accept what miekg accepts and
// refuse what it refuses, but for the documented buckets.
func TestWireFuzz(t *testing.T) {
	r := fuzzRand(t, 9)
	n := fuzzCases(t, 6000)
	seeds := presentCorpus(rand.New(rand.NewSource(11)))
	frames := make([][]byte, n)
	for i := range frames {
		switch k := r.Intn(20); {
		case k == 0:
			b := make([]byte, r.Intn(64))
			r.Read(b)
			frames[i] = b
		case k < 6:
			frames[i] = randomRecords(r)
		default:
			frames[i] = wireMutate(r, seeds[r.Intn(len(seeds))].wire, seeds[r.Intn(len(seeds))].wire)
		}
	}
	// One edge per bucket, after the random frames so that case i stays
	// the seed's.
	for _, e := range wireEdges {
		b, _ := hex.DecodeString(e)
		frames = append(frames, b)
	}
	rows := presentRows(t, frames)
	counts := map[string]int{}
	type refused struct {
		i    int
		m    *dns.Msg
		recs []wireRec
	}
	var local []refused
	shown := 0
	report := func(i int, why string) {
		key := regexp.MustCompile(` record \d+`).ReplaceAllString(strings.SplitN(why, "\n", 2)[0], " record")
		key = regexp.MustCompile(` rdata [0-9a-f]*:.*`).ReplaceAllString(key, "")
		counts["?"+key]++
		if shown < 40 {
			shown++
			t.Logf("frame %d %x: %s", i, frames[i], why)
		}
	}
	// compare is why Blood's row for a message both accept differs from
	// miekg's m, or "".
	compare := func(f []byte, m *dns.Msg, row string) string {
		// Every option repacks as received (API.md).
		want, _, perr := expectRepack(m, rawOptions(f))
		fields := strings.Split(row, "\t")
		if perr != nil && strings.HasPrefix(fields[0], "packerr ") {
			counts["neither repacks"]++
		} else if perr != nil {
			return fmt.Sprintf("miekg repack fails (%v), Blood: %.40s", perr, fields[0])
		} else if fields[0] != hex.EncodeToString(want) {
			return repackDiff(want, fields[0])
		}
		expectLocalText(m)
		expectNullText(m)
		texts := []string{m.String()}
		for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
			for _, rr := range sec {
				texts = append(texts, rr.String())
			}
		}
		if len(fields)-1 != len(texts) {
			return fmt.Sprintf("%d texts, want %d", len(fields)-1, len(texts))
		}
		for j, w := range texts {
			if g, _ := hex.DecodeString(fields[j+1]); string(g) != w {
				return fmt.Sprintf("text %d differs\n want %q\n  got %q", j, w, g)
			}
		}
		return ""
	}
	// Frames past n0 are frames with misplaced OPTs retyped.
	n0 := len(frames)
	var retyped [][]byte
	var retypedFrom []int
	classify := func(i int) {
		f := frames[i]
		m := new(dns.Msg)
		gerr := m.Unpack(f)
		bad := strings.HasPrefix(rows[i], "err ")
		switch {
		case gerr != nil && bad:
			counts["both refuse"]++
		case gerr == nil && !bad:
			if i >= n0 {
				counts["OPT retyped, both accept"]++
			} else {
				counts["both accept"]++
			}
			if why := compare(f, m, rows[i]); why != "" {
				report(i, why)
			}
		case gerr != nil:
			recs := wireRecords(f)
			k := -1
			for j := range recs {
				if err := new(dns.Msg).Unpack(wirePrefix(f, recs, j)); err != nil {
					k = j
					break
				}
			}
			if k < 0 {
				report(i, "miekg refuses, no record to blame: "+gerr.Error())
				break
			}
			rec := recs[k]
			if rec.rtype == dns.TypeOPT {
				// An option miekg's option unpack refuses prints as
				// LOCAL OPT (an API.md divergence).
				if why := optLocal(f, rec, rows[i], compare); why != "" {
					report(i, why)
				} else {
					counts["OPT option LOCAL"]++
				}
				break
			}
			report(i, fmt.Sprintf("miekg refuses record %d %s rdata %x: %v", k, dns.TypeToString[rec.rtype], f[rec.rdata:rec.end], gerr))
		case i < n0 && bloodStricter(f) && (rows[i] == "err BadPointer" || rows[i] == "err ShortPacket"):
			// The question-name pointer rule (an API.md divergence).
			counts["question pointer"]++
		case i < n0 && optMisplaced(m):
			// Once the misplaced OPTs are of an unknown type, the
			// message must pass on its own; the refusal must be
			// InvalidRecord, or another record's (checked below).
			counts["OPT placement"]++
			retyped = append(retyped, retypeOPT(f, m))
			retypedFrom = append(retypedFrom, i)
		default:
			local = append(local, refused{i, m, wireRecords(f)})
		}
	}
	for i := range frames {
		classify(i)
	}
	frames = append(frames, retyped...)
	rows = append(rows, presentRows(t, retyped)...)
	for i := n0; i < len(frames); i++ {
		if o := rows[retypedFrom[i-n0]]; o != "err InvalidRecord" && o != rows[i] {
			report(i, fmt.Sprintf("misplaced OPT refused as %s, retyped as %s", o, rows[i]))
		}
		classify(i)
	}
	// Find the first record whose prefix Blood refuses.
	var prefixes [][]byte
	for _, l := range local {
		for k := range l.recs {
			prefixes = append(prefixes, wirePrefix(frames[l.i], l.recs, k))
		}
	}
	prow := presentRows(t, prefixes)
	at := 0
	for _, l := range local {
		k, kind := -1, ""
		for j := range l.recs {
			if k < 0 && strings.HasPrefix(prow[at+j], "err ") {
				k, kind = j, strings.TrimPrefix(prow[at+j], "err ")
			}
		}
		at += len(l.recs)
		if k < 0 {
			report(l.i, "Blood refuses, no record to blame: "+rows[l.i])
			continue
		}
		rr := append(append(append([]dns.RR(nil), l.m.Answer...), l.m.Ns...), l.m.Extra...)[k]
		switch {
		case kind == "ShortPacket" && cutOffRdata(frames[l.i], l.recs[k], rr):
			counts["RDATA cut off"]++
		case (kind == "BadPointer" || kind == "ShortPacket") && recordPointer(frames[l.i], l.recs[k]):
			// Judged on the whole message: in the prefix, a forward
			// pointer may lead past the end. After the cut-off check, as
			// octets that look like a pointer may be other fields.
			counts["record pointer"]++
		case kind == "InvalidRecord" && amtrelayDiscovery(rr):
			// D with a gateway type: miekg reads no gateway (API.md).
			counts["AMTRELAY D gateway"]++
		case kind == "InvalidRecord" && isCAA(rr) && !utf8.ValidString(string(unescapeString(rr.(*dns.CAA).Tag))):
			// A Blood str must be UTF-8 (an API.md divergence).
			counts["CAA tag not UTF-8"]++
		default:
			report(l.i, fmt.Sprintf("Blood refuses (%s) record %d %s rdata %x: %s", kind, k, dns.TypeToString[rr.Header().Rrtype], frames[l.i][l.recs[k].rdata:l.recs[k].end], rr))
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("%6d %s", counts[k], k)
		if strings.HasPrefix(k, "?") {
			t.Errorf("%d frames diverge outside the buckets: %s", counts[k], k[1:])
		}
	}
}

// zoneTokens are the pieces of random zone text: names, numbers, types,
// classes, directives, quotes, parentheses, escapes and blanks.
var zoneTokens = strings.Fields(`@ www a.b. x.example. * *.w _sip._tcp \. \\ \" \0 \00 \065 \256 \x
	0 1 7 255 256 65535 65536 4294967295 4294967296 -1 1h 1w2d 3600 1.2 300s
	A AAAA NS MX CNAME SOA TXT SRV PTR CAA HINFO TYPE99 TYPE65534 CLASS7 IN CH HS NONE ANY
	192.0.2.1 2001:db8::1 ::1 1.2.3 issue "x" "" "a\"b" " ( ) ; ;c $TTL $ORIGIN $GENERATE $INCLUDE
	\# 1-3 ${1,2,x} $ 10 10.10.10.10 ff abcd Zm9v ==`)

// zoneSoup is a zone of random tokens and separators.
func zoneSoup(r *rand.Rand) string {
	var b strings.Builder
	for n := r.Intn(40); n > 0; n-- {
		b.WriteString(zoneTokens[r.Intn(len(zoneTokens))])
		b.WriteString([]string{" ", " ", " ", "\t", "\n", "\n", "", "  \n "}[r.Intn(8)])
	}
	return b.String()
}

// goZoneText parses text with miekg's ZoneParser, includes off, as the
// oracle's zone-fuzz mode does.
// Each record's alternative texts are those Blood may print by its
// documented rules: canonical name escapes (canonicalText) and the text
// of the record repacked and unpacked.
func goZoneText(text, origin string) ([]zoneRow, map[int][]string, []dns.RR) {
	alts := map[int][]string{}
	var rrs []dns.RR
	zp := dns.NewZoneParser(strings.NewReader(text), origin, "fuzz.zone")
	var rows []zoneRow
	for rr, ok := zp.Next(); ok && len(rows) < 1000; rr, ok = zp.Next() {
		wire, perr := packAnswer(rr)
		if perr != nil {
			wire = "packerr"
		}
		alts[len(rows)] = []string{canonicalText(rr).String()}
		// An empty owner does not pack, so unpack with the root
		// owner and put the empty one back.
		src := rr
		if rr.Header().Name == "" {
			src = dns.Copy(rr)
			src.Header().Name = "."
		}
		if u := unpacked(src); u != nil {
			c := dns.Copy(u)
			if c.Header().Name = ""; rr.Header().Name != "" {
				c.Header().Name = canonicalName(rr.Header().Name)
			}
			u.Header().Name = rr.Header().Name
			alts[len(rows)] = append(alts[len(rows)], u.String(), c.String())
		}
		rrs = append(rrs, rr)
		rows = append(rows, zoneRow{"rr", wire, rr.String(), ""})
	}
	if len(rows) == 1000 {
		return rows, alts, rrs
	}
	if err := zp.Err(); err != nil {
		return append(rows, zoneRow{kind: "err", text: err.Error()}), alts, rrs
	}
	return append(rows, zoneRow{kind: "end"}), alts, rrs
}

// bloodZoneTexts runs zones through the oracle's zone-fuzz mode, within a
// deadline: an error exit is a trap, a kill a hang.
func bloodZoneTexts(t *testing.T, texts, origins []string) [][]zoneRow {
	t.Helper()
	input := func(texts, origins []string) string {
		var in strings.Builder
		for i := range texts {
			in.WriteString(hex.EncodeToString([]byte(origins[i])) + "\t" + hex.EncodeToString([]byte(texts[i])) + "\n")
		}
		return in.String()
	}
	cmd := oracleWithin(t, 60*time.Second, "zone-fuzz")
	cmd.Stdin = strings.NewReader(input(texts, origins))
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Narrow the batch to one text, each run with 5 s.
		keepBatch(t, "zone-fuzz", []byte(input(texts, origins)))
		fails := func(texts, origins []string) bool {
			cmd := oracleWithin(t, 5*time.Second, "zone-fuzz")
			cmd.Stdin = strings.NewReader(input(texts, origins))
			_, err := cmd.CombinedOutput()
			return err != nil
		}
		for len(texts) > 1 {
			h := len(texts) / 2
			if fails(texts[:h], origins[:h]) {
				texts, origins = texts[:h], origins[:h]
			} else {
				texts, origins = texts[h:], origins[h:]
			}
		}
		if fails(texts, origins) {
			t.Fatalf("zone-fuzz: %v (a trap or hang) on %q origin %q: %.2000s", err, texts[0], origins[0], out)
		}
		t.Fatalf("zone-fuzz: %v (a trap or hang), no single text fails alone: %.2000s", err, out)
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != len(texts) {
		t.Fatalf("zone-fuzz: want %d lines got %d", len(texts), len(lines))
	}
	unhex := func(s string) string {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("zone-fuzz: bad hex %q", s)
		}
		return string(b)
	}
	all := make([][]zoneRow, len(lines))
	for i, line := range lines {
		for _, f := range strings.Split(line, "\t") {
			switch {
			case f == "END":
				all[i] = append(all[i], zoneRow{kind: "end"})
			case strings.HasPrefix(f, "E"):
				all[i] = append(all[i], zoneRow{kind: "err", text: unhex(f[1:])})
			case strings.HasPrefix(f, "R"):
				wire, text, _ := strings.Cut(f[1:], ",")
				all[i] = append(all[i], zoneRow{kind: "rr", wire: wire, text: unhex(text)})
			case f == "":
			default:
				t.Fatalf("zone-fuzz: bad field %q", f)
			}
		}
	}
	return all
}

// standalone reports whether miekg reads line in a zone as NewRR reads
// it alone: it opens no group or quote and owes nothing to an origin,
// default TTL, or owner or class before it, or a line after it.
func standalone(line string) bool {
	if !zoneClosed([]string{line}) {
		return false
	}
	alone, aerr := dns.NewRR(line)
	zp := dns.NewZoneParser(strings.NewReader("$TTL 7\nzz. CH TXT x\n"+line+"\nzz. CH TXT y\n"), "zz.", "")
	zp.Next()
	in, ok := zp.Next()
	zerr := zp.Err()
	switch {
	case aerr != nil:
		am, at, _, ac, aok := splitError(aerr.Error())
		if zerr == nil {
			return false
		}
		zm, zt, zl, zc, zok := splitError(zerr.Error())
		return aok && zok && zl == 3 && am == zm && at == zt && ac == zc
	case alone == nil:
		return !ok && zerr == nil
	}
	return ok && zerr == nil && in.String() == alone.String()
}

// newRRRows are Blood's new_rr rows for lines, in batches under the
// mode's 16 MiB input limit.
func newRRRows(t *testing.T, lines []string) []string {
	t.Helper()
	var rows []string
	for len(lines) > 0 {
		var in strings.Builder
		n := 0
		for n < len(lines) && in.Len()+2*len(lines[n])+1 <= 8<<20 {
			in.WriteString(hex.EncodeToString([]byte(lines[n])) + "\n")
			n++
		}
		cmd := oracleWithin(t, 60*time.Second, "newrr")
		cmd.Stdin = strings.NewReader(in.String())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("newrr: %v: %.2000s", err, out)
		}
		got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		if len(got) != n {
			t.Fatalf("newrr: want %d rows got %d", n, len(got))
		}
		rows = append(rows, got...)
		lines = lines[n:]
	}
	return rows
}

// zoneClosed reports whether zone text lines leave no parenthesized
// group, quoted string or escape open, so that a line after them starts
// a record.
func zoneClosed(lines []string) bool {
	depth, quote := 0, false
	for _, l := range lines {
		escape := false
		for _, c := range []byte(l) {
			switch {
			case escape:
				escape = false
			case c == '\\':
				escape = true
			case c == '"':
				quote = !quote
			case quote:
			case c == ';':
				goto next
			case c == '(':
				depth++
			case c == ')':
				depth--
			}
		}
		if escape {
			return false
		}
	next:
	}
	return depth == 0 && !quote
}

// emptyRdataWire reports Blood's wire for a record with no RDATA where
// miekg packs zero fields: the same octets up to the RDLENGTH, which is 0
// and ends Blood's message, where miekg's gives the length of the rest.
func emptyRdataWire(gold, blood string) bool {
	n := len(blood)
	if n < 4 || n >= len(gold) || blood[n-4:] != "0000" || gold[:n-4] != blood[:n-4] {
		return false
	}
	l, err := strconv.ParseUint(gold[n-4:n], 16, 16)
	return err == nil && int(l)*2 == len(gold)-n
}

// zoneError splits a zone error's text past its file name.
func zoneError(text string) (msg, tok string, line, col int, ok bool) {
	_, rest, _ := strings.Cut(text, ": dns: ")
	return splitError("dns: " + rest)
}

// zoneNameEscape reports Blood refusing a name with an escape its packer
// refuses (`\1x`, `\256`, a final lone `\`), an API.md divergence, where
// miekg takes the name and reads on: to a record made from the name, the
// end after a $ORIGIN, or an error at or after Blood's.
func zoneNameEscape(blood, text string, gold zoneRow) bool {
	bMsg, bTok, bLine, bCol, ok := zoneError(blood)
	if !ok || !nameMessages[bMsg] || !badNameEscape(bTok) {
		return false
	}
	switch gold.kind {
	case "rr":
		return fromName(gold, bMsg, bTok)
	case "end":
		// After a $ORIGIN, or an owner on the last line with no type
		// after it.
		return bMsg == "bad origin name" || bMsg == "bad owner name" && bLine == strings.Count(strings.TrimRight(text, " \t\n"), "\n")+1
	}
	gMsg, gTok, gLine, gCol, ok := zoneError(gold.text)
	if !ok {
		return false
	}
	if bMsg == "bad origin name" && gMsg == "$INCLUDE directive not allowed" && (gLine < bLine || gLine == bLine && gCol < bCol) {
		// miekg takes the $INCLUDE origin and then refuses the
		// directive, at the file name before it (on an earlier line
		// when a "(" spans the directive over lines).
		return true
	}
	return gLine > bLine || gLine == bLine && gCol >= bCol || bMsg != "bad owner name" && strings.TrimSpace(gTok) == ""
}

// fromName reports whether miekg's record g was made from the name tok
// that Blood refused with msg: after a $ORIGIN, any record (miekg read
// on); otherwise tok's labels, as miekg packs them, start the owner (for
// "bad owner name") or appear in the RDATA.
func fromName(g zoneRow, msg, tok string) bool {
	if msg == "bad origin name" {
		return true
	}
	buf := make([]byte, 2048)
	off, err := dns.PackDomainName(dns.Fqdn(tok), buf, 0, nil, false)
	if err != nil || len(g.wire) < 24 || g.wire == "packerr" {
		return false
	}
	labels := hex.EncodeToString(buf[:off])
	if !dns.IsFqdn(tok) {
		labels = strings.TrimSuffix(labels, "00")
	}
	body := g.wire[24:]
	if msg == "bad owner name" {
		return strings.HasPrefix(body, labels)
	}
	for i := 0; i+len(labels) <= len(body); i += 2 {
		if body[i:i+len(labels)] == labels {
			return true
		}
	}
	return false
}

// nameWire is the wire length of a name without its root octet, or -1.
func nameWire(name string) int {
	if name == "." {
		return 0
	}
	buf := make([]byte, 1024)
	off, err := dns.PackDomainName(dns.Fqdn(name), buf, 0, nil, false)
	if err != nil {
		return -1
	}
	return off - 1
}

// tooLong reports a relative name that origin (absolute) makes longer
// than 255 octets.
func tooLong(name, origin string) bool {
	n, o := nameWire(name), nameWire(origin)
	return n >= 0 && o >= 0 && n+o+1 > 255
}

// below appends a relative name to an absolute origin.
func below(name, origin string) string {
	if origin == "." {
		return name + "."
	}
	return name + "." + origin
}

var generateOrigin = regexp.MustCompile(`^\$GENERATE[ \t]+(\d+)-(\d+)(?:/(\d+))?[ \t]+\\\$ORIGIN[ \t]+([^ \t;()"{}\\]+)[ \t]*(?:;.*)?$`)

// zoneLongName reports Blood refusing a relative name that the origin
// in play makes longer than 255 octets, which miekg takes (an API.md
// divergence). The origin in play is simulated line by line: the
// initial one, then each plain $ORIGIN line's, then each step of a
// $GENERATE of $ORIGINs, which chains them; the refused token must be
// the name, or the step, that passes 255 octets. miekg must have taken
// the name: gold row j is the record made from it, or the end after a
// $ORIGIN, or, with the name in the text cut to one label, miekg gives
// the same row (it failed on a later field).
func zoneLongName(blood string, gold []zoneRow, j int, text, origin string) bool {
	bMsg, bTok, bLine, _, ok := zoneError(blood)
	if !ok || !nameMessages[bMsg] || dns.IsFqdn(bTok) || nameWire(bTok) < 0 {
		return false
	}
	g := gold[j]
	took := g.kind == "rr" && fromName(g, bMsg, bTok) || g.kind == "end" && bMsg == "bad origin name"
	// The line the token starts on: the last place it is written that
	// ends by Blood's error line.
	at := -1
	for i := strings.Index(text, bTok); i >= 0 && strings.Count(text[:i+len(bTok)], "\n") <= bLine; {
		at = i
		k := strings.Index(text[i+1:], bTok)
		if k < 0 {
			break
		}
		i += 1 + k
	}
	if !took && at >= 0 {
		short, _, _ := goZoneText(text[:at]+"q"+text[at+len(bTok):], origin)
		if j < len(short) {
			s := short[j]
			sMsg, _, _, _, _ := zoneError(s.text)
			gMsg, _, _, _, _ := zoneError(g.text)
			took = s.kind == g.kind && (g.kind != "err" || sMsg == gMsg)
		}
	}
	tokLine := bLine
	if at >= 0 {
		tokLine = strings.Count(text[:at], "\n") + 1
	}
	cur := ""
	if origin != "" {
		cur = dns.Fqdn(origin)
	}
	for ln, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if m := generateOrigin.FindStringSubmatch(line); m != nil && cur != "" {
			lo, _ := strconv.Atoi(m[1])
			hi, _ := strconv.Atoi(m[2])
			step := 1
			if m[3] != "" {
				step, _ = strconv.Atoi(m[3])
			}
			for i := lo; step > 0 && i <= hi; i += step {
				name := strings.ReplaceAll(m[4], "$", strconv.Itoa(i))
				switch {
				case dns.IsFqdn(name):
					cur = name
				case tooLong(name, cur):
					// miekg takes the generated name and reads on past
					// the $GENERATE line.
					_, _, gLine, _, _ := zoneError(g.text)
					return bMsg == "bad origin name" && name == bTok &&
						(g.kind == "end" || g.kind == "rr" || g.kind == "err" && gLine > ln+1)
				default:
					cur = below(name, cur)
				}
			}
			continue
		}
		if ln+1 == tokLine {
			return took && cur != "" && tooLong(bTok, cur)
		}
		if len(f) >= 2 && f[0] == "$ORIGIN" && line[0] == '$' {
			switch {
			case dns.IsFqdn(f[1]):
				cur = f[1]
			case cur == "" || nameWire(f[1]) < 0:
				return false
			default:
				cur = below(f[1], cur)
			}
		}
	}
	return false
}

// TestZoneFuzz parses random and damaged zone text with both libraries:
// Blood must not trap or hang, and must give the same records, wire and
// text, and the same error, but for the documented buckets. The text is
// valid UTF-8: Blood's parser takes a str.
func TestZoneFuzz(t *testing.T) {
	r := fuzzRand(t, 19)
	n := fuzzCases(t, 3000)
	origins := []string{"example.", "a.b.", "", ".", "example"}
	texts, zoneOrigins := make([]string, n), make([]string, n)
	corpusLines := make([]map[int]string, n)
	for i := range texts {
		switch k := r.Intn(4); k {
		case 0:
			texts[i] = zoneSoup(r)
		default:
			// Includes are off in both parsers, so $INCLUDE lines
			// must fail alike.
			s := zoneLines(r, 1+r.Intn(12), []string{"inc.zone", "missing.zone"})
			for m := r.Intn(4); m > 0; m-- {
				s = zoneMutate(r, s)
			}
			lines := strings.Split(strings.ToValidUTF8(s, ""), "\n")
			if r.Intn(4) != 0 {
				lines = append([]string{"$TTL 300"}, lines...)
			}
			// new_rr's corpus brings the other types, a record a line,
			// where the text before leaves no group or quote open.
			inserted := map[string]bool{}
			if r.Intn(2) == 0 {
				for _, rr := range newRRCorpus(r, 1+r.Intn(4)) {
					// Some damaged, as TestNewRR damages them.
					if r.Intn(3) == 0 {
						rr = mutate(r, rr)
					}
					if !utf8.ValidString(rr) || strings.ContainsAny(rr, "\n\r") || inserted[rr] || !standalone(rr) {
						continue
					}
					var at []int
					for k := 0; k <= len(lines); k++ {
						if zoneClosed(lines[:k]) {
							at = append(at, k)
						}
					}
					if len(at) == 0 {
						break
					}
					k := at[r.Intn(len(at))]
					lines = append(lines[:k], append([]string{rr}, lines[k:]...)...)
					inserted[rr] = true
				}
			}
			texts[i] = strings.Join(lines, "\n")
			// Find the new_rr lines again, numbered from 1.
			corpusLines[i] = map[int]string{}
			for k, l := range lines {
				if inserted[l] {
					corpusLines[i][k+1] = l
				}
			}
		}
		texts[i] = strings.ToValidUTF8(texts[i], "")
		zoneOrigins[i] = origins[r.Intn(len(origins))]
	}
	blood := bloodZoneTexts(t, texts, zoneOrigins)
	counts := map[string]int{}
	// Blood's new_rr rows for the new_rr lines, each judged as TestNewRR
	// judges them.
	var nrLines []string
	nrIndex := map[string]int{}
	for i := range texts {
		for _, l := range corpusLines[i] {
			if _, ok := nrIndex[l]; !ok {
				nrIndex[l] = len(nrLines)
				nrLines = append(nrLines, l)
			}
		}
	}
	nrRows := newRRRows(t, nrLines)
	nrCounts := map[string]int{}
	for k, l := range nrLines {
		for _, e := range judgeNewRR(l, nrRows[k], nrCounts) {
			counts["?new_rr line"]++
			t.Log(e)
		}
	}
	t.Logf("%d new_rr lines: %v", len(nrLines), nrCounts)
	// fromCorpus reports a row of case i made from a new_rr line: miekg's
	// row is NewRR's for the line, and Blood's its new_rr row.
	fromCorpus := func(i int, g, b zoneRow, rr dns.RR) bool {
		line := 0
		if g.kind == "rr" && rr != nil {
			for n, l := range corpusLines[i] {
				if x, err := dns.NewRR(l); err == nil && x != nil && x.String() == rr.String() {
					line = n
				}
			}
		} else if g.kind == "err" {
			_, _, line, _, _ = zoneError(g.text)
		}
		l, ok := corpusLines[i][line]
		if !ok {
			return false
		}
		x, err := dns.NewRR(l)
		switch g.kind {
		case "rr":
			if err != nil || x == nil || x.String() != g.text {
				return false
			}
		case "err":
			gm, gt, _, gc, _ := zoneError(g.text)
			if err == nil {
				return false
			}
			if nm, nt, _, nc, ok := splitError(err.Error()); !ok || gm != nm || gt != nt || gc != nc {
				return false
			}
		default:
			return false
		}
		f := strings.Split(nrRows[nrIndex[l]], "\t")
		switch b.kind {
		case "rr":
			text, _ := hex.DecodeString(f[len(f)-2])
			return f[0] == "ok" && f[1] == b.wire && string(text) == b.text
		case "err":
			text, _ := hex.DecodeString(f[len(f)-1])
			bm, bt, bl, bc, ok := zoneError(b.text)
			nm, nt, _, nc, nok := splitError(string(text))
			return f[0] == "err" && ok && nok && bl == line && bm == nm && bt == nt && bc == nc
		}
		return false
	}
	shown := 0
	report := func(i int, key, detail string) {
		counts["?"+key]++
		if shown < 30 {
			shown++
			t.Logf("zone %q origin %q: %s", texts[i], zoneOrigins[i], detail)
		}
	}
	for i := range texts {
		gold, alts, rrs := goZoneText(texts[i], zoneOrigins[i])
		got := blood[i]
		for j := 0; j < len(gold) || j < len(got); j++ {
			if j >= len(gold) || j >= len(got) {
				report(i, "row count", fmt.Sprintf("rows\n want %v\n  got %v", gold, got))
				break
			}
			g, b := gold[j], got[j]
			if b.kind == "err" && g.text != b.text && zoneNameEscape(b.text, texts[i], g) {
				counts["name escape"]++
				break
			}
			if b.kind == "err" && g.text != b.text && zoneLongName(b.text, gold, j, texts[i], zoneOrigins[i]) {
				counts["long name"]++
				break
			}
			var rr dns.RR
			if j < len(rrs) {
				rr = rrs[j]
			}
			if (g.kind != b.kind || g.wire != b.wire || g.text != b.text) && fromCorpus(i, g, b, rr) {
				counts["new_rr line"]++
				if g.kind == "err" || b.kind == "err" {
					break
				}
				continue
			}
			if g.kind != b.kind {
				report(i, g.kind+" vs "+b.kind, fmt.Sprintf("row %d\n want %+v\n  got %+v", j, g, b))
				break
			}
			switch g.kind {
			case "rr":
				counts["record"]++
				switch {
				case g.wire == b.wire:
				case strings.HasPrefix(g.text, "\t") && b.wire == "packerr":
					// No owner: miekg packs the empty name as the root.
					counts["empty owner"]++
				case zeroRdata(rrs[j]) && emptyRdataWire(g.wire, b.wire):
					// No RDATA: miekg packs the zero fields, Blood the
					// RFC 2136 empty value (API.md).
					counts["empty RDATA"]++
				default:
					report(i, "wire", fmt.Sprintf("row %d wire\n want %s\n  got %s", j, g.wire, b.wire))
				}
				if g.text != b.text && slices.Contains(alts[j], b.text) {
					counts["canonical text"]++
				} else if g.text != b.text {
					report(i, "text", fmt.Sprintf("row %d text\n want %q\n  got %q", j, g.text, b.text))
				}
			case "err":
				if g.text == b.text {
					counts["error"]++
				} else {
					report(i, "error text", fmt.Sprintf("error\n want %s\n  got %s", g.text, b.text))
				}
			default:
				counts[g.kind]++
			}
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("%6d %s", counts[k], k)
		if strings.HasPrefix(k, "?") {
			t.Errorf("%d diverge outside the buckets: %s", counts[k], k[1:])
		}
	}
}

// TestZoneLongName pins the "long name" bucket: miekg takes a relative
// name that the origin, or a chain of generated $ORIGINs, makes longer
// than 255 octets, and Blood refuses it.
func TestZoneLongName(t *testing.T) {
	rel := strings.Repeat(strings.Repeat("y", 63)+".", 3) + strings.Repeat("y", 60)
	texts := []string{rel + " 60 A 192.0.2.1\n", rel + " 60 A 192.0.2.1\n", "$GENERATE 0-99 \\$ORIGIN o$.g\n",
		// miekg takes the Mbox and fails on the serial.
		"a. 60 SOA ns. " + rel + " x 2 3 4 5\n",
		// A chain that stays short, then an owner too long for it.
		"$GENERATE 0-2 \\$ORIGIN o$\n" + rel + " 60 A 192.0.2.1\n",
		// Not too long: an escape (the name escape bucket).
		"\\256 60 A 192.0.2.1\n",
		// Blood refuses the name, but miekg fails before taking it.
		"$TTL x\n" + rel + " 60 A 192.0.2.1\n",
		// miekg takes the chain and fails on a later line.
		"$GENERATE 0-99 \\$ORIGIN o$.g\n$GENERATE x\n",
		// Both refuse the modifier before any step.
		"$GENERATE 0-99 \\$ORIGIN o$.g ${\n"}
	origins := []string{"a.", ".", "example.", "a.", "a.", "a.", "a.", "example.", "example."}
	blood := bloodZoneTexts(t, texts, origins)
	for i, want := range []string{"long name", "same", "long name", "long name", "long name", "differ", "same", "long name", "same"} {
		gold, _, _ := goZoneText(texts[i], origins[i])
		got := "differ"
		switch {
		case fmt.Sprint(gold) == fmt.Sprint(blood[i]):
			got = "same"
		case blood[i][0].kind == "err" && zoneLongName(blood[i][0].text, gold, 0, texts[i], origins[i]):
			got = "long name"
		}
		if got != want {
			t.Errorf("zone %q origin %q: %s, want %s\n gold %v\n blood %v", texts[i], origins[i], got, want, gold, blood[i])
		}
	}
}

// TestZeroedLike pins zeroedLike on embedded types: an HTTPS (an SVCB
// inside) that differs in a field must not compare as zeroed-like.
func TestZeroedLike(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"a. HTTPS 1 . alpn=h2", "a. HTTPS 1 . alpn=h2", true},
		{"a. HTTPS 1 . alpn=h2", "a. HTTPS 2 . alpn=h2", false},
		{"a. CDS 1 13 2 AABB", "a. CDS 1 13 1 AABB", false},
		{"a. SIG A 13 2 300 20250101000000 20240101000000 1 a. AAAA", "a. SIG A 13 2 300 20250101000000 20240101000000 2 a. AAAA", false},
		{"a. MX 0 b.", "a. MX 1 b.", false},
	} {
		a, err := dns.NewRR(c.a)
		if err != nil {
			t.Fatal(err)
		}
		b, err := dns.NewRR(c.b)
		if err != nil {
			t.Fatal(err)
		}
		if got := zeroedLike(a, b); got != c.want {
			t.Errorf("zeroedLike(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
	a, _ := dns.NewRR("a. MX 0 b.")
	b := dns.Copy(a)
	a.(*dns.MX).Mx = ""
	b.(*dns.MX).Mx = "."
	if !zeroedLike(a, b) {
		t.Errorf("an empty name read as the root is zeroed-like")
	}
}
