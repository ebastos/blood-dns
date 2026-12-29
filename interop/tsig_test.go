package interop

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// tsigAlgorithms are the algorithm names stubs carry: miekg's five HMACs,
// in other cases, MD5 (which miekg no longer signs with), and names
// without an HMAC.
var tsigAlgorithms = []string{
	dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512,
	dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512,
	"HMAC-SHA256.", "Hmac-Sha224.", "HMAC-SHA1.", dns.HmacMD5, "hmac-sha256.example.", "bogus.", ".",
}

// tsigOwners are key names: plain, upper case, escaped and long.
var tsigOwners = []string{
	"testkey.", "TestKey.", "key.example.com.", "\\065.key.", "k\\.ey.", ".",
	strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + ".",
}

// tsigSecretBytes is a random key around the HMAC block sizes (64 and 128
// octets; longer keys are hashed first).
func tsigSecretBytes(r *rand.Rand) []byte {
	sizes := []int{0, 1, 16, 20, 28, 32, 48, 55, 56, 63, 64, 65, 100, 127, 128, 129, 200}
	b := make([]byte, sizes[r.Intn(len(sizes))])
	r.Read(b)
	return b
}

// tsigSecret is a base64 secret, now and then one that does not decode
// (miekg decodes it only when it signs; Blood up front).
func tsigSecret(r *rand.Rand) string {
	if r.Intn(40) == 0 {
		return pick(r, []string{"abc", "@@@@", "QUJD=", "QUJDRA==\nQQ", "QUJDRA=="})
	}
	return base64.StdEncoding.EncodeToString(tsigSecretBytes(r))
}

func tsigBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	r.Read(b)
	return b
}

// tsigBody is a random message without TSIG: an update or a query, some A
// and TXT records (of random length, which moves the MAC input across
// block boundaries) and now and then an OPT record.
func tsigBody(r *rand.Rand) *dns.Msg {
	m := new(dns.Msg)
	m.Id = uint16(r.Intn(65536))
	if r.Intn(2) == 0 {
		m.SetUpdate("example.com.")
		m.Id = uint16(r.Intn(65536))
	} else {
		m.SetQuestion(pick(r, []string{"example.com.", "a.example.org.", "X.Y."}), dns.TypeA)
	}
	m.Response = r.Intn(2) == 0
	if r.Intn(10) == 0 {
		m.Rcode = r.Intn(16)
	}
	for n := r.Intn(4); n > 0; n-- {
		if r.Intn(2) == 0 {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: "a.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600}, A: []byte{192, 0, 2, byte(r.Intn(256))}})
		} else {
			txt := strings.Repeat("t", r.Intn(200))
			m.Ns = append(m.Ns, &dns.TXT{Hdr: dns.RR_Header{Name: "t.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{txt}})
		}
	}
	if r.Intn(4) == 0 {
		m.SetEdns0(1232, r.Intn(2) == 0)
	}
	return m
}

type tsigStub struct {
	owner, algorithm         string
	class                    uint16
	ttl                      uint32
	timeSigned               uint64
	fudge, origID, errorCode uint16
	other                    []byte
}

func (s tsigStub) rr() *dns.TSIG {
	return &dns.TSIG{
		Hdr:       dns.RR_Header{Name: s.owner, Rrtype: dns.TypeTSIG, Class: s.class, Ttl: s.ttl},
		Algorithm: s.algorithm, TimeSigned: s.timeSigned, Fudge: s.fudge,
		OrigId: s.origID, Error: s.errorCode,
		OtherLen: uint16(len(s.other)), OtherData: hex.EncodeToString(s.other),
	}
}

// randomStub is a stub TSIG record: a time of 0 (now), near now, or at
// and past the 48-bit limit; a fudge of 0 (300) or small; the error codes
// that skip signing; other data now and then near the 4096-octet limit of
// miekg's TSIG variables buffer.
func randomStub(r *rand.Rand, now uint64) tsigStub {
	s := tsigStub{owner: pick(r, tsigOwners), algorithm: pick(r, tsigAlgorithms), class: dns.ClassANY, origID: uint16(r.Intn(65536))}
	switch r.Intn(30) {
	case 0:
		s.owner = "k" + pick(r, refusedEscapes) + "."
	case 1:
		s.algorithm = "hmac" + pick(r, refusedEscapes) + "."
	}
	if r.Intn(10) == 0 {
		s.class = uint16(r.Intn(256))
	}
	if r.Intn(10) == 0 {
		s.ttl = r.Uint32()
	}
	switch r.Intn(12) {
	case 0:
		s.timeSigned = 0
	case 1:
		s.timeSigned = 1<<48 - 1
	case 2:
		s.timeSigned = 1 << 48
	case 3:
		s.timeSigned = uint64(r.Int63n(1 << 48))
	default:
		s.timeSigned = now - 400 + uint64(r.Intn(800))
	}
	switch r.Intn(4) {
	case 0:
		s.fudge = 0
	case 1:
		s.fudge = uint16(r.Intn(10))
	default:
		s.fudge = 300
	}
	switch r.Intn(10) {
	case 0:
		s.errorCode = dns.RcodeBadSig
	case 1:
		s.errorCode = dns.RcodeBadKey
	case 2:
		s.errorCode = dns.RcodeBadTime
	case 3:
		s.errorCode = uint16(r.Intn(65536))
	}
	switch r.Intn(20) {
	case 0:
		s.other = tsigBytes(r, 3990+r.Intn(120))
	case 1, 2, 3:
		s.other = tsigBytes(r, r.Intn(130))
	case 4:
		s.other = tsigBytes(r, 6)
	}
	return s
}

func tsigRequestMAC(r *rand.Rand) []byte {
	switch r.Intn(6) {
	case 0:
		return tsigBytes(r, 1)
	case 1, 2:
		return tsigBytes(r, 2+r.Intn(64))
	}
	return nil
}

// tsigOutcome is miekg's error as the oracle writes Blood's: "ok", the
// TSIG error text, the base64 error, or "unpack" for any other.
func tsigOutcome(err error) string {
	var b64 base64.CorruptInputError
	switch {
	case err == nil:
		return "ok"
	case err == dns.ErrSig, err == dns.ErrTime, err == dns.ErrKeyAlg, err == dns.ErrNoSig, err == dns.ErrAuth:
		return err.Error()
	case err.Error() == "dns: overflow packing hex":
		return err.Error()
	case errors.As(err, &b64):
		return err.Error()
	}
	return "unpack"
}

func bloodClass(got string) string {
	if strings.HasPrefix(got, "unpack ") {
		return "unpack"
	}
	return got
}

// stableNow runs f with the current time and again until a second does
// not tick over during it: miekg's TsigVerify and a time signed of 0
// read the clock themselves.
func stableNow(f func(now uint64)) uint64 {
	for {
		before := uint64(time.Now().Unix())
		f(before)
		if uint64(time.Now().Unix()) == before {
			return before
		}
	}
}

func safeTsigGenerate(m *dns.Msg, secret, requestMAC string, timersOnly bool) (wire []byte, mac string, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return dns.TsigGenerate(m, secret, requestMAC, timersOnly)
}

type tsigSignCase struct {
	secret     string
	body       []byte
	stub       tsigStub
	requestMAC []byte
	timersOnly bool
	now        uint64
	want       string
	wire       []byte
	mac        string
}

func tsigSignCorpus(r *rand.Rand, n int) []tsigSignCase {
	var cases []tsigSignCase
	for len(cases) < n {
		body := tsigBody(r)
		wire, err := body.Pack()
		if err != nil {
			continue
		}
		c := tsigSignCase{secret: tsigSecret(r), body: wire, requestMAC: tsigRequestMAC(r), timersOnly: r.Intn(5) == 0}
		c.stub = randomStub(r, uint64(time.Now().Unix()))
		c.now = stableNow(func(now uint64) {
			m := new(dns.Msg)
			if err := m.Unpack(c.body); err != nil {
				panic(err)
			}
			m.Extra = append(m.Extra, c.stub.rr())
			c.wire, c.mac, err = safeTsigGenerate(m, c.secret, hex.EncodeToString(c.requestMAC), c.timersOnly)
			c.want = tsigOutcome(err)
		})
		cases = append(cases, c)
	}
	return cases
}

func (c tsigSignCase) line() string {
	s := c.stub
	return fmt.Sprintf("sign\t%x\t%x\t%x\t%d\t%d\t%x\t%d\t%d\t%d\t%d\t%x\t%x\t%s\t%d",
		c.secret, c.body, s.owner, s.class, s.ttl, s.algorithm, s.timeSigned, s.fudge, s.origID, s.errorCode, s.other, c.requestMAC, bit(c.timersOnly), c.now)
}

// badSecret is whether the secret does not decode as miekg decodes it.
func badSecret(secret string) bool {
	_, err := base64.StdEncoding.DecodeString(strings.NewReplacer("\n", "", "\r", "").Replace(secret))
	return err != nil
}

// emptyKeyText is Blood's refusal of an empty secret (README), which
// miekg accepts and signs with.
const emptyKeyText = "dns: empty TSIG secret"

// emptySecret is whether the secret decodes, as miekg decodes it, to no
// octets.
func emptySecret(secret string) bool {
	b, err := base64.StdEncoding.DecodeString(strings.NewReplacer("\n", "", "\r", "").Replace(secret))
	return err == nil && len(b) == 0
}

// tsigSignBucket names a known divergence for a sign case, or "".
func tsigSignBucket(c tsigSignCase, got string) string {
	if emptySecret(c.secret) && got == emptyKeyText {
		return "empty secret"
	}
	if badSecret(c.secret) && strings.HasPrefix(got, "illegal base64") && !strings.HasPrefix(c.want, "illegal base64") {
		// Blood decodes the key up front (README); miekg only when it
		// computes a MAC, which BADKEY/BADSIG, a bad algorithm or an
		// earlier error skips.
		return "key decoded up front"
	}
	if c.stub.timeSigned >= 1<<48 && got == "unpack InvalidRecord" {
		// Blood's pack refuses a TSIG time past 48 bits (README);
		// miekg drops the high bits.
		return "time past 48 bits"
	}
	if (badNameEscape(c.stub.owner) || badNameEscape(c.stub.algorithm)) && got == "unpack InvalidName" {
		return "refused escape"
	}
	return ""
}

func TestTsigSign(t *testing.T) { testTsigSign(t, 61) }

func testTsigSign(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	cases := tsigSignCorpus(r, 3000)
	rows := runTsigOracle(t, len(cases), func(in *bytes.Buffer) {
		for _, c := range cases {
			fmt.Fprintln(in, c.line())
		}
	})
	counts := map[string]int{}
	var signed []tsigVerifyCase
	for i, c := range cases {
		got := rows[i]
		want := c.want
		if want == "ok" {
			want = fmt.Sprintf("ok\t%x\t%s", c.wire, c.mac)
		}
		if emptySecret(c.secret) && got != emptyKeyText {
			// The divergence is required, not just allowed.
			t.Errorf("case %d %q: empty secret not refused: %.300s", i, c.line(), got)
			continue
		}
		if bloodClass(got) != want {
			if b := tsigSignBucket(c, got); b != "" {
				counts[b]++
				continue
			}
			t.Errorf("case %d %q:\n want %.300s\n  got %.300s", i, c.line(), want, got)
			continue
		}
		counts[c.want]++
		if c.want == "ok" {
			if strings.Contains(c.stub.algorithm, "SHA224") || strings.Contains(c.stub.algorithm, "sha224") {
				counts["ok sha224"]++
			}
			f := strings.Split(got, "\t")
			w, _ := hex.DecodeString(f[1])
			signed = append(signed, tsigVerifyCase{secret: c.secret, msg: w, requestMAC: c.requestMAC, timersOnly: c.timersOnly})
		}
	}
	t.Logf("%d cases: %v", len(cases), counts)
	if len(signed) < 1000 {
		t.Fatalf("only %d signed", len(signed))
	}
	// Blood-signed messages, tampered or not, verified by both.
	testTsigVerify(t, r, signed, "blood-signed")
}

func runTsigOracle(t *testing.T, n int, write func(*bytes.Buffer)) []string {
	t.Helper()
	var in bytes.Buffer
	write(&in)
	cmd := oracle(t, "tsig")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("oracle: %v: %s", err, ee.Stderr)
		}
		t.Fatalf("oracle: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != n {
		t.Fatalf("%d rows for %d cases", len(rows), n)
	}
	return rows
}

type tsigVerifyCase struct {
	secret     string
	msg        []byte
	requestMAC []byte
	timersOnly bool
	now        uint64
	want       string
	tamper     string
}

func (c tsigVerifyCase) line() string {
	return fmt.Sprintf("verify\t%x\t%x\t%x\t%s\t%d", c.secret, c.msg, c.requestMAC, bit(c.timersOnly), c.now)
}

// tsigLayout is the offset of the last record (the TSIG) of a signed
// message and the ranges of its owner and algorithm names.
func tsigLayout(w []byte) (start, ownerEnd, algStart, algEnd int, ok bool) {
	m := new(dns.Msg)
	if m.Unpack(w) != nil || len(m.Extra) == 0 {
		return
	}
	ts, isTsig := m.Extra[len(m.Extra)-1].(*dns.TSIG)
	if !isTsig {
		return
	}
	buf := make([]byte, 65535)
	n, err := dns.PackRR(ts, buf, 0, nil, false)
	if err != nil {
		return
	}
	on, err1 := dns.PackDomainName(ts.Hdr.Name, buf, 0, nil, false)
	an, err2 := dns.PackDomainName(ts.Algorithm, buf, 0, nil, false)
	if err1 != nil || err2 != nil {
		return
	}
	start = len(w) - n
	return start, start + on, start + on + 10, start + on + 10 + an, true
}

// tamperTsig changes a signed message (or how it is checked) one way.
func tamperTsig(r *rand.Rand, c tsigVerifyCase) tsigVerifyCase {
	w := append([]byte(nil), c.msg...)
	c.tamper = "none"
	start, ownerEnd, algStart, algEnd, ok := tsigLayout(w)
	switch r.Intn(20) {
	case 0, 1:
	case 2:
		c.tamper = "header bit"
		w[r.Intn(4)] ^= 1 << r.Intn(8)
	case 3, 4:
		if !ok {
			break
		}
		c.tamper = "tsig bit"
		for {
			i := start + r.Intn(len(w)-start)
			if i < ownerEnd || (i >= algStart && i < algEnd) {
				continue
			}
			w[i] ^= 1 << r.Intn(8)
			break
		}
	case 5:
		c.tamper = "other key"
		c.secret = base64.StdEncoding.EncodeToString(tsigSecretBytes(r))
	case 6:
		c.tamper = "request MAC"
		c.requestMAC = tsigRequestMAC(r)
	case 7:
		c.tamper = "timers only"
		c.timersOnly = !c.timersOnly
	case 8:
		c.tamper = "record after"
		w = append(w, 1, 'a', 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1)
		w[11]++
	case 17:
		// Forged records and a copy of the TSIG after it, so the
		// last record is a TSIG: .NotLast in Blood. miekg verifies
		// the first TSIG, and the count it MACs no longer matches.
		if !ok {
			break
		}
		c.tamper = "forged after"
		w = appendForged(w, w[start:])
	case 19:
		// ARCOUNT one past the TSIG, nothing after it.
		c.tamper = "count past tsig"
		w[11]++
	case 18:
		c.tamper = "trailing bytes"
		w = append(w, tsigBytes(r, 1+r.Intn(4))...)
	case 9:
		c.tamper = "notauth"
		w[3] = w[3]&0xf0 | dns.RcodeNotAuth
	case 10:
		c.tamper = "no additional"
		w[10], w[11] = 0, 0
	case 11:
		if !ok {
			break
		}
		c.tamper = "tsig cut"
		w = w[:start]
		w[11]--
	case 12:
		c.tamper = "truncated"
		w = w[:12+r.Intn(len(w)-12)]
	case 13:
		c.tamper = "id"
		w[0], w[1] = byte(r.Intn(256)), byte(r.Intn(256))
	case 14:
		c.tamper = "count past end"
		w[7]++
	case 15:
		if !ok {
			break
		}
		// miekg checks a fudge of 0 as 300, for the MAC too.
		c.tamper = "fudge zero"
		w[algEnd+6], w[algEnd+7] = 0, 0
	case 16:
		// A MAC cut short (or one octet longer), its size and the
		// RDLENGTH fixed: well formed, and .Sig in both.
		if !ok {
			break
		}
		at := algEnd + 8
		size := int(w[at])<<8 | int(w[at+1])
		n := size / 2
		if size == 0 || r.Intn(4) == 0 {
			n = size + 1
		}
		c.tamper = "short MAC"
		var t []byte
		t = append(t, w[:at+2+min(n, size)]...)
		if n > size {
			t = append(t, 0)
		}
		t = append(t, w[at+2+size:]...)
		t[at], t[at+1] = byte(n>>8), byte(n)
		rdlen := (int(w[ownerEnd+8])<<8 | int(w[ownerEnd+9])) + n - size
		t[ownerEnd+8], t[ownerEnd+9] = byte(rdlen>>8), byte(rdlen)
		w = t
	}
	c.msg = w
	return c
}

// endsEarly is whether miekg's Unpack takes the message with fewer
// questions or records than its header counts: it stops at the end of
// the message.
func endsEarly(w []byte) bool {
	m := new(dns.Msg)
	if len(w) < 12 || m.Unpack(w) != nil {
		return false
	}
	be := func(i int) int { return int(w[i])<<8 | int(w[i+1]) }
	return len(m.Question) < be(4) || len(m.Answer) < be(6) || len(m.Ns) < be(8) || len(m.Extra) < be(10)
}

// partialRecord is whether miekg decodes the record at off by keeping
// the fields read before its RDATA ends and zeroing the rest: a TSIG
// whose MAC or other-data length disagrees with what it read, or any
// record that does not pack back to its octets.
func partialRecord(w []byte, off int) bool {
	rr, end, err := dns.UnpackRR(w, off)
	if err != nil || rr == nil {
		return false
	}
	if ts, ok := rr.(*dns.TSIG); ok && (int(ts.MACSize) != len(ts.MAC)/2 || int(ts.OtherLen) != len(ts.OtherData)/2) {
		return true
	}
	buf := make([]byte, 65535)
	n, err := dns.PackRR(rr, buf, 0, nil, false)
	return err != nil || !bytes.Equal(buf[:n], w[off:end])
}

// forgedA is an A record, forged.example. 192.0.2.66, uncompressed.
var forgedA = []byte{6, 'f', 'o', 'r', 'g', 'e', 'd', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 192, 0, 2, 66}

// appendForged is w with forgedA and then tsig (a copy of its TSIG
// record, or nothing) appended, ARCOUNT raised to match.
func appendForged(w, tsig []byte) []byte {
	out := append(append(append([]byte(nil), w...), forgedA...), tsig...)
	ar := int(out[10])<<8 | int(out[11]) + 1
	if len(tsig) > 0 {
		ar++
	}
	out[10], out[11] = byte(ar>>8), byte(ar)
	return out
}

const notLastText = "dns: TSIG not last RR in additional"

// tsigNotLast is whether the first TSIG in the additional section of w,
// as miekg's stripTsig finds it, is followed by a record or by octets.
func tsigNotLast(w []byte) bool {
	if len(w) < 12 {
		return false
	}
	be := func(i int) int { return int(w[i])<<8 | int(w[i+1]) }
	qd, an, ns, ar := be(4), be(6), be(8), be(10)
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := dns.UnpackDomainName(w, off)
		if err != nil {
			return false
		}
		off = o + 4
	}
	for i := 0; i < an+ns+ar; i++ {
		rr, o, err := dns.UnpackRR(w, off)
		if err != nil || rr == nil {
			return false
		}
		off = o
		if i >= an+ns && rr.Header().Rrtype == dns.TypeTSIG {
			return i != an+ns+ar-1 || off != len(w)
		}
	}
	return false
}

// mustNotLast is whether Blood must refuse c with .NotLast: its first
// TSIG is not last (tsigNotLast), and miekg got past the checks Blood
// makes before it (no additional records, NOTAUTH, decoding).
func mustNotLast(c tsigVerifyCase) bool {
	if !tsigNotLast(c.msg) || emptySecret(c.secret) {
		return false
	}
	switch c.want {
	case dns.ErrNoSig.Error(), dns.ErrAuth.Error(), "unpack":
		return false
	}
	return true
}

// tsigVerifyBucket names a known divergence for a verify case, or "".
func tsigVerifyBucket(c tsigVerifyCase, signed []byte, got string) string {
	if got == notLastText && tsigNotLast(c.msg) {
		// Blood refuses a TSIG with a record or octets after it
		// (README). miekg verifies the first TSIG: octets after it
		// are ignored (ok), records after it fail on ARCOUNT less one.
		return "TSIG not last, miekg " + c.want
	}
	if emptySecret(c.secret) && got == emptyKeyText {
		return "empty secret"
	}
	if got != "unpack ShortPacket" && got != "unpack InvalidRecord" {
		return ""
	}
	if c.want == dns.ErrKeyAlg.Error() && endsEarly(c.msg) {
		// Blood's decoder fails on a message that ends before its
		// header counts do (README); miekg's stops there, takes an
		// empty record for each missing one and so finds no TSIG.
		return "message ends early"
	}
	if c.tamper == "tsig bit" {
		if start, _, _, _, ok := tsigLayout(signed); ok && start <= len(c.msg) && partialRecord(c.msg, start) {
			// A TSIG (or, its type flipped, another record) that
			// ends between fields is an error in Blood (README);
			// miekg keeps the fields read and zeroes the rest.
			return "rdata ends between fields"
		}
	}
	return ""
}

func testTsigVerify(t *testing.T, r *rand.Rand, signed []tsigVerifyCase, what string) {
	t.Helper()
	var cases []tsigVerifyCase
	var originals [][]byte
	for _, s := range signed {
		originals = append(originals, s.msg)
		c := tamperTsig(r, s)
		c.now = stableNow(func(now uint64) {
			c.want = tsigOutcome(dns.TsigVerify(append([]byte(nil), c.msg...), c.secret, hex.EncodeToString(c.requestMAC), c.timersOnly))
		})
		cases = append(cases, c)
	}
	rows := runTsigOracle(t, len(cases), func(in *bytes.Buffer) {
		for _, c := range cases {
			fmt.Fprintln(in, c.line())
		}
	})
	counts := map[string]int{}
	for i, c := range cases {
		if emptySecret(c.secret) && rows[i] != emptyKeyText {
			t.Errorf("%s case %d %q: empty secret not refused: %s", what, i, c.line(), rows[i])
			continue
		}
		if mustNotLast(c) && rows[i] != notLastText && tsigVerifyBucket(c, originals[i], rows[i]) == "" {
			t.Errorf("%s case %d (%s) %q: want %s, got %s", what, i, c.tamper, c.line(), notLastText, rows[i])
			continue
		}
		if bloodClass(rows[i]) != c.want {
			if b := tsigVerifyBucket(c, originals[i], rows[i]); b != "" {
				counts[b]++
				continue
			}
			t.Errorf("%s case %d (%s) %q:\n want %s\n  got %s", what, i, c.tamper, c.line(), c.want, rows[i])
			continue
		}
		counts[c.tamper+": "+c.want]++
	}
	t.Logf("%s, %d cases: %v", what, len(cases), counts)
}

// TestTsigVerify verifies miekg-signed messages, with times about the
// fudge from now, tampered or not.
func TestTsigVerify(t *testing.T) { testTsigVerifyMiekg(t, 67) }

func testTsigVerifyMiekg(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	var signed []tsigVerifyCase
	for len(signed) < 3000 {
		m := tsigBody(r)
		now := uint64(time.Now().Unix())
		s := tsigStub{owner: pick(r, tsigOwners), algorithm: pick(r, tsigAlgorithms[:13]), class: dns.ClassANY, origID: m.Id, fudge: uint16(r.Intn(3) * 150)}
		fudge := uint64(s.fudge)
		if fudge == 0 {
			fudge = 300
		}
		// At the fudge from now either way, or one past, or near now.
		d := fudge + uint64(r.Intn(3)) - 1
		switch r.Intn(4) {
		case 0:
			s.timeSigned = now + d
		case 1:
			s.timeSigned = now - d
		default:
			s.timeSigned = now - 5 + uint64(r.Intn(10))
		}
		switch r.Intn(10) {
		case 0:
			s.other = tsigBytes(r, r.Intn(64))
			s.errorCode = dns.RcodeBadTime
		case 1:
			// Left unsigned by both; verify takes neither.
			s.errorCode = uint16(dns.RcodeBadSig + r.Intn(2))
		}
		secret := base64.StdEncoding.EncodeToString(tsigSecretBytes(r))
		if emptySecret(secret) && r.Intn(4) != 0 {
			// Mostly a key Blood takes, so the tampers are compared.
			secret = base64.StdEncoding.EncodeToString(tsigBytes(r, 32))
		}
		mac := tsigRequestMAC(r)
		if len(mac) == 1 {
			mac = nil
		}
		timersOnly := r.Intn(5) == 0
		m.Extra = append(m.Extra, s.rr())
		w, _, err := dns.TsigGenerate(m, secret, hex.EncodeToString(mac), timersOnly)
		if err != nil {
			t.Fatalf("TsigGenerate: %v", err)
		}
		signed = append(signed, tsigVerifyCase{secret: secret, msg: w, requestMAC: mac, timersOnly: timersOnly})
	}
	testTsigVerify(t, r, signed, "miekg-signed")
}
