package interop

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// sig0Names are KEY owners and signer names: plain, upper case, escaped,
// the root and long.
var sig0Names = []string{
	"key.example.", "Key.EXAMPLE.", "example.com.", ".", "\\065.k.", "k\\.ey.",
	strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + ".",
}

// sig0Algorithms are template algorithms: mostly Ed25519, then every one
// miekg hashes for and some it does not (DSA-NSEC3, GOST, Ed448, 99).
var sig0Algorithms = []uint8{
	dns.ED25519, dns.ED25519, dns.ED25519, dns.ED25519, dns.ED25519, dns.ED25519,
	0, dns.RSAMD5, dns.DSA, dns.RSASHA1, dns.DSANSEC3SHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256,
	dns.RSASHA512, 12, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED448, 99,
}

// sig0Outcome is miekg's SIG.Verify error as the oracle prints it: its
// own errors' text, Go's crypto/rsa errors, which miekg passes on, and
// its walk's and signer check's &Error texts.
func sig0Outcome(err error) string {
	if err == nil {
		return "ok"
	}
	for _, e := range []error{dns.ErrAlg, dns.ErrKey, dns.ErrKeyAlg, dns.ErrSig, dns.ErrTime} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return err.Error()
}

// sig0Miekg is miekg's verdict on w with k, as the oracle prints Blood's:
// "unpack" if it does not decode, ErrNoSig's text unless its last
// additional record is a SIG, else "ok" and the SIG's fields or the
// Verify error.
func sig0Miekg(w []byte, k *dns.KEY) string {
	m := new(dns.Msg)
	if err := m.Unpack(w); err != nil {
		return "unpack"
	}
	if len(m.Extra) == 0 {
		return dns.ErrNoSig.Error()
	}
	sig, ok := m.Extra[len(m.Extra)-1].(*dns.SIG)
	if !ok {
		return dns.ErrNoSig.Error()
	}
	// The key as it comes from the wire, as Blood gets it: miekg
	// compares the signer name with its owner as text.
	km := new(dns.Msg)
	if err := km.Unpack(keyWire(k)); err != nil {
		panic(err)
	}
	if err := sig.Verify(km.Answer[0].(*dns.KEY), w); err != nil {
		return sig0Outcome(err)
	}
	return "ok\t" + rrsigFields(&sig.RRSIG)
}

// sig0Key is k as a KEY record: miekg's SIG(0) keys are KEYs, whose flags
// and protocol it does not check.
func sig0Key(r *rand.Rand, k *dns.DNSKEY) *dns.KEY {
	key := &dns.KEY{DNSKEY: *k}
	key.Hdr.Rrtype = dns.TypeKEY
	key.Flags = []uint16{512, 0, 256, 0xffff}[r.Intn(4)]
	if r.Intn(8) == 0 {
		key.Protocol = uint8(r.Intn(256))
	}
	return key
}

// keyWire is a message whose one answer is rr, as the oracle takes keys.
func keyWire(rr dns.RR) []byte {
	m := new(dns.Msg)
	m.Answer = []dns.RR{rr}
	w, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return w
}

// bigBody is a query with n A records in its additional section.
func bigBody(n int) *dns.Msg {
	m := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	for i := 0; i < n; i++ {
		m.Extra = append(m.Extra, &dns.A{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: []byte{192, 0, 2, byte(i)}})
	}
	return m
}

// paddedBody is a query padded with TXT records to size octets packed,
// in the answer or additional section.
func paddedBody(size int, answer bool) *dns.Msg {
	m := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	base := m.Len()
	for left := size - base; left > 0; {
		n := left - 11
		if n > 256*200 {
			n = 256 * 200
		}
		var txt []string
		for k := n; k > 0; {
			c := k
			if c > 256 {
				c = 256
			}
			txt = append(txt, strings.Repeat("t", c-1))
			k -= c
		}
		rr := &dns.TXT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: txt}
		if answer {
			m.Answer = append(m.Answer, rr)
		} else {
			m.Extra = append(m.Extra, rr)
		}
		left -= n + 11
	}
	if m.Len() != size {
		panic(fmt.Sprintf("padded to %d, not %d", m.Len(), size))
	}
	return m
}

// anyPartial is whether a record of w is one miekg decodes partially
// (partialRecord).
func anyPartial(w []byte) bool {
	if len(w) < 12 {
		return false
	}
	be := func(i int) int { return int(w[i])<<8 | int(w[i+1]) }
	off := 12
	for i := 0; i < be(4); i++ {
		_, o, err := dns.UnpackDomainName(w, off)
		if err != nil {
			return false
		}
		off = o + 4
	}
	for i := 0; i < be(6)+be(8)+be(10) && off < len(w); i++ {
		if partialRecord(w, off) {
			return true
		}
		_, o, err := dns.UnpackRR(w, off)
		if err != nil {
			return false
		}
		off = o
	}
	return false
}

type sig0VerifyCase struct {
	msg     []byte
	key     dns.RR // as Blood gets it
	goKey   *dns.KEY
	tamper  string
	now     uint64
	want    string
	signLen int // the length of the message before the SIG
}

func (c sig0VerifyCase) line() string {
	return fmt.Sprintf("verify\t%x\t%x\t%d\n", c.msg, keyWire(c.key), c.now)
}

// tamperSig0 changes a signed message or its key.
func tamperSig0(r *rand.Rand, c *sig0VerifyCase) {
	w := append([]byte(nil), c.msg...)
	switch r.Intn(17) {
	case 0, 1, 2:
		c.tamper = "none"
	case 3:
		c.tamper = "bit"
		w[r.Intn(len(w))] ^= 1 << r.Intn(8)
	case 4:
		c.tamper = "octet after"
		w = append(w, byte(r.Intn(256)))
	case 5:
		c.tamper = "truncated"
		w = w[:len(w)-1-r.Intn(4)]
	case 6:
		c.tamper = "other key"
		k, _ := signKey(r, c.goKey.Hdr.Name)
		c.goKey = sig0Key(r, k)
		c.key = c.goKey
	case 7:
		c.tamper = "other owner"
		k := *c.goKey
		k.Hdr.Name = pick(r, []string{"other.example.", "key.example.com.", "."})
		c.goKey = &k
		c.key = &k
	case 8:
		c.tamper = "DNSKEY"
		k := c.goKey.DNSKEY
		k.Hdr.Rrtype = dns.TypeDNSKEY
		c.key = &k
	case 9:
		c.tamper = "key algorithm"
		k := *c.goKey
		k.Algorithm = sig0Algorithms[r.Intn(len(sig0Algorithms))]
		c.goKey = &k
		c.key = &k
	case 10:
		c.tamper = "forged after"
		w = appendForged(w, nil)
	case 11:
		c.tamper = "id"
		w[r.Intn(2)] ^= 1 << r.Intn(8)
	case 12:
		// The SIG's class, TTL and RDLENGTH are not signed.
		c.tamper = "unsigned field"
		at := c.signLen + 1 + 2 + r.Intn(8)
		if at >= c.signLen+9 {
			w[at] -= byte(r.Intn(2) + 1)
		} else {
			w[at] ^= 1 << r.Intn(8)
		}
	case 13:
		c.tamper = "header"
		w[2+r.Intn(10)] ^= 1 << r.Intn(8)
	case 14:
		c.tamper = "zero tag"
		w[c.signLen+27], w[c.signLen+28] = 0, 0
	case 15:
		// The SIG's and the KEY's algorithm, set alike.
		c.tamper = "both algorithms"
		alg := sig0Algorithms[r.Intn(len(sig0Algorithms))]
		w[c.signLen+13] = alg
		k := *c.goKey
		k.Algorithm = alg
		c.goKey = &k
		c.key = &k
	case 16:
		c.tamper = "bad key"
		k := *c.goKey
		b, _ := base64.StdEncoding.DecodeString(k.PublicKey)
		k.PublicKey = base64.StdEncoding.EncodeToString(b[:r.Intn(len(b))])
		c.goKey = &k
		c.key = &k
	}
	c.msg = w
}

func sig0VerifyCorpus(r *rand.Rand, n int) ([]sig0VerifyCase, map[string]int) {
	var cases []sig0VerifyCase
	skipped := map[string]int{}
	for len(cases) < n {
		name := pick(r, sig0Names)
		dk, signer := signKey(r, name)
		k := sig0Key(r, dk)
		body := tsigBody(r)
		what := ""
		if r.Intn(40) == 0 {
			body = bigBody(255 + r.Intn(4))
			what = "big"
		}
		now := uint32(time.Now().Unix())
		incept, expire := now-3600, now+3600
		switch r.Intn(10) {
		case 0:
			incept, expire = now-7200, now-3600
		case 1:
			incept, expire = now+3600, now+7200
		case 2:
			// The ends of the period are in it.
			incept, expire = []uint32{now, now - 1}[r.Intn(2)], []uint32{now, now + 1}[r.Intn(2)]
		}
		signerName := name
		if r.Intn(4) == 0 {
			signerName = strings.ToUpper(name)
		}
		tag := k.KeyTag()
		if r.Intn(10) == 0 {
			tag = uint16(1 + r.Intn(65535))
		}
		sig := &dns.SIG{RRSIG: dns.RRSIG{KeyTag: tag, SignerName: signerName, Algorithm: k.Algorithm, Expiration: expire, Inception: incept}}
		packed, err := body.Pack()
		if err != nil {
			skipped["body does not pack"]++
			continue
		}
		w, err := sig.Sign(signer, body)
		if err != nil {
			skipped["miekg does not sign: "+err.Error()]++
			continue
		}
		c := sig0VerifyCase{msg: w, key: k, goKey: k, signLen: len(packed)}
		if what == "" {
			tamperSig0(r, &c)
		} else {
			c.tamper = what
		}
		c.now = stableNow(func(now uint64) { c.want = sig0Miekg(c.msg, c.goKey) })
		cases = append(cases, c)
	}
	return cases, skipped
}

// lastSigAlg is the algorithm of the SIG that ends w, as miekg decodes
// it, or 0.
func lastSigAlg(w []byte) uint8 {
	m := new(dns.Msg)
	if m.Unpack(w) != nil || len(m.Extra) == 0 {
		return 0
	}
	if sig, ok := m.Extra[len(m.Extra)-1].(*dns.SIG); ok {
		return sig.Algorithm
	}
	return 0
}

// shortRdlength is whether the RDLENGTH of the SIG at c.signLen is less
// than the octets after it.
func shortRdlength(c sig0VerifyCase) bool {
	at := c.signLen + 9
	if at+2 > len(c.msg) {
		return false
	}
	return int(c.msg[at])<<8|int(c.msg[at+1]) < len(c.msg)-(at+2)
}

// sig0VerifyBucket names a known divergence for a verify case, or "".
func sig0VerifyBucket(c sig0VerifyCase, got string) string {
	switch {
	case c.goKey.Algorithm != lastSigAlg(c.msg) && got == dns.ErrKey.Error() && (strings.HasPrefix(c.want, "ok\t") || c.want == dns.ErrSig.Error() || c.want == dns.ErrKeyAlg.Error() || strings.HasPrefix(c.want, "crypto/")):
		// miekg hashes by the SIG's algorithm and verifies by the
		// KEY's, its verifier giving ok, a failed check, or bad key
		// algorithm for a public key that does not decode for it;
		// Blood refuses keys of another algorithm first (README).
		return "key algorithm not the SIG's, miekg " + strings.SplitN(c.want, "\t", 2)[0]
	case shortRdlength(c) && strings.HasPrefix(got, "ok\t") && strings.HasPrefix(c.want, "ok\t") && withoutSignature(got) == withoutSignature(c.want) && strings.HasPrefix(got, c.want):
		// A shorter RDLENGTH: the signature is read to the end of the
		// message by both, and Blood returns all of it, miekg the
		// RDATA's.
		return "short RDLENGTH"
	case strings.HasPrefix(got, "unpack ") && c.want != "unpack" && (endsEarly(c.msg) || anyPartial(c.msg)):
		// Blood's decoder fails where miekg's stops early or keeps a
		// partial record (README).
		return "decoder, miekg " + c.want
	}
	return ""
}

func TestSig0Verify(t *testing.T) { testSig0Verify(t, 71) }

func testSig0Verify(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	cases, skipped := sig0VerifyCorpus(r, 500)
	var in bytes.Buffer
	for _, c := range cases {
		in.WriteString(c.line())
	}
	rows := runSig0Oracle(t, len(cases), &in)
	counts := map[string]int{}
	for i, c := range cases {
		got := rows[i]
		if c.tamper == "DNSKEY" {
			// miekg's Verify takes a *KEY; Blood refuses another record.
			if got != dns.ErrKey.Error() {
				t.Errorf("DNSKEY: got %.120s", got)
			}
			counts["not a KEY"]++
			continue
		}
		if c.tamper == "big" && int(c.msg[10])<<8|int(c.msg[11]) >= 257 && !isInfinityKey(&c.goKey.DNSKEY) && (c.want == dns.ErrSig.Error() || c.want == "crypto/rsa: verification error") {
			// miekg hashes ARCOUNT-1 with its high octet 0 (README);
			// Blood verifies.
			if !strings.HasPrefix(got, "ok\t") {
				t.Errorf("ARCOUNT over 256: got %.120s", got)
			}
			counts["ARCOUNT over 256"]++
			continue
		}
		if got == c.want || (c.want == "unpack" && strings.HasPrefix(got, "unpack ")) {
			key := c.tamper + " " + c.want
			if strings.HasPrefix(c.want, "ok\t") {
				key = c.tamper + " ok"
			}
			counts[key]++
			continue
		}
		if b := sig0VerifyBucket(c, got); b != "" {
			counts[b]++
			continue
		}
		t.Errorf("%s: key %v\n want %.120s\n  got %.120s", c.tamper, c.key, c.want, got)
	}
	for what, n := range skipped {
		t.Logf("skipped %d: %s", n, what)
	}
	t.Logf("%d cases: %v", len(cases), counts)
}

func runSig0Oracle(t *testing.T, n int, in *bytes.Buffer) []string {
	t.Helper()
	cmd := oracle(t, "sig0")
	cmd.Stdin = in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != n {
		t.Fatalf("%d rows for %d cases", len(rows), n)
	}
	return rows
}

type sig0SignCase struct {
	wire  []byte // the body with the template SIG last
	seed  []byte
	tmpl  *dns.SIG
	body  *dns.Msg
	extra bool // the template carries a signature
}

func randomSigTemplate(r *rand.Rand) *dns.SIG {
	now := uint32(time.Now().Unix())
	s := &dns.SIG{RRSIG: dns.RRSIG{
		Hdr:         dns.RR_Header{Name: pick(r, sig0Names), Rrtype: dns.TypeSIG, Class: []uint16{dns.ClassINET, dns.ClassANY, dns.ClassCHAOS}[r.Intn(3)], Ttl: uint32(r.Intn(4)) * 3600},
		TypeCovered: uint16(r.Intn(3)),
		Labels:      uint8(r.Intn(3)),
		OrigTtl:     uint32(r.Intn(2)) * 300,
		Algorithm:   sig0Algorithms[r.Intn(len(sig0Algorithms))],
		Expiration:  now + uint32(r.Intn(7200)) - 1800,
		Inception:   now - uint32(r.Intn(7200)) + 1800,
		KeyTag:      uint16(r.Intn(65536)),
		SignerName:  pick(r, sig0Names),
	}}
	if r.Intn(20) == 0 {
		s.KeyTag = 0
	}
	if r.Intn(8) == 0 {
		s.Signature = base64.StdEncoding.EncodeToString(tsigBytes(r, 1+r.Intn(64)))
	}
	return s
}

func sig0SignCorpus(r *rand.Rand, n int) ([]sig0SignCase, map[string]int) {
	var cases []sig0SignCase
	skipped := map[string]int{}
	for len(cases) < n {
		body := tsigBody(r)
		if r.Intn(40) == 0 {
			body = bigBody(255 + r.Intn(4))
		}
		tmpl := randomSigTemplate(r)
		if r.Intn(40) == 0 {
			// Around 65535 octets signed: miekg's ErrBuf.
			tmpl.Algorithm = dns.ED25519
			tmpl.Signature = ""
			tmpl.Hdr.Name = "."
			name := make([]byte, 256)
			n, _ := dns.PackDomainName(tmpl.SignerName, name, 0, nil, false)
			body = paddedBody(65535-(29+n+64)+r.Intn(2), r.Intn(2) == 0)
		}
		m := body.Copy()
		m.Extra = append(m.Extra, tmpl)
		w, err := m.Pack()
		if err != nil {
			skipped["does not pack"]++
			continue
		}
		seed := tsigBytes(r, ed25519.SeedSize)
		// miekg signs the message as decoded, as Blood does.
		dm := new(dns.Msg)
		if err := dm.Unpack(w); err != nil {
			skipped["does not unpack"]++
			continue
		}
		gt := dm.Extra[len(dm.Extra)-1].(*dns.SIG)
		dm.Extra = dm.Extra[:len(dm.Extra)-1]
		cases = append(cases, sig0SignCase{wire: w, seed: seed, tmpl: gt, body: dm, extra: gt.Signature != ""})
	}
	return cases, skipped
}

// sig0Sign is miekg's outcome as the oracle prints Blood's: "ok" and the
// hex message, or the error, then the SIG's fields.
func sig0Sign(tmpl *dns.SIG, body *dns.Msg, priv ed25519.PrivateKey) (string, string, *dns.SIG, []byte) {
	sig := dns.Copy(tmpl).(*dns.SIG)
	w, err := sig.Sign(priv, body)
	out := signOutcome(err)
	if errors.Is(err, dns.ErrBuf) {
		out = err.Error()
	}
	if err == nil {
		out = "ok\t" + hex.EncodeToString(w)
	}
	return out, rrsigFields(&sig.RRSIG), sig, w
}

func TestSig0Sign(t *testing.T) { testSig0Sign(t, 73) }

func testSig0Sign(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	cases, skipped := sig0SignCorpus(r, 400)
	var in bytes.Buffer
	for _, c := range cases {
		fmt.Fprintf(&in, "sign\t%x\t%x\n", c.wire, c.seed)
	}
	rows := runSig0Oracle(t, len(cases), &in)
	counts := map[string]int{}
	for i, c := range cases {
		parts := strings.Split(rows[i], "\t")
		if len(parts) < 13 {
			t.Errorf("row %q", rows[i])
			continue
		}
		got := strings.Join(parts[:len(parts)-12], "\t")
		gotFields := strings.Join(parts[len(parts)-12:], "\t")
		priv := ed25519.NewKeyFromSeed(c.seed)
		clean := dns.Copy(c.tmpl).(*dns.SIG)
		clean.Signature = ""
		want, wantFields, sig, w := sig0Sign(clean, c.body, priv)
		alg := c.tmpl.Algorithm
		if asIs, asIsFields, _, _ := sig0Sign(c.tmpl, c.body, priv); asIs == dns.ErrKey.Error() {
			// Neither touches the template before this check.
			want, wantFields = asIs, asIsFields
		} else if c.extra && asIs != want {
			// miekg signs a template's signature in and appends the
			// new one; Blood drops it first (README).
			counts["template signature, miekg "+strings.SplitN(asIs, "\t", 2)[0]]++
		}
		switch {
		case got == unsupportedSigning && miekgSignsUnsupported(alg, strings.SplitN(want, "\t", 2)[0]):
			// miekg tries the Ed25519 key with RSA or ECDSA; Blood does
			// not sign them (README scope).
			if withoutSignature(gotFields) != withoutSignature(wantFields) || !strings.HasSuffix(gotFields, "\t") {
				t.Errorf("unsupported: want %s\n got %s", wantFields, gotFields)
			}
			counts["unsupported "+strings.SplitN(want, "\t", 2)[0]]++
		case (alg == dns.RSAMD5 || alg == dns.DSA) && got == dns.ErrAlg.Error() && want == ed25519HashRefused:
			// miekg hashes for them but does not sign; with an Ed25519
			// key Go refuses the hash first.
			if gotFields != wantFields {
				t.Errorf("md5/dsa: want %s\n got %s", wantFields, gotFields)
			}
			counts["RSAMD5 or DSA"]++
		case strings.HasPrefix(want, "pack ") && strings.HasPrefix(got, "pack "):
			if gotFields != wantFields {
				t.Errorf("pack: want %s\n got %s", wantFields, gotFields)
			}
			counts["pack"]++
		case got != want || gotFields != wantFields:
			t.Errorf("%v\n want %.100s %s\n  got %.100s %s", c.tmpl, want, wantFields, got, gotFields)
		case strings.HasPrefix(want, "ok\t"):
			k := &dns.KEY{DNSKEY: dns.DNSKEY{
				Hdr:       dns.RR_Header{Name: sig.SignerName, Rrtype: dns.TypeKEY, Class: dns.ClassINET},
				Flags:     512,
				Protocol:  3,
				Algorithm: dns.ED25519,
				PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
			}}
			now := uint32(time.Now().Unix())
			err := sig.Verify(k, w)
			adc := int(w[10])<<8 | int(w[11])
			switch {
			case now < sig.Inception || now > sig.Expiration:
				if err != dns.ErrTime {
					t.Errorf("%v: out of time, miekg %v", sig, err)
				}
				counts["ok, out of time"]++
			case adc >= 257:
				// miekg drops ARCOUNT-1's high octet (README).
				if err != dns.ErrSig {
					t.Errorf("%v: ARCOUNT %d, miekg %v", sig, adc, err)
				}
				counts["ok, ARCOUNT over 256"]++
			case err != nil:
				t.Errorf("%v: Blood's message does not verify in miekg: %v", sig, err)
			default:
				counts["ok, verified"]++
			}
		default:
			counts[want]++
		}
	}
	for what, n := range skipped {
		t.Logf("skipped %d: %s", n, what)
	}
	t.Logf("%d cases: %v", len(cases), counts)
}
