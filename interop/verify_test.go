package interop

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// verifyCase is a message holding the RRset (answer), the RRSIG
// (authority) and the key (additional), a time for ValidityPeriod and the
// tampering applied, for the report.
type verifyCase struct {
	wire   []byte
	utc    int64
	tamper string
}

// verifyOutcome is miekg's Verify error as the oracle prints it. miekg
// passes Go's crypto/rsa errors on as they are; Blood prints the same text.
func verifyOutcome(err error) string {
	if err == nil {
		return "ok"
	}
	for _, e := range []error{dns.ErrAlg, dns.ErrKey, dns.ErrNoSig, dns.ErrRRset, dns.ErrSig} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	if strings.HasPrefix(err.Error(), "crypto/rsa: ") {
		return err.Error()
	}
	return "pack " + err.Error()
}

// signPool is the records of every type from the presentation corpus that
// can be signed: with RDATA and not OPT.
func signPool(r *rand.Rand) []dns.RR {
	var pool []dns.RR
	for _, f := range presentCorpus(r) {
		m := new(dns.Msg)
		if m.Unpack(f.wire) != nil {
			continue
		}
		for _, rr := range append(append(m.Answer, m.Ns...), m.Extra...) {
			if rr.Header().Rrtype != dns.TypeOPT && rr.Header().Rdlength > 0 {
				pool = append(pool, rr)
			}
		}
	}
	return pool
}

// edKey is a DNSKEY for an Ed25519 key from r, owned by name.
func edKey(r *rand.Rand, name string) (*dns.DNSKEY, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	r.Read(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	flags := uint16(257)
	if r.Intn(2) == 0 {
		flags = 256
	}
	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ED25519,
		PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
	}
	return k, priv
}

// rsaKey is an RSA private key with a modulus of bits bits (of p and q of
// bits/2 and bits-bits/2) and exponent e, which may be one Go's
// GenerateKey does not make (3, 2^31-1), and odd sizes.
func rsaKey(bits int, e int) *rsa.PrivateKey {
	be := big.NewInt(int64(e))
	one := big.NewInt(1)
	for {
		p, err := crand.Prime(crand.Reader, bits/2)
		if err != nil {
			panic(err)
		}
		q, err := crand.Prime(crand.Reader, bits-bits/2)
		if err != nil {
			panic(err)
		}
		n := new(big.Int).Mul(p, q)
		if p.Cmp(q) == 0 || n.BitLen() != bits {
			continue
		}
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		d := new(big.Int).ModInverse(be, phi)
		if d == nil {
			continue
		}
		k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: e}, D: d, Primes: []*big.Int{p, q}}
		k.Precompute()
		if k.Validate() != nil {
			continue
		}
		return k
	}
}

// rsaKeys are the RSA keys signKey signs with: miekg's 512-bit minimum to
// the 4096-bit RFC 3110 maximum, odd sizes, and small and 4-byte
// exponents. crypto/rand makes them, so they differ from run to run; a
// failure prints the key.
var rsaKeys = func() []*rsa.PrivateKey {
	var keys []*rsa.PrivateKey
	for _, p := range [][2]int{{512, 65537}, {513, 3}, {1024, 65537}, {1025, 1<<31 - 1}, {1536, 3}, {2048, 65537}, {2049, 17}, {4096, 65537}} {
		keys = append(keys, rsaKey(p[0], p[1]))
	}
	return keys
}()

// rsaPublicKey is the RFC 3110 public key of k, now and then in the 3-byte
// exponent length form, which RFC 3110 keeps for exponents over 255 bytes
// and miekg reads for any.
func rsaPublicKey(r *rand.Rand, k *rsa.PublicKey) string {
	e := big.NewInt(int64(k.E)).Bytes()
	b := []byte{byte(len(e))}
	if r.Intn(8) == 0 {
		b = []byte{0, 0, byte(len(e))}
	}
	b = append(append(b, e...), k.N.Bytes()...)
	return base64.StdEncoding.EncodeToString(b)
}

// ecSigner signs ECDSA as FIPS 186-5 does, with the private key d on
// curve, for keys Go's ecdsa does not make: d = 1 (Q = G, so u1 G + u2 Q
// adds G to itself) and d = n - 1 (Q = -G, so G + Q is the point at
// infinity). With infinity set it signs nothing: r = -e / d mod n, so
// that u1 G + u2 Q = (e + r d) / s G is the point at infinity, which must
// fail (Go's Verify and Blood's jac_x find no x).
type ecSigner struct {
	curve    elliptic.Curve
	d        *big.Int
	infinity bool
}

func (e ecSigner) Public() crypto.PublicKey {
	x, y := e.curve.ScalarBaseMult(e.d.Bytes())
	return &ecdsa.PublicKey{Curve: e.curve, X: x, Y: y}
}

func (e ecSigner) Sign(_ io.Reader, hashed []byte, _ crypto.SignerOpts) ([]byte, error) {
	n := e.curve.Params().N
	z := new(big.Int).Mod(new(big.Int).SetBytes(hashed), n)
	for {
		k, err := crand.Int(crand.Reader, n)
		if err != nil {
			return nil, err
		}
		if k.Sign() == 0 {
			continue
		}
		var r, s *big.Int
		if e.infinity {
			r = new(big.Int).Mul(new(big.Int).Neg(z), new(big.Int).ModInverse(e.d, n))
			r.Mod(r, n)
			s = k
		} else {
			x, _ := e.curve.ScalarBaseMult(k.Bytes())
			r = new(big.Int).Mod(x, n)
			s = new(big.Int).Mul(new(big.Int).ModInverse(k, n), new(big.Int).Add(z, new(big.Int).Mul(r, e.d)))
			s.Mod(s, n)
		}
		if r.Sign() == 0 || s.Sign() == 0 {
			continue
		}
		return asn1.Marshal(struct{ R, S *big.Int }{r, s})
	}
}

// ecKeys are the ECDSA keys signKey signs with, on P-256 and P-384: three
// from Go's GenerateKey, then d = 1, d = n - 1 and the infinity signer.
var ecKeys = func() map[uint8][]crypto.Signer {
	keys := map[uint8][]crypto.Signer{}
	for alg, c := range map[uint8]elliptic.Curve{dns.ECDSAP256SHA256: elliptic.P256(), dns.ECDSAP384SHA384: elliptic.P384()} {
		for i := 0; i < 3; i++ {
			k, err := ecdsa.GenerateKey(c, crand.Reader)
			if err != nil {
				panic(err)
			}
			keys[alg] = append(keys[alg], k)
		}
		n1 := new(big.Int).Sub(c.Params().N, big.NewInt(1))
		keys[alg] = append(keys[alg], ecSigner{c, big.NewInt(1), false}, ecSigner{c, n1, false}, ecSigner{c, big.NewInt(7), true})
	}
	return keys
}()

// isInfinityKey is whether k is the infinity signer's, whose signatures
// never verify.
func isInfinityKey(k *dns.DNSKEY) bool {
	for _, keys := range ecKeys {
		if k.PublicKey == ecPublicKey(keys[len(keys)-1].Public().(*ecdsa.PublicKey)) {
			return true
		}
	}
	return false
}

// ecPublicKey is the RFC 6605 public key of k: X || Y, each the field size.
func ecPublicKey(k *ecdsa.PublicKey) string {
	size := (k.Curve.Params().BitSize + 7) / 8
	b := append(k.X.FillBytes(make([]byte, size)), k.Y.FillBytes(make([]byte, size))...)
	return base64.StdEncoding.EncodeToString(b)
}

// signKey is a DNSKEY owned by name and its private key: Ed25519, RSA
// under one of the RSA algorithms, or ECDSA, a third of the time each.
func signKey(r *rand.Rand, name string) (*dns.DNSKEY, crypto.Signer) {
	k, ed := edKey(r, name)
	switch r.Intn(3) {
	case 0:
		return k, ed
	case 1:
		priv := rsaKeys[r.Intn(len(rsaKeys))]
		k.Algorithm = []uint8{dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512}[r.Intn(4)]
		k.PublicKey = rsaPublicKey(r, &priv.PublicKey)
		return k, priv
	}
	k.Algorithm = []uint8{dns.ECDSAP256SHA256, dns.ECDSAP384SHA384}[r.Intn(2)]
	pool := ecKeys[k.Algorithm]
	priv := pool[r.Intn(len(pool))]
	k.PublicKey = ecPublicKey(priv.Public().(*ecdsa.PublicKey))
	return k, priv
}

// signerFor is the owner name or one of its ancestors, as a zone signs its
// own records, or now and then another name.
func signerFor(r *rand.Rand, owner string) string {
	labels := dns.SplitDomainName(owner)
	if r.Intn(8) == 0 || len(labels) == 0 {
		return []string{".", "example.org.", "Other.Example."}[r.Intn(3)]
	}
	return strings.Join(labels[r.Intn(len(labels)):], ".") + "."
}

// signedSet is an RRset built on base (copies with other TTLs, and RDATA
// case variants under base's owner) and miekg's RRSIG over it with an
// Ed25519 or RSA key (signKey), or nil where miekg does not sign.
func signedSet(r *rand.Rand, base dns.RR) ([]dns.RR, *dns.RRSIG, *dns.DNSKEY) {
	rrset := []dns.RR{base}
	for n := r.Intn(4); n > 0; n-- {
		v := dns.Copy(base)
		if r.Intn(2) == 0 {
			// caseVariant flips letters anywhere in the wire, the type
			// and class too; keep those that stay in the RRset.
			if c := caseVariant(r, base); c.Header().Rrtype == base.Header().Rrtype && c.Header().Class == base.Header().Class {
				v = c
				v.Header().Name = base.Header().Name
			}
		}
		v.Header().Ttl = r.Uint32()
		rrset = append(rrset, v)
	}
	k, priv := signKey(r, signerFor(r, base.Header().Name))
	k.Hdr.Class = base.Header().Class
	sig := &dns.RRSIG{
		Hdr:        dns.RR_Header{Ttl: base.Header().Ttl},
		KeyTag:     k.KeyTag(),
		SignerName: k.Hdr.Name,
		Algorithm:  k.Algorithm,
		Inception:  r.Uint32(),
		Expiration: r.Uint32(),
	}
	if sig.KeyTag == 0 || sig.Sign(priv, rrset) != nil {
		return nil, nil, nil
	}
	return rrset, sig, k
}

// tamper changes one thing in a signed RRset, RRSIG or key, and says what.
func tamper(r *rand.Rand, pool []dns.RR, rrset []dns.RR, sig *dns.RRSIG, k *dns.DNSKEY) ([]dns.RR, string) {
	retag := func() {
		if r.Intn(4) != 0 {
			sig.KeyTag = k.KeyTag()
		}
	}
	switch r.Intn(25) {
	case 0:
		b, _ := base64.StdEncoding.DecodeString(sig.Signature)
		b[r.Intn(len(b))] ^= 1 << r.Intn(8)
		sig.Signature = base64.StdEncoding.EncodeToString(b)
		return rrset, "signature bit"
	case 1:
		b, _ := base64.StdEncoding.DecodeString(sig.Signature)
		sig.Signature = base64.StdEncoding.EncodeToString(b[:r.Intn(len(b))])
		return rrset, "signature length"
	case 2:
		sig.KeyTag ^= uint16(1 + r.Intn(0xffff))
		return rrset, "key tag"
	case 3:
		sig.Hdr.Class = []uint16{dns.ClassCHAOS, dns.ClassHESIOD, dns.ClassANY, 7}[r.Intn(4)]
		return rrset, "RRSIG class"
	case 4:
		sig.Algorithm = []uint8{dns.RSASHA256, dns.ECDSAP256SHA256, dns.ED448, 0, 99}[r.Intn(5)]
		return rrset, "RRSIG algorithm"
	case 5:
		b := []byte(sig.SignerName)
		flipCase(r, b)
		sig.SignerName = string(b)
		return rrset, "signer case"
	case 6:
		sig.SignerName = []string{".", "example.net.", "a." + sig.SignerName}[r.Intn(3)]
		if sig.SignerName == "a.." {
			sig.SignerName = "a."
		}
		return rrset, "signer"
	case 7:
		k.Protocol = uint8(r.Intn(256))
		retag()
		return rrset, "protocol"
	case 8:
		k.Flags ^= uint16(1) << r.Intn(16)
		retag()
		return rrset, "flags"
	case 9:
		k.Algorithm = []uint8{dns.RSAMD5, dns.DSA, dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519, dns.ED448, 99}[r.Intn(11)]
		sig.Algorithm = k.Algorithm
		retag()
		return rrset, "algorithm"
	case 10:
		b, _ := base64.StdEncoding.DecodeString(k.PublicKey)
		switch r.Intn(3) {
		case 0:
			b[r.Intn(len(b))] ^= 1 << r.Intn(8)
		case 1:
			b = append(b[:r.Intn(len(b))], bytes.Repeat([]byte{1}, r.Intn(3))...)
		default:
			b = append(b, bytes.Repeat([]byte{1}, 1+r.Intn(2))...)
		}
		k.PublicKey = base64.StdEncoding.EncodeToString(b)
		retag()
		return rrset, "public key"
	case 11:
		sig.TypeCovered = []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeANY, sig.TypeCovered + 1}[r.Intn(4)]
		return rrset, "type covered"
	case 12:
		sig.Labels = uint8(r.Intn(6))
		return rrset, "labels"
	case 13:
		sig.OrigTtl ^= 1 << r.Intn(32)
		return rrset, "original TTL"
	case 14:
		if r.Intn(2) == 0 {
			sig.Expiration ^= 1 << r.Intn(32)
		} else {
			sig.Inception ^= 1 << r.Intn(32)
		}
		return rrset, "validity"
	case 15:
		for _, rr := range rrset {
			rr.Header().Ttl = r.Uint32()
		}
		return rrset, "RRset TTL"
	case 16:
		other := dns.Copy(pool[r.Intn(len(pool))])
		other.Header().Name = rrset[0].Header().Name
		return append(rrset, other), "other record"
	case 17:
		i := r.Intn(len(rrset))
		b := []byte(rrset[i].Header().Name)
		flipCase(r, b)
		rrset[i].Header().Name = string(b)
		return rrset, "owner case"
	case 18:
		i := r.Intn(len(rrset))
		return append(rrset[:i:i], rrset[i+1:]...), "drop record"
	case 19:
		i := r.Intn(len(rrset))
		v := caseVariant(r, rrset[i])
		v.Header().Name = rrset[i].Header().Name
		rrset[i] = v
		return rrset, "RDATA case"
	case 20:
		return nil, "empty RRset"
	case 21:
		k.Hdr.Class = dns.ClassCHAOS
		return rrset, "key class"
	case 22:
		// The signed data is packed before the algorithm is looked up.
		k.Algorithm = 99
		sig.Algorithm = 99
		sig.Labels = 0
		sig.KeyTag = k.KeyTag()
		return rrset, "algorithm and labels"
	case 23:
		// An RSA key Go's crypto/rsa refuses (an even modulus, an
		// exponent of 1 or even) or miekg does not decode (an exponent
		// over 2^31-1 or with a leading zero, a modulus with a leading
		// zero or too short), or the largest exponent it takes.
		switch k.Algorithm {
		case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512:
		default:
			return rrset, "none"
		}
		b, _ := base64.StdEncoding.DecodeString(k.PublicKey)
		explen, off := int(b[0]), 1
		if explen == 0 {
			explen, off = int(b[1])<<8|int(b[2]), 3
		}
		n := append([]byte{}, b[off+explen:]...)
		e := [][]byte{{1}, {2}, {1, 0, 0}, {4}, {0x80, 0, 0, 0}, {0x7f, 0xff, 0xff, 0xff}, {1, 0, 1}, {0, 1, 0, 1}}[r.Intn(8)]
		switch r.Intn(6) {
		case 0:
			n[len(n)-1] ^= 1
		case 1:
			// A leading zero, or a byte less: from a 512-bit key, a
			// 63-byte modulus.
			n = append([]byte{0}, n...)
		case 2:
			n = n[1:]
		}
		k.PublicKey = base64.StdEncoding.EncodeToString(append(append([]byte{byte(len(e))}, e...), n...))
		sig.KeyTag = k.KeyTag()
		return rrset, "RSA key"
	case 24:
		// An ECDSA signature or key Go treats by value: the high s
		// (n - s) and zero-padded halves (both, or s alone, an odd
		// length) verify; r or s plus n, zero, or
		// swapped, and the negated key (x, p - y), do not.
		var c elliptic.Curve
		switch k.Algorithm {
		case dns.ECDSAP256SHA256:
			c = elliptic.P256()
		case dns.ECDSAP384SHA384:
			c = elliptic.P384()
		default:
			return rrset, "none"
		}
		n, p := c.Params().N, c.Params().P
		b, _ := base64.StdEncoding.DecodeString(sig.Signature)
		size := len(b) / 2
		rr, ss := new(big.Int).SetBytes(b[:size]), new(big.Int).SetBytes(b[size:])
		enc := func(x, y *big.Int, l int) {
			sig.Signature = base64.StdEncoding.EncodeToString(append(x.FillBytes(make([]byte, l)), y.FillBytes(make([]byte, l))...))
		}
		switch r.Intn(7) {
		case 0:
			enc(rr, new(big.Int).Sub(n, ss), size)
		case 1:
			if r.Intn(2) == 0 {
				enc(rr, ss, size+1+r.Intn(3))
			} else {
				// Only s padded: an odd length whose first half is r.
				sig.Signature = base64.StdEncoding.EncodeToString(append(rr.FillBytes(make([]byte, size)), ss.FillBytes(make([]byte, size+1))...))
			}
		case 2:
			enc(new(big.Int).Add(rr, n), ss, size+1)
		case 3:
			enc(rr, new(big.Int).Add(ss, n), size+1)
		case 4:
			enc([]*big.Int{rr, big.NewInt(0)}[r.Intn(2)], []*big.Int{ss, big.NewInt(0)}[r.Intn(2)], size)
		case 5:
			enc(ss, rr, size)
		default:
			kb, _ := base64.StdEncoding.DecodeString(k.PublicKey)
			half := len(kb) / 2
			y := new(big.Int).Sub(p, new(big.Int).SetBytes(kb[half:]))
			k.PublicKey = base64.StdEncoding.EncodeToString(append(kb[:half:half], y.FillBytes(make([]byte, half))...))
			sig.KeyTag = k.KeyTag()
		}
		return rrset, "ECDSA value"
	}
	return rrset, "none"
}

func verifyCorpus(r *rand.Rand) ([]verifyCase, map[string]int) {
	pool := signPool(rand.New(rand.NewSource(r.Int63())))
	var cases []verifyCase
	skipped := map[string]int{}
	add := func(rrset []dns.RR, sig *dns.RRSIG, k *dns.DNSKEY, what string) {
		m := new(dns.Msg)
		m.Answer = rrset
		m.Ns = []dns.RR{sig}
		m.Extra = []dns.RR{k}
		wire, err := m.Pack()
		if err != nil {
			skipped["miekg does not pack"]++
			return
		}
		// Some records miekg packs it does not unpack, or unpacks as
		// other records (a URI target ending in a backslash loses it), so
		// what it signed is not what it reads back.
		back := new(dns.Msg)
		if back.Unpack(wire) != nil {
			skipped["miekg does not unpack"]++
			return
		}
		if again, err := back.Pack(); err != nil || !bytes.Equal(again, wire) {
			skipped["miekg does not round-trip: "+fmt.Sprint(rrset)]++
			return
		}
		var utc int64
		switch r.Intn(4) {
		case 0:
			utc = int64(sig.Inception) + int64(r.Intn(11)) - 5
		case 1:
			utc = int64(sig.Expiration) + int64(r.Intn(11)) - 5
		case 2:
			utc = int64(r.Uint32())
		default:
			utc = r.Int63n(1<<35) - 1<<34
		}
		cases = append(cases, verifyCase{wire, utc, what})
	}
	// The RFC 8080 section 6 examples; the RSA verifier on an Ed25519 key,
	// too short for RSA; small-order keys (the identity, canonical and
	// not) with the identity signature R = identity, S = 0, which Go
	// accepts and std does not; and the RFC 5702 section 6 examples.
	// Then signatures with the section 6.1 private key: one with a leading
	// zero byte, and without it; one under 2^512 - n, and plus n; and a
	// 720-bit key's signature with only 4 FF padding bytes. Then the
	// RFC 6605 section 6 examples, and signatures over their RRset whose
	// R has an x over n, r = x - n (the key is (s R - e G) / r).
	const rfc5702A = "www.example.net. 3600 IN A 192.0.2.91"
	const rfc5702Key = "example.net. 3600 IN DNSKEY 256 3 8 AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk="
	const rfc5702Sig = "www.example.net. 3600 IN RRSIG A 8 3 3600 20300101000000 20000101000000 9033 example.net. "
	for _, ex := range [][]string{
		{"example.com. 3600 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=", "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 3613 example.com. oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg=="},
		{"example.com. 3600 IN DNSKEY 257 3 15 zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=", "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 35217 example.com. zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg=="},
		{"example.com. 3600 IN DNSKEY 257 3 8 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=", "example.com. 3600 IN RRSIG MX 8 2 3600 1440021600 1438207200 3613 example.com. oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg=="},
		{"example.com. 3600 IN DNSKEY 257 3 15 " + weakKeys[0], "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 0 example.com. " + weakSig},
		{"example.com. 3600 IN DNSKEY 257 3 15 " + weakKeys[1], "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 0 example.com. " + weakSig},
		{"example.net. 3600 IN DNSKEY 256 3 8 AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=", "www.example.net. 3600 IN RRSIG A 8 3 3600 20300101000000 20000101000000 9033 example.net. kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==", rfc5702A},
		{rfc5702Key, rfc5702Sig + "AI1N3JBDlyyqULFaXlzbTKPEYveFYcxoD6Hp3KXC6pn/S33W6O+x/9/Ju0hxtPWfds6Vyjybax6zkZKMeo10Og==", "www.example.net. 3600 IN A 192.0.0.161"},
		{rfc5702Key, rfc5702Sig + "jU3ckEOXLKpQsVpeXNtMo8Ri94VhzGgPoencpcLqmf9Lfdbo77H/38m7SHG09Z92zpXKPJtrHrORkox6jXQ6", "www.example.net. 3600 IN A 192.0.0.161"},
		{rfc5702Key, rfc5702Sig + "Bj2TvuH8PWh4E5gJUw5GiwkFt8pX0ZbCA+O6RrEFQVUFS1JSBUYe4jBgSviCtWgk37kg9+87dTgIn5QMyo/+Gg==", "www.example.net. 3600 IN A 192.0.0.1"},
		{rfc5702Key, rfc5702Sig + "x5muhZPCFYsy9T4TmFbhuSr9iHSnioclfkJ/OE2igsJMrLQxpa/BWWEWkXDyvZXivcnUu9QAvKHzP1eiFB5r8w==", "www.example.net. 3600 IN A 192.0.0.1"},
		{"example.net. 3600 IN DNSKEY 256 3 10 AwEAAdU32121RgdExpLrvyyqMpgLJHz49VtMaSNAlbOfCEJXmOURH8mhz7/b1eogVoibwDrxv0RhPpBfHu581p6od7epF6LO6r/EBNkgw8ePteDTMUVqDR/wNYBsCw==", "www.example.net. 3600 IN RRSIG A 10 3 3600 20300101000000 20000101000000 59520 example.net. IseUhGJeUG2jSrKyZS+VkpjUadcZ6zVszVA70Y04DHDupHMgPfjOKG6my8Guvvs8D6+92NpaetEyKbwlHjmXxb/eWo0l2qyzjRSpo8UztVZLVOP0rpFUphWv", rfc5702A},
		{"example.net. 3600 IN DNSKEY 256 3 10 AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL", "www.example.net. 3600 IN RRSIG A 10 3 3600 20300101000000 20000101000000 3740 example.net. tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRaeUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=", rfc5702A},
		{"example.net. 3600 IN DNSKEY 257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==", "www.example.net. 3600 IN RRSIG A 13 3 3600 20100909100439 20100812100439 55648 example.net. qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==", "www.example.net. 3600 IN A 192.0.2.1"},
		{"example.net. 3600 IN DNSKEY 257 3 14 xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40", "www.example.net. 3600 IN RRSIG A 14 3 3600 20100909102025 20100812102025 10771 example.net. /L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm", "www.example.net. 3600 IN A 192.0.2.1"},
		{"example.net. 3600 IN DNSKEY 257 3 13 NBz73b/q4lS62s77FJjTKnsgtxaksbJH6nki8HkPDg23gO2RKHNPh2yinGoimxepPQ1BT8W2Na5mDrSL9i/ADw==", "www.example.net. 3600 IN RRSIG A 13 3 3600 20100909100439 20100812100439 4242 example.net. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAPZEZWOUE3A/uPkTPfuoCsmk6qUYrS0j0irvWYNltccoQ==", "www.example.net. 3600 IN A 192.0.2.1"},
		{"example.net. 3600 IN DNSKEY 257 3 14 xaA5/+Bzlzjt+ZlZnHq61qB5wHAPt4QtlGBETDsPDhu89sHzOJplW2Kf78e0+Vg46RjCptynrX/5RVzXJO1qM2HYcJ6nkoZqlmXaAeYVUPGgerf+NMiYtc+2+DDNGqVw", "www.example.net. 3600 IN RRSIG A 14 3 3600 20100909102025 20100812102025 4242 example.net. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACOZknKB1M6jjvJZFUUY4T7CRupaT4//P+vWwNmWzvlSiDWFh6MX0VKiDUJkW3Ki7S", "www.example.net. 3600 IN A 192.0.2.1"},
	} {
		k, err := dns.NewRR(ex[0])
		if err != nil {
			panic(err)
		}
		sig, err := dns.NewRR(ex[1])
		if err != nil {
			panic(err)
		}
		set := "example.com. 3600 IN MX 10 mail.example.com."
		if len(ex) > 2 {
			set = ex[2]
		}
		mx, err := dns.NewRR(set)
		if err != nil {
			panic(err)
		}
		sig.(*dns.RRSIG).KeyTag = k.(*dns.DNSKEY).KeyTag()
		add([]dns.RR{mx}, sig.(*dns.RRSIG), k.(*dns.DNSKEY), "example")
	}
	for _, base := range pool {
		for i := 0; i < 3; i++ {
			rrset, sig, k := signedSet(r, base)
			if sig == nil {
				skipped["miekg does not sign"]++
				continue
			}
			what := "none"
			if i > 0 {
				rrset, what = tamper(r, pool, rrset, sig, k)
			}
			add(rrset, sig, k, what)
		}
		// A wildcard: miekg signs `*.parent` (parent the owner or a
		// non-root ancestor; miekg cannot sign `*.`, whose label count 0
		// it expands to `*..`) and the answer is synthesized at
		// `x.y.parent`, which must verify (RFC 4035 section 5.3.2).
		labels := dns.SplitDomainName(base.Header().Name)
		if len(labels) == 0 {
			continue
		}
		parent := strings.Join(labels[r.Intn(len(labels)):], ".") + "."
		w := dns.Copy(base)
		w.Header().Name = "*." + parent
		rrset, sig, k := signedSet(r, w)
		if sig == nil {
			skipped["miekg does not sign"]++
			continue
		}
		expanded := "x.y." + parent
		for _, rr := range rrset {
			rr.Header().Name = expanded
		}
		sig.Hdr.Name = expanded
		add(rrset, sig, k, "wildcard")
	}
	return cases, skipped
}

// TestVerify signs random RRsets with miekg and Ed25519 keys, tampers with
// most, and compares Blood's verify and validity_period with miekg's
// Verify and ValidityPeriod.
func TestVerify(t *testing.T) {
	cases, skipped := verifyCorpus(rand.New(rand.NewSource(31)))
	var in bytes.Buffer
	for _, c := range cases {
		fmt.Fprintf(&in, "%x\t%d\n", c.wire, c.utc)
	}
	cmd := oracleWithin(t, time.Minute, "verify")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(cases) {
		t.Fatalf("%d rows for %d cases", len(rows), len(cases))
	}
	counts := map[string]int{}
	for i, c := range cases {
		m := new(dns.Msg)
		if err := m.Unpack(c.wire); err != nil {
			t.Fatalf("unpack: %v", err)
		}
		if rows[i] == "unpackerr" {
			t.Errorf("%v: Blood does not unpack", m)
			continue
		}
		f := strings.Split(rows[i], "\t")
		if len(f) != 3 {
			t.Fatalf("row %q", rows[i])
		}
		sig := m.Ns[0].(*dns.RRSIG)
		k := m.Extra[0].(*dns.DNSKEY)
		want := verifyOutcome(sig.Verify(k, m.Answer))
		got := f[0]
		switch {
		case strings.HasPrefix(want, "pack ") && strings.HasPrefix(got, "pack ") && sig.Labels == 0 && len(m.Answer) > 0 && dns.CountLabel(m.Answer[0].Header().Name) > 0:
			// A wildcard of no labels, `*..`, does not pack: miekg's
			// error is `bad rdata`, Blood's a dns.Error.
			counts["pack"]++
		case want == "ok" && got == dns.ErrSig.Error() && isWeakKey(k):
			// std's Ed25519 rejects small-order and non-canonical keys,
			// which Go's accepts (an API.md divergence).
			counts["small-order key"]++
		case got != want:
			t.Errorf("%s: %v\n%v\n%v\n want %s\n  got %s", c.tamper, m.Answer, sig, k, want, got)
		case c.tamper == "wildcard" && want != "ok" && !isInfinityKey(k):
			t.Errorf("wildcard: miekg %s: %v\n%v\n%v", want, m.Answer, sig, k)
		default:
			counts[c.tamper+" "+want]++
		}
		if wc := fmt.Sprint(int(sig.Labels) < dns.CountLabel(sig.Hdr.Name)); f[2] != wc {
			t.Errorf("%v: is_wildcard_expansion want %s got %s", sig, wc, f[2])
		}
		if vp := fmt.Sprint(sig.ValidityPeriod(timeAt(c.utc))); f[1] != vp {
			t.Errorf("%v at %d: validity want %s got %s", sig, c.utc, vp, f[1])
		}
	}
	for what, n := range skipped {
		t.Logf("skipped %d: %s", n, what)
	}
	t.Logf("%d cases: %v", len(cases), counts)
}

// weakKeys are Ed25519 public keys of small order: the identity point
// encoded canonically and with y = p + 1. weakSig is R = identity, S = 0,
// which verifies under them in Go's ed25519 for any message.
var weakKeys = []string{"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "7v///////////////////////////////////////38="}

const weakSig = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="

func isWeakKey(k *dns.DNSKEY) bool {
	return k.Algorithm == dns.ED25519 && (k.PublicKey == weakKeys[0] || k.PublicKey == weakKeys[1])
}

// timeAt is the time.Time of utc seconds since the epoch.
func timeAt(utc int64) time.Time { return time.Unix(utc, 0) }
