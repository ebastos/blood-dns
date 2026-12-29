package interop

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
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

// verifyOutcome is miekg's Verify error as the oracle prints it.
func verifyOutcome(err error) string {
	if err == nil {
		return "ok"
	}
	for _, e := range []error{dns.ErrAlg, dns.ErrKey, dns.ErrNoSig, dns.ErrRRset, dns.ErrSig} {
		if errors.Is(err, e) {
			return e.Error()
		}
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
// Ed25519 key, or nil where miekg does not sign.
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
	k, priv := edKey(r, signerFor(r, base.Header().Name))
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
	switch r.Intn(23) {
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
		k.Algorithm = []uint8{dns.RSAMD5, dns.DSA, dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED448, 99}[r.Intn(10)]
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
	// The RFC 8080 section 6.1 examples; miekg's RSA verifier on an
	// Ed25519 key, which it fails with `bad key` where Blood has none; and
	// small-order keys (the identity, canonical and not) with the identity
	// signature R = identity, S = 0, which Go accepts and std does not.
	for _, ex := range [][2]string{
		{"example.com. 3600 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=", "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 3613 example.com. oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg=="},
		{"example.com. 3600 IN DNSKEY 257 3 15 zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=", "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 35217 example.com. zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg=="},
		{"example.com. 3600 IN DNSKEY 257 3 8 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=", "example.com. 3600 IN RRSIG MX 8 2 3600 1440021600 1438207200 3613 example.com. oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg=="},
		{"example.com. 3600 IN DNSKEY 257 3 15 " + weakKeys[0], "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 0 example.com. " + weakSig},
		{"example.com. 3600 IN DNSKEY 257 3 15 " + weakKeys[1], "example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 0 example.com. " + weakSig},
	} {
		k, err := dns.NewRR(ex[0])
		if err != nil {
			panic(err)
		}
		sig, err := dns.NewRR(ex[1])
		if err != nil {
			panic(err)
		}
		mx, err := dns.NewRR("example.com. 3600 IN MX 10 mail.example.com.")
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
	cmd := oracle(t, "verify")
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
		case got == dns.ErrAlg.Error() && want != "ok" && want != got && isSignAlgorithm(k.Algorithm) && miekgEarlyChecks(sig, k, m.Answer):
			// miekg verifies RSA and ECDSA, which Blood does not yet; the
			// key is Ed25519's, so miekg fails it too.
			counts["no verifier"]++
		case want == "ok" && got == dns.ErrSig.Error() && isWeakKey(k):
			// std's Ed25519 rejects small-order and non-canonical keys,
			// which Go's accepts (a README divergence).
			counts["small-order key"]++
		case got != want:
			t.Errorf("%s: %v\n%v\n%v\n want %s\n  got %s", c.tamper, m.Answer, sig, k, want, got)
		case c.tamper == "wildcard" && want != "ok":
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

// miekgEarlyChecks is whether miekg's Verify passes its checks before the
// signed data and the verifier: an RRset, the key's tag, class, algorithm,
// owner (EqualFold), protocol 3 and ZONE flag, and the RRset's class and
// type covered.
func miekgEarlyChecks(sig *dns.RRSIG, k *dns.DNSKEY, rrset []dns.RR) bool {
	return dns.IsRRset(rrset) && sig.KeyTag == k.KeyTag() && sig.Hdr.Class == k.Hdr.Class &&
		sig.Algorithm == k.Algorithm && strings.EqualFold(sig.SignerName, k.Hdr.Name) &&
		k.Protocol == 3 && k.Flags&dns.ZONE != 0 &&
		rrset[0].Header().Class == sig.Hdr.Class && rrset[0].Header().Rrtype == sig.TypeCovered
}

// isSignAlgorithm is whether miekg has a verifier for the algorithm that
// Blood does not have yet: RSA and ECDSA.
func isSignAlgorithm(alg uint8) bool {
	switch alg {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384:
		return true
	}
	return false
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
