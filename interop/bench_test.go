package interop

// miekg v1.1.57 on the inputs of bench/bench.blood, for comparison with
// `blood bench bench`: `make bench` runs both. The inputs are read from
// the Blood source, so the two cannot drift. TestBenchInputs, run by
// make check, checks they parse and verify under miekg too.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

type benchInputs struct {
	wire               []byte
	zone               string
	rsaKey, rsaSig     dns.RR
	ecdsaKey, ecdsaSig dns.RR
	p384Key, p384Sig   dns.RR
	rrset              []dns.RR
}

func loadBenchInputs(tb testing.TB) benchInputs {
	in, _ := loadBench(tb)
	return in
}

// loadBench also returns a parser for the named records of bench.blood.
func loadBench(tb testing.TB) (benchInputs, func(string) dns.RR) {
	tb.Helper()
	src, err := os.ReadFile("../bench/bench.blood")
	if err != nil {
		tb.Fatal(err)
	}
	s := string(src)
	str := func(name string) string {
		m := regexp.MustCompile(`(?m)^pub const ` + name + `: str = "([^"\\$]*)"$`).FindStringSubmatch(s)
		if m == nil {
			tb.Fatalf("no plain str const %s in bench.blood", name)
		}
		return m[1]
	}
	rr := func(name string) dns.RR {
		r, err := dns.NewRR(str(name))
		if err != nil {
			tb.Fatalf("%s: %v", name, err)
		}
		return r
	}
	var in benchInputs
	if in.wire, err = hex.DecodeString(str("RESPONSE_HEX")); err != nil {
		tb.Fatal(err)
	}
	z := regexp.MustCompile(`(?s)pub const ZONE: str = r#"(.*?)"#`).FindStringSubmatch(s)
	if z == nil {
		tb.Fatal("no ZONE in bench.blood")
	}
	in.zone = z[1]
	in.rsaKey, in.rsaSig = rr("RSA_KEY"), rr("RSA_SIG")
	in.ecdsaKey, in.ecdsaSig = rr("ECDSA_KEY"), rr("ECDSA_SIG")
	in.p384Key, in.p384Sig = rr("ECDSA_P384_KEY"), rr("ECDSA_P384_SIG")
	set := regexp.MustCompile(`(?m)^pub const WWW_RRSET: \[str; 3\] = \[(.*)\]$`).FindStringSubmatch(s)
	if set == nil {
		tb.Fatal("no WWW_RRSET in bench.blood")
	}
	for _, t := range strings.Split(set[1], ",") {
		r, err := dns.NewRR(strings.Trim(t, `"`))
		if err != nil {
			tb.Fatal(err)
		}
		in.rrset = append(in.rrset, r)
	}
	return in, rr
}

// The Ed25519 key of bench.blood's ed25519_key (seed 1, 2, .., 32), its
// DNSKEY and an RRSIG template, as there.
func benchEd25519() (ed25519.PrivateKey, *dns.DNSKEY, *dns.RRSIG) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	p := ed25519.NewKeyFromSeed(seed)
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600}, Flags: 256, Protocol: 3, Algorithm: dns.ED25519}
	k.PublicKey = base64.StdEncoding.EncodeToString(p.Public().(ed25519.PublicKey))
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Ttl: 3600}, Algorithm: dns.ED25519, Expiration: 1893456000, Inception: 1735689600, KeyTag: k.KeyTag(), SignerName: "example.org."}
	return p, k, sig
}

func TestBenchInputs(t *testing.T) {
	in, rr := loadBench(t)
	m := new(dns.Msg)
	if err := m.Unpack(in.wire); err != nil {
		t.Fatal(err)
	}
	if len(m.Answer) != 5 || len(m.Ns) != 3 || len(m.Extra) != 5 {
		t.Fatalf("sections %d %d %d", len(m.Answer), len(m.Ns), len(m.Extra))
	}
	m.Compress = true
	if w, err := m.Pack(); err != nil || string(w) != string(in.wire) {
		t.Fatalf("repack: %v", err)
	}
	zp := dns.NewZoneParser(strings.NewReader(in.zone), ".", "bench.zone")
	n := 0
	for _, ok := zp.Next(); ok; _, ok = zp.Next() {
		n++
	}
	if err := zp.Err(); err != nil || n != 86 {
		t.Fatalf("zone: %d records, %v", n, err)
	}
	p, k, sig := benchEd25519()
	if err := sig.Sign(p, in.rrset); err != nil {
		t.Fatal(err)
	}
	if want := rr("ED25519_SIG"); sig.String() != want.String() {
		t.Fatalf("Ed25519 signature %s, want %s", sig, want)
	}
	for _, c := range []struct{ sig, key dns.RR }{{sig, k}, {in.ecdsaSig, in.ecdsaKey}, {in.p384Sig, in.p384Key}, {in.rsaSig, in.rsaKey}} {
		if err := c.sig.(*dns.RRSIG).Verify(c.key.(*dns.DNSKEY), in.rrset); err != nil {
			t.Fatal(err)
		}
	}
}

func benchPack(b *testing.B, compress bool) {
	in := loadBenchInputs(b)
	m := new(dns.Msg)
	if err := m.Unpack(in.wire); err != nil {
		b.Fatal(err)
	}
	m.Compress = compress
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.Pack(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPack(b *testing.B)             { benchPack(b, true) }
func BenchmarkPackUncompressed(b *testing.B) { benchPack(b, false) }

func BenchmarkUnpack(b *testing.B) {
	in := loadBenchInputs(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m := new(dns.Msg)
		if err := m.Unpack(in.wire); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkZoneParse(b *testing.B) {
	in := loadBenchInputs(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		zp := dns.NewZoneParser(strings.NewReader(in.zone), ".", "bench.zone")
		for _, ok := zp.Next(); ok; _, ok = zp.Next() {
		}
		if err := zp.Err(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignEd25519(b *testing.B) {
	in := loadBenchInputs(b)
	p, _, template := benchEd25519()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sig := *template
		if err := sig.Sign(p, in.rrset); err != nil {
			b.Fatal(err)
		}
	}
}

func benchVerify(b *testing.B, sig, key dns.RR, rrset []dns.RR) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := sig.(*dns.RRSIG).Verify(key.(*dns.DNSKEY), rrset); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyEd25519(b *testing.B) {
	in := loadBenchInputs(b)
	p, k, sig := benchEd25519()
	if err := sig.Sign(p, in.rrset); err != nil {
		b.Fatal(err)
	}
	benchVerify(b, sig, k, in.rrset)
}

func BenchmarkVerifyECDSAP256(b *testing.B) {
	in := loadBenchInputs(b)
	benchVerify(b, in.ecdsaSig, in.ecdsaKey, in.rrset)
}

func BenchmarkVerifyECDSAP384(b *testing.B) {
	in := loadBenchInputs(b)
	benchVerify(b, in.p384Sig, in.p384Key, in.rrset)
}

func BenchmarkVerifyRSA2048(b *testing.B) {
	in := loadBenchInputs(b)
	benchVerify(b, in.rsaSig, in.rsaKey, in.rrset)
}
