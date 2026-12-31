package interop

// miekg v1.1.57 on the inputs of bench/dane.blood, for comparison with
// `blood bench bench`: `make bench` runs both. The fixtures are read from
// the Blood source, so the two cannot drift. TestBenchDaneInputs, run by
// make check, checks the names and associations and that matching records
// verify while one-byte-altered records fail with ErrSig.
//
// Boundary with the Blood side: Blood parses the DER certificate on every
// association/verification call (`tls.Cert.parse` inside pkg/dot), while
// miekg's TLSA methods take an already parsed *x509.Certificate. Every Go
// loop below therefore calls x509.ParseCertificate per iteration before
// TLSA.Sign or TLSA.Verify. Blood stores association bytes and compares
// bytes; miekg stores lower-case hex text, so TLSA.Sign includes hex
// encoding and TLSA.Verify compares the freshly encoded hex string. The
// mismatch fixtures flip the last association byte with XOR 1 before
// timing, matching bench/dane.blood's dane_mismatch_rr; TLSA.Verify must
// return dns.ErrSig. No chain, validity-period, usage, key-usage or name
// check is done by any benchmark.

import (
	"crypto/x509"
	"encoding/hex"
	"os"
	"regexp"
	"testing"

	"github.com/miekg/dns"
)

const daneBenchUsage = 3

// Keeps benchmark results observable without adding a branch inside the
// measured loop.
var benchDaneSink int

type benchDaneInputs struct {
	certDER      []byte
	tlsaName     string
	tlsaService  string
	tlsaNetwork  string
	tlsaOwner    string
	smimeaEmail  string
	smimeaDomain string
	smimeaOwner  string
	assoc        [2][3]string
}

func loadBenchDane(tb testing.TB) benchDaneInputs {
	tb.Helper()
	src, err := os.ReadFile("../bench/dane.blood")
	if err != nil {
		tb.Fatal(err)
	}
	s := string(src)
	str := func(name string) string {
		m := regexp.MustCompile(`(?m)^pub const ` + name + `: str = "([^"\\$]*)"$`).FindStringSubmatch(s)
		if m == nil {
			tb.Fatalf("no plain str const %s in bench/dane.blood", name)
		}
		return m[1]
	}
	var in benchDaneInputs
	if in.certDER, err = hex.DecodeString(str("DANE_CERT_DER_HEX")); err != nil {
		tb.Fatalf("DANE_CERT_DER_HEX: %v", err)
	}
	in.tlsaName = str("DANE_TLSA_NAME")
	in.tlsaService = str("DANE_TLSA_SERVICE")
	in.tlsaNetwork = str("DANE_TLSA_NETWORK")
	in.tlsaOwner = str("DANE_TLSA_OWNER")
	in.smimeaEmail = str("DANE_SMIMEA_EMAIL")
	in.smimeaDomain = str("DANE_SMIMEA_DOMAIN")
	in.smimeaOwner = str("DANE_SMIMEA_OWNER")
	in.assoc[0][0] = str("DANE_FULL_EXACT_HEX")
	in.assoc[0][1] = str("DANE_FULL_SHA256_HEX")
	in.assoc[0][2] = str("DANE_FULL_SHA512_HEX")
	in.assoc[1][0] = str("DANE_SPKI_EXACT_HEX")
	in.assoc[1][1] = str("DANE_SPKI_SHA256_HEX")
	in.assoc[1][2] = str("DANE_SPKI_SHA512_HEX")
	return in
}

// Matches bench/dane.blood's dane_mismatch_rr: same length, last byte
// XOR 1, guaranteed not to verify.
func daneBenchMismatchHex(tb testing.TB, assoc string) string {
	tb.Helper()
	raw, err := hex.DecodeString(assoc)
	if err != nil {
		tb.Fatalf("decode DANE association %q: %v", assoc, err)
	}
	if len(raw) == 0 {
		tb.Fatalf("empty DANE association %q", assoc)
	}
	raw[len(raw)-1] ^= 1
	return hex.EncodeToString(raw)
}

func TestBenchDaneInputs(t *testing.T) {
	in := loadBenchDane(t)
	cert, err := x509.ParseCertificate(in.certDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	if got, err := dns.TLSAName(in.tlsaName, in.tlsaService, in.tlsaNetwork); err != nil || got != in.tlsaOwner {
		t.Fatalf("TLSAName = %q, %v; want %q", got, err, in.tlsaOwner)
	}
	if got, err := dns.SMIMEAName(in.smimeaEmail, in.smimeaDomain); err != nil || got != in.smimeaOwner {
		t.Fatalf("SMIMEAName = %q, %v; want %q", got, err, in.smimeaOwner)
	}
	for selector := uint8(0); selector <= 1; selector++ {
		for matching := uint8(0); matching <= 2; matching++ {
			want := in.assoc[selector][matching]
			assoc, err := dns.CertificateToDANE(selector, matching, cert)
			if err != nil || assoc != want {
				t.Fatalf("CertificateToDANE(%d,%d) = %q, %v; want %q", selector, matching, assoc, err, want)
			}
			var rr dns.TLSA
			if err := rr.Sign(daneBenchUsage, int(selector), int(matching), cert); err != nil {
				t.Fatalf("TLSA.Sign(%d,%d): %v", selector, matching, err)
			}
			if rr.Hdr.Rrtype != dns.TypeTLSA || rr.Usage != daneBenchUsage || rr.Selector != selector || rr.MatchingType != matching || rr.Certificate != want {
				t.Fatalf("TLSA.Sign(%d,%d) = %+v; want association %q", selector, matching, rr, want)
			}
			if err := rr.Verify(cert); err != nil {
				t.Fatalf("TLSA.Verify(%d,%d): %v", selector, matching, err)
			}
			var sr dns.SMIMEA
			if err := sr.Sign(daneBenchUsage, int(selector), int(matching), cert); err != nil {
				t.Fatalf("SMIMEA.Sign(%d,%d): %v", selector, matching, err)
			}
			if sr.Hdr.Rrtype != dns.TypeSMIMEA || sr.Usage != daneBenchUsage || sr.Selector != selector || sr.MatchingType != matching || sr.Certificate != want {
				t.Fatalf("SMIMEA.Sign(%d,%d) = %+v; want association %q", selector, matching, sr, want)
			}
			if err := sr.Verify(cert); err != nil {
				t.Fatalf("SMIMEA.Verify(%d,%d): %v", selector, matching, err)
			}
			bad := daneBenchMismatchHex(t, want)
			if bad == want {
				t.Fatalf("mismatch association for %d,%d did not change", selector, matching)
			}
			brr := rr
			brr.Certificate = bad
			if err := brr.Verify(cert); err != dns.ErrSig {
				t.Fatalf("TLSA.Verify mismatch(%d,%d) = %v; want ErrSig", selector, matching, err)
			}
			bsr := sr
			bsr.Certificate = bad
			if err := bsr.Verify(cert); err != dns.ErrSig {
				t.Fatalf("SMIMEA.Verify mismatch(%d,%d) = %v; want ErrSig", selector, matching, err)
			}
		}
	}
}

func BenchmarkDaneTLSAName(b *testing.B) {
	in := loadBenchDane(b)
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		out, err := dns.TLSAName(in.tlsaName, in.tlsaService, in.tlsaNetwork)
		if err != nil {
			b.Fatal(err)
		}
		acc += len(out)
	}
	benchDaneSink += acc
}

func BenchmarkDaneSMIMEAName(b *testing.B) {
	in := loadBenchDane(b)
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		out, err := dns.SMIMEAName(in.smimeaEmail, in.smimeaDomain)
		if err != nil {
			b.Fatal(err)
		}
		acc += len(out)
	}
	benchDaneSink += acc
}

func benchDaneSign(b *testing.B, selector, matching uint8) {
	in := loadBenchDane(b)
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		cert, err := x509.ParseCertificate(in.certDER)
		if err != nil {
			b.Fatal(err)
		}
		var rr dns.TLSA
		if err := rr.Sign(daneBenchUsage, int(selector), int(matching), cert); err != nil {
			b.Fatal(err)
		}
		acc += len(rr.Certificate)
	}
	benchDaneSink += acc
}

func benchDaneVerify(b *testing.B, selector, matching uint8, mismatch bool) {
	in := loadBenchDane(b)
	assoc := in.assoc[selector][matching]
	var wantErr error
	if mismatch {
		assoc = daneBenchMismatchHex(b, assoc)
		wantErr = dns.ErrSig
	}
	rr := dns.TLSA{Usage: daneBenchUsage, Selector: selector, MatchingType: matching, Certificate: assoc}
	b.ResetTimer()
	acc := 0
	for i := 0; i < b.N; i++ {
		cert, err := x509.ParseCertificate(in.certDER)
		if err != nil {
			b.Fatal(err)
		}
		if err := rr.Verify(cert); err != wantErr {
			b.Fatalf("TLSA.Verify = %v; want %v", err, wantErr)
		}
		acc++
	}
	benchDaneSink += acc
}

func BenchmarkDaneTLSASignFullExact(b *testing.B) {
	benchDaneSign(b, 0, 0)
}

func BenchmarkDaneTLSASignFullSHA256(b *testing.B) {
	benchDaneSign(b, 0, 1)
}

func BenchmarkDaneTLSASignFullSHA512(b *testing.B) {
	benchDaneSign(b, 0, 2)
}

func BenchmarkDaneTLSASignSPKIExact(b *testing.B) {
	benchDaneSign(b, 1, 0)
}

func BenchmarkDaneTLSASignSPKISHA256(b *testing.B) {
	benchDaneSign(b, 1, 1)
}

func BenchmarkDaneTLSASignSPKISHA512(b *testing.B) {
	benchDaneSign(b, 1, 2)
}

func BenchmarkDaneTLSAVerifyFullExactMatch(b *testing.B) {
	benchDaneVerify(b, 0, 0, false)
}

func BenchmarkDaneTLSAVerifyFullExactMismatch(b *testing.B) {
	benchDaneVerify(b, 0, 0, true)
}

func BenchmarkDaneTLSAVerifyFullSHA256Match(b *testing.B) {
	benchDaneVerify(b, 0, 1, false)
}

func BenchmarkDaneTLSAVerifyFullSHA256Mismatch(b *testing.B) {
	benchDaneVerify(b, 0, 1, true)
}

func BenchmarkDaneTLSAVerifyFullSHA512Match(b *testing.B) {
	benchDaneVerify(b, 0, 2, false)
}

func BenchmarkDaneTLSAVerifyFullSHA512Mismatch(b *testing.B) {
	benchDaneVerify(b, 0, 2, true)
}

func BenchmarkDaneTLSAVerifySPKIExactMatch(b *testing.B) {
	benchDaneVerify(b, 1, 0, false)
}

func BenchmarkDaneTLSAVerifySPKIExactMismatch(b *testing.B) {
	benchDaneVerify(b, 1, 0, true)
}

func BenchmarkDaneTLSAVerifySPKISHA256Match(b *testing.B) {
	benchDaneVerify(b, 1, 1, false)
}

func BenchmarkDaneTLSAVerifySPKISHA256Mismatch(b *testing.B) {
	benchDaneVerify(b, 1, 1, true)
}

func BenchmarkDaneTLSAVerifySPKISHA512Match(b *testing.B) {
	benchDaneVerify(b, 1, 2, false)
}

func BenchmarkDaneTLSAVerifySPKISHA512Mismatch(b *testing.B) {
	benchDaneVerify(b, 1, 2, true)
}
