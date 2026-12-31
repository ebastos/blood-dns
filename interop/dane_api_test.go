package interop

import (
	"crypto/x509"
	"encoding/hex"
	"math/rand"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func runDaneAPI(t *testing.T, lines []string) []string {
	t.Helper()
	cmd := oracle(t, "dane-api")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("dane-api: %.2000s: %v", out, err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(lines) {
		t.Fatalf("want %d rows got %d; oracle output:\n%.2000s", len(lines), len(got), out)
	}
	return got
}

func daneHex(s string) string { return hex.EncodeToString([]byte(s)) }

func daneOK(s string) string { return "ok\t" + daneHex(s) }

func daneErr(s string) string { return "err\t" + s }

func daneTLSALine(name, service, network string) string {
	return "tlsa\t" + daneHex(name) + "\t" + daneHex(service) + "\t" + daneHex(network)
}

func daneSMIMEALine(email, domain string) string {
	return "smimea\t" + daneHex(email) + "\t" + daneHex(domain)
}

func isNumericService(s string) bool {
	if s == "" {
		return true
	}
	if s[0] == '+' || s[0] == '-' {
		s = s[1:]
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// TestDaneNames compares dns.tlsa_name and dns.smimea_name with miekg's
// TLSAName and SMIMEAName over fixed and random inputs. Go resolves named
// services from the system database; Blood takes numeric ports only, so a
// named service that Go accepts is pinned as the .Port divergence.
func TestDaneNames(t *testing.T) {
	var lines, want []string

	// tlsa_name: fully qualified names, every Go numeric parse shape.
	names := []string{"example.org.", "Example.ORG.", ".", "a\\.b.example.", "a..b.", "xn--bcher-kva.example."}
	numeric := []string{"443", "0", "65535", "+443", "0443", "+0", "+", "-", "-0", "", "00000000000000000000000443", "65536", "-1", "-65535", "999999999999999999999999999999"}
	networks := []string{"tcp", "UDP", "", "sctp", "TCP", "tcp4"}
	for _, name := range names {
		for _, service := range numeric {
			for _, network := range networks {
				lines = append(lines, daneTLSALine(name, service, network))
				want = append(want, "")
			}
		}
	}
	got := runDaneAPI(t, lines)
	i := 0
	for _, name := range names {
		for _, service := range numeric {
			for _, network := range networks {
				res, err := dns.TLSAName(name, service, network)
				if err == nil {
					want[i] = daneOK(res)
				} else {
					// Every numeric parse failure is an invalid port in Go
					// (or its overflow clamp); Blood reports .Port.
					if !strings.Contains(err.Error(), "invalid port") {
						t.Fatalf("TLSAName(%q,%q,%q) error %q is not a port error", name, service, network, err)
					}
					want[i] = daneErr("dns: bad DANE service port")
				}
				if got[i] != want[i] {
					t.Errorf("%s\n want %q\n  got %q", lines[i], want[i], got[i])
				}
				i++
			}
		}
	}

	// Relative names fail ErrFqdn before the service is checked.
	relNames := []string{"example.org", "www.example", "", "example.org. ", "example.org\u00a0"}
	relServices := []string{"443", "0", "65536", "https"}
	var relLines, relWant []string
	for _, name := range relNames {
		for _, service := range relServices {
			relLines = append(relLines, daneTLSALine(name, service, "tcp"))
			res, err := dns.TLSAName(name, service, "tcp")
			if err == nil {
				t.Fatalf("TLSAName(%q,%q,tcp) unexpectedly succeeded: %q", name, service, res)
			}
			if err.Error() != dns.ErrFqdn.Error() {
				t.Fatalf("TLSAName(%q,%q,tcp) error %q, want ErrFqdn", name, service, err)
			}
			relWant = append(relWant, daneErr(err.Error()))
		}
	}
	for j, row := range runDaneAPI(t, relLines) {
		if row != relWant[j] {
			t.Errorf("%s\n want %q\n  got %q", relLines[j], relWant[j], row)
		}
	}

	// Named services and non-numeric text: Go may resolve a system service
	// (the documented Blood divergence); otherwise both fail. Blood is
	// always .Port.
	named := []string{"https", "http", "HTTP", "domain", " 443", "443 ", "0x1bb", "4a", "--1", "+https"}
	var namedLines []string
	for _, network := range []string{"tcp", "udp", "", "sctp", "TCP"} {
		for _, service := range named {
			namedLines = append(namedLines, daneTLSALine("example.org.", service, network))
		}
	}
	diverged := 0
	for j, row := range runDaneAPI(t, namedLines) {
		parts := strings.Split(namedLines[j], "\t")
		if row != daneErr("dns: bad DANE service port") {
			t.Errorf("%s: want .Port, got %q", namedLines[j], row)
		}
		// Decode the service and network hex to find whether Go accepted it.
		raw, _ := hex.DecodeString(parts[2])
		nb, _ := hex.DecodeString(parts[3])
		if _, err := dns.TLSAName("example.org.", string(raw), string(nb)); err == nil && !isNumericService(string(raw)) {
			diverged++
		}
	}
	if diverged == 0 {
		t.Error("expected at least one named service Go resolves")
	}
	t.Logf("%d named-service rows are the numeric-only divergence", diverged)

	// Random numeric ports: exact parity where Go succeeds, both fail with
	// Blood's .Port otherwise.
	r := rand.New(rand.NewSource(31))
	var randLines []string
	for k := 0; k < 300; k++ {
		name := names[r.Intn(len(names))]
		var service string
		switch r.Intn(6) {
		case 0:
			service = strconv.FormatInt(int64(r.Intn(70000)), 10)
		case 1:
			service = "-" + strconv.Itoa(r.Intn(70000))
		case 2:
			service = "+" + strings.Repeat("0", r.Intn(3)) + strconv.Itoa(r.Intn(70000))
		case 3:
			service = strconv.FormatUint(r.Uint64(), 10)
		case 4:
			service = string(rune('0' + r.Intn(10)))
		default:
			service = strings.Repeat("9", 1+r.Intn(40))
		}
		network := []string{"tcp", "UDP", "", "sctp", "tcp4"}[r.Intn(5)]
		randLines = append(randLines, daneTLSALine(name, service, network))
	}
	for j, row := range runDaneAPI(t, randLines) {
		parts := strings.Split(randLines[j], "\t")
		nb, _ := hex.DecodeString(parts[1])
		sb, _ := hex.DecodeString(parts[2])
		nb2, _ := hex.DecodeString(parts[3])
		res, err := dns.TLSAName(string(nb), string(sb), string(nb2))
		if err == nil {
			if row != daneOK(res) {
				t.Errorf("%s\n want %q\n  got %q", randLines[j], daneOK(res), row)
			}
		} else if row != daneErr("dns: bad DANE service port") {
			t.Errorf("%s: Go failed (%v), want Blood .Port, got %q", randLines[j], err, row)
		}
	}

	// smimea_name: hashes email bytes, domain verbatim, no FQDN check.
	emails := []string{
		"test@example.com", "Test@Example.COM", "", "a@b",
		"user+tag@sub.example.org", "üser@example.com", "a b@c.d", "x@y\n",
	}
	domains := []string{
		"example.com", "Example.COM", ".", "", "mail.example.com.",
		"relative", "例え.jp", "a..b",
	}
	var sLines, sWant []string
	for _, email := range emails {
		for _, domain := range domains {
			sLines = append(sLines, daneSMIMEALine(email, domain))
			res, err := dns.SMIMEAName(email, domain)
			if err != nil {
				t.Fatalf("SMIMEAName(%q,%q): %v", email, domain, err)
			}
			sWant = append(sWant, daneOK(res))
		}
	}
	for k := 0; k < 300; k++ {
		const alphabet = "abcXYZ019@.-_ +!"
		mk := func(n int) string {
			var b strings.Builder
			for ; n > 0; n-- {
				b.WriteByte(alphabet[r.Intn(len(alphabet))])
			}
			return b.String()
		}
		email, domain := mk(r.Intn(24)), mk(r.Intn(16))
		sLines = append(sLines, daneSMIMEALine(email, domain))
		res, err := dns.SMIMEAName(email, domain)
		if err != nil {
			t.Fatalf("SMIMEAName(%q,%q): %v", email, domain, err)
		}
		sWant = append(sWant, daneOK(res))
	}
	for j, row := range runDaneAPI(t, sLines) {
		if row != sWant[j] {
			t.Errorf("%s\n want %q\n  got %q", sLines[j], sWant[j], row)
		}
	}
}

// Fixed certificates for the certificate-association comparison: the
// pinned dot test PKI leaf and CA root, plus a leaf-shaped certificate
// with an unknown critical extension (outside tls.Cert.parse's webpki
// profile, but accepted by Go's x509.ParseCertificate).
const (
	daneLeafDERHex     = "3082017930820120a00302010202131ce706c2d5915f534f075408991be9d9a8d83a300a06082a8648ce3d04030230163114301206035504030c0b646f742074657374206361301e170d3236313233303231353231365a170d3436313232353231353231365a30163114301206035504030c0b646f742e6578616d706c653059301306072a8648ce3d020106082a8648ce3d030107034200044d2abe2a6590158f2105da9f8f490dd9b1297fcf3a8ad7300e640f9c2486737d15fe7abfba37e7c31cf5e50daef00aef8be60f7cf56cc936e2cfb0e4124f055aa34d304b301c0603551d1104153013820b646f742e6578616d706c6587047f00000130090603551d1304023000300b0603551d0f04040302078030130603551d25040c300a06082b06010505070301300a06082a8648ce3d04030203470030440220771caf1a78400410dc5fed9b32ad26e3371f1e8cf5686dc2a8012d38e06e875b02207ebb7bce77dc958455acdd8e2f3a7010a0e02137edeff87f14c09c9438a58ffd"
	daneRootDERHex     = "3082017130820116a003020102021401d32790d7bb06dd97edd5e610998596cf43e98d300a06082a8648ce3d04030230163114301206035504030c0b646f742074657374206361301e170d3236313233303231353231365a170d3436313232353231353231365a30163114301206035504030c0b646f7420746573742063613059301306072a8648ce3d020106082a8648ce3d030107034200040f5305b264fc2c84364cd78dfda055837caf50b1a53d4f4b3c6106f1a5b8989c609f2301bfeb981c0fc84bf3743e3c8b92fb5471bf192a8e58b1fa425a6fa945a3423040301d0603551d0e041604140d4102844b6c40cccd6a1818ac67f107564e14d6300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020106300a06082a8648ce3d0403020349003046022100c296cee8edc6c04afadd5eb87fb8b40fb7e72eac6030e271bb747f763002917a02210091745757b617cce60c3f6079f9609b50193a663bbda8c8ad80a5a51037334e09"
	daneCriticalDERHex = "308201783082011fa00302010202081234567890abcdef300a06082a8648ce3d040302301d311b301906035504030c1264616e6520637269746963616c2074657374301e170d3236313233303030303030305a170d3436313232353030303030305a301d311b301906035504030c1264616e6520637269746963616c20746573743059301306072a8648ce3d020106082a8648ce3d030107034200044d2abe2a6590158f2105da9f8f490dd9b1297fcf3a8ad7300e640f9c2486737d15fe7abfba37e7c31cf5e50daef00aef8be60f7cf56cc936e2cfb0e4124f055aa349304730090603551d1304023000300b0603551d0f04040302078030130603551d25040c300a06082b06010505070301301806042a0304050101ff040d637269746963616c2d74657374300a06082a8648ce3d040302034700304402204a1f1eef1659e6dfb361c1197de6c965bb91e2d0718b88ce97196f2498e24926022014ceec8d3d0e79dd64c8a3c793cc45700cc9872f52d51c4dc0ef0ce4a58a8cc9"
)

func daneHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func daneCertLine(selector, matching uint8, der []byte) string {
	return "cert\t" + strconv.Itoa(int(selector)) + "\t" + strconv.Itoa(int(matching)) + "\t" + hex.EncodeToString(der)
}

func daneGoCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Go x509.ParseCertificate: %v", err)
	}
	return c
}

// TestDaneCertificates compares dns.certificate_to_dane with miekg's
// CertificateToDANE (given the Go x509.ParseCertificate of the same DER)
// over fixed certificates for both selectors and all three matching
// types. Where the two parsers disagree (the webpki profile is stricter
// than Go's parser) the bucket checks the cause.
func TestDaneCertificates(t *testing.T) {
	leafDER := daneHexBytes(t, daneLeafDERHex)
	rootDER := daneHexBytes(t, daneRootDERHex)
	// Pin the fixtures and one golden association so a changed fixture
	// cannot silently weaken the comparison.
	if got, err := dns.CertificateToDANE(0, 1, daneGoCert(t, leafDER)); err != nil || got != "9e5f1b329983db11561c04e2636a35d31a0fb2d7de3bd1112424266fc05bcc70" {
		t.Fatalf("leaf SHA-256 association = %q, %v", got, err)
	}
	if got, err := dns.CertificateToDANE(1, 1, daneGoCert(t, rootDER)); err != nil || got != "7230cce8a5d2d0fe70e99ae5c6cd0f6da6226fb64ca2c34637a16d409aeda2ec" {
		t.Fatalf("root SPKI SHA-256 association = %q, %v", got, err)
	}

	fixed := []struct {
		name string
		der  []byte
	}{{"leaf", leafDER}, {"ca", rootDER}}
	var lines, want []string
	for _, fc := range fixed {
		cert := daneGoCert(t, fc.der)
		for _, selector := range []uint8{0, 1} {
			for _, matching := range []uint8{0, 1, 2} {
				assoc, err := dns.CertificateToDANE(selector, matching, cert)
				if err != nil {
					t.Fatalf("%s selector %d matching %d: %v", fc.name, selector, matching, err)
				}
				lines = append(lines, daneCertLine(selector, matching, fc.der))
				want = append(want, "ok\t"+assoc)
			}
		}
	}
	for j, row := range runDaneAPI(t, lines) {
		if row != want[j] {
			t.Errorf("%s\n want %q\n  got %q", lines[j], want[j], row)
		}
	}

	// Out-of-range selector or matching type: both refuse with miekg's
	// error text; Go returns an empty association with the error.
	leaf := daneGoCert(t, leafDER)
	var badLines []string
	for _, selector := range []uint8{2, 3, 255} {
		assoc, err := dns.CertificateToDANE(selector, 0, leaf)
		if err == nil || assoc != "" || err.Error() != "dns: bad MatchingType or Selector" {
			t.Fatalf("Go selector %d = %q, %v", selector, assoc, err)
		}
		badLines = append(badLines, daneCertLine(selector, 0, leafDER))
	}
	for _, matching := range []uint8{3, 4, 255} {
		assoc, err := dns.CertificateToDANE(0, matching, leaf)
		if err == nil || assoc != "" || err.Error() != "dns: bad MatchingType or Selector" {
			t.Fatalf("Go matching %d = %q, %v", matching, assoc, err)
		}
		badLines = append(badLines, daneCertLine(0, matching, leafDER))
	}
	for j, row := range runDaneAPI(t, badLines) {
		if row != daneErr("dns: bad MatchingType or Selector") {
			t.Errorf("%s: got %q", badLines[j], row)
		}
	}

	// Malformed DER is refused by both; Blood reports the typed parse
	// refusal instead of Go's prose parse error.
	var malformedLines []string
	for _, der := range [][]byte{{}, leafDER[:10], []byte("not a certificate")} {
		if _, err := x509.ParseCertificate(der); err == nil {
			t.Fatalf("Go accepted malformed DER %x", der)
		}
		malformedLines = append(malformedLines, daneCertLine(0, 0, der))
	}
	for j, row := range runDaneAPI(t, malformedLines) {
		if row != "reject\tCertError.BadEncoding\t0" {
			t.Errorf("%s: got %q", malformedLines[j], row)
		}
	}

	// Divergence bucket: a critical extension tls.Cert.parse does not
	// know is refused as UnknownCriticalExtension, while Go's parser
	// accepts the certificate and miekg hashes it.
	criticalDER := daneHexBytes(t, daneCriticalDERHex)
	critical := daneGoCert(t, criticalDER)
	if len(critical.UnhandledCriticalExtensions) != 1 {
		t.Fatalf("fixed critical-extension certificate has %d unhandled critical extensions", len(critical.UnhandledCriticalExtensions))
	}
	assoc, err := dns.CertificateToDANE(0, 1, critical)
	if err != nil {
		t.Fatalf("Go CertificateToDANE on critical-extension certificate: %v", err)
	}
	line := daneCertLine(0, 1, criticalDER)
	if row := runDaneAPI(t, []string{line})[0]; row != "reject\tCertError.UnknownCriticalExtension\t0" {
		t.Errorf("critical extension: Go accepted (%s), Blood got %q", assoc, row)
	}
}
