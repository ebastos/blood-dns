package interop

import (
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
