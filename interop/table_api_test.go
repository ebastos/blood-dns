package interop

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// runTableAPI feeds table_api-mode lines to the oracle and returns its
// output rows, one per input line.
func runTableAPI(t *testing.T, lines []string) []string {
	t.Helper()
	cmd := oracle(t, "table_api")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("table_api: %.2000s: %v", out, err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(lines) {
		t.Fatalf("want %d rows got %d; oracle output:\n%.2000s", len(lines), len(got), out)
	}
	return got
}

func TestTableApiCert(t *testing.T) {
	var lines, want []string
	for _, code := range []uint16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 123, 252, 253, 254, 255, 65535} {
		name, ok := dns.CertTypeToString[code]
		if !ok {
			name = "-"
		}
		lines = append(lines, fmt.Sprintf("c\tcert\t%d", code))
		want = append(want, name)
	}
	var names []string
	for _, name := range dns.CertTypeToString {
		names = append(names, name, strings.ToLower(name), name+" ")
	}
	names = append(names, "", "X509", "PKCS", "None")
	for _, name := range names {
		code, ok := dns.StringToCertType[name]
		row := "-"
		if ok {
			row = fmt.Sprintf("%d", code)
		}
		lines = append(lines, "s\tcert\t"+hex.EncodeToString([]byte(name)))
		want = append(want, row)
	}
	got := runTableAPI(t, lines)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s\n want %q\n  got %q", lines[i], want[i], got[i])
		}
	}
}

func TestTableApiAlgorithmAndHash(t *testing.T) {
	var lines, want []string
	for c := 0; c < 256; c++ {
		code := uint8(c)
		name, ok := dns.AlgorithmToString[code]
		if !ok {
			name = "-"
		}
		lines = append(lines, fmt.Sprintf("c\talg\t%d", code))
		want = append(want, name)
		hash, ok := dns.HashToString[code]
		if !ok {
			hash = "-"
		}
		lines = append(lines, fmt.Sprintf("c\thash\t%d", code))
		want = append(want, hash)
	}
	var algNames []string
	for _, name := range dns.AlgorithmToString {
		algNames = append(algNames, name, strings.ToLower(name), name+" ")
	}
	algNames = append(algNames, "", "rsasha1", "RSASHA256 ", "ECC_GOST")
	for _, name := range algNames {
		code, ok := dns.StringToAlgorithm[name]
		row := "-"
		if ok {
			row = fmt.Sprintf("%d", code)
		}
		lines = append(lines, "s\talg\t"+hex.EncodeToString([]byte(name)))
		want = append(want, row)
	}
	var hashNames []string
	for _, name := range dns.HashToString {
		hashNames = append(hashNames, name, strings.ToLower(name), name+" ")
	}
	hashNames = append(hashNames, "", "SHA512 ", "sha512", "GOST", "SHA-1")
	for _, name := range hashNames {
		code, ok := dns.StringToHash[name]
		row := "-"
		if ok {
			row = fmt.Sprintf("%d", code)
		}
		lines = append(lines, "s\thash\t"+hex.EncodeToString([]byte(name)))
		want = append(want, row)
	}
	got := runTableAPI(t, lines)
	// Digest type 5 is GOST R 34.11-2012 (RFC 9558); miekg's HashToString
	// still names it SHA512 and StringToHash maps that back to 5. Blood
	// omits type 5 from both lookups (an API.md divergence), so pin the
	// two rows and check they are the only differences.
	if dns.HashToString[5] != "SHA512" || dns.StringToHash["SHA512"] != 5 {
		t.Fatalf("miekg digest type 5: HashToString[5]=%q StringToHash[SHA512]=%d", dns.HashToString[5], dns.StringToHash["SHA512"])
	}
	bucket := 0
	for i := range want {
		gotRow, wantRow := got[i], want[i]
		if lines[i] == "c\thash\t5" {
			if wantRow != "SHA512" {
				t.Fatalf("hash code 5: miekg %q, want SHA512", wantRow)
			}
			if gotRow != "-" {
				t.Errorf("%s: Blood %q, want -", lines[i], gotRow)
			}
			bucket++
			continue
		}
		if strings.HasPrefix(lines[i], "s\thash\t") && wantRow == "5" {
			if gotRow != "-" {
				t.Errorf("%s: Blood %q, want -", lines[i], gotRow)
			}
			bucket++
			continue
		}
		if gotRow != wantRow {
			t.Errorf("%s\n want %q\n  got %q", lines[i], wantRow, gotRow)
		}
	}
	if bucket != 2 {
		t.Errorf("digest type 5 bucket hit %d times, want 2", bucket)
	}
}
