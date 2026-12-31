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
