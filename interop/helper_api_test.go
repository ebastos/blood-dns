package interop

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// runHelperAPI feeds helper-api lines to the oracle and returns one row
// per line.
func runHelperAPI(t *testing.T, lines []string) []string {
	t.Helper()
	cmd := oracle(t, "helper-api")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper-api: %.2000s: %v", out, err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(lines) {
		t.Fatalf("want %d rows got %d; oracle output:\n%.2000s", len(lines), len(got), out)
	}
	return got
}

func TestHelperIsMsg(t *testing.T) {
	var bufs [][]byte
	for n := 0; n <= 40; n++ {
		bufs = append(bufs, make([]byte, n))
	}
	bufs = append(bufs,
		[]byte(strings.Repeat("\xff", 12)),
		[]byte(strings.Repeat("\xa5", 20)),
		make([]byte, 65535),
		make([]byte, 65536),
	)
	lines := make([]string, len(bufs))
	for i, b := range bufs {
		lines[i] = "is-msg\t" + hex.EncodeToString(b)
	}
	got := runHelperAPI(t, lines)
	for i, b := range bufs {
		want := "false"
		if dns.IsMsg(b) == nil {
			want = "true"
		}
		if got[i] != want {
			t.Fatalf("len %d: got %q want %q", len(b), got[i], want)
		}
	}
	if err := dns.IsMsg(make([]byte, 11)); err == nil || err.Error() != "dns: bad message header" {
		t.Fatalf("IsMsg short error = %v", err)
	}
}
