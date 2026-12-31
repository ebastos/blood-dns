package interop

// Secondary validation for the lookup-name benchmarks in
// bench/name_mix.blood: 255 heterogeneous registrations (3 to 21 octets,
// with hyphens), rotating uppercase hits, mixed-case hits and misses.
// TestBenchNameMixFixtures pins the corpora and checks behavior. Go applies
// strings.ToUpper only to the mixed-case corpus and looks up already
// uppercase names directly.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const nameMixCount = 255

func nameMixHitText(i int) string {
	switch i % 3 {
	case 0:
		return fmt.Sprintf("N%dA", i)
	case 1:
		return fmt.Sprintf("MIX-%d-A", i)
	default:
		return fmt.Sprintf("PRIVATE-NAME-%d-LONG", i)
	}
}

func nameMixFoldText(i int) string {
	switch i % 3 {
	case 0:
		return fmt.Sprintf("n%dA", i)
	case 1:
		return fmt.Sprintf("MiX-%d-a", i)
	default:
		return fmt.Sprintf("PrIvAtE-NaMe-%d-LoNg", i)
	}
}

func nameMixMissText(i int) string {
	if i%2 == 0 {
		return fmt.Sprintf("MISS-%d", i)
	}
	return fmt.Sprintf("ABSENT-NAME-%d-LONG", i)
}

func nameMixCorpus(text func(int) string) []string {
	out := make([]string, nameMixCount)
	for i := range out {
		out[i] = text(i)
	}
	return out
}

func nameMixDigest(names []string) string {
	sum := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return hex.EncodeToString(sum[:])
}

// nameMixRegister snapshots every key before registering all count
// handles, so restore puts back the exact prior tables. Codes stay in the
// private-use range 65280..65534.
func nameMixRegister(base uint16, names []string) func() {
	snaps := make([]bpvGlobals, len(names))
	for i, name := range names {
		snaps[i] = bpvSnapshot(bpvConfig{code: base + uint16(i), name: name})
	}
	for i, name := range names {
		dns.PrivateHandle(name, base+uint16(i), bpvGen)
	}
	return func() {
		for i := len(snaps) - 1; i >= 0; i-- {
			snaps[i].restore()
		}
	}
}

func TestBenchNameMixFixtures(t *testing.T) {
	hits := nameMixCorpus(nameMixHitText)
	folds := nameMixCorpus(nameMixFoldText)
	misses := nameMixCorpus(nameMixMissText)
	for _, c := range []struct {
		label string
		names []string
		want  string
	}{
		{"hit", hits, "0a0aa662ad2d049abbdc523fd7547ac49d9de2c4df3eb32e77e78bf7a4e7c716"},
		{"fold", folds, "2c6949b713a33a128cf56852f641d54751cec8b0152b6fbd2dfad9046e94a512"},
		{"miss", misses, "e6688c4e467a36fcab91838ddbe221afa4b416bdd0620a1e074d7c52387e4aed"},
	} {
		if len(c.names) != nameMixCount {
			t.Fatalf("%s corpus length %d, want %d", c.label, len(c.names), nameMixCount)
		}
		if got := nameMixDigest(c.names); got != c.want {
			t.Errorf("%s corpus sha256 %s, want %s", c.label, got, c.want)
		}
	}

	cfg := bpvLoad(t)
	defer nameMixRegister(cfg.code, hits)()
	short, long, hyphen := 0, 0, false
	for i := range hits {
		name, folded, miss := hits[i], folds[i], misses[i]
		code := cfg.code + uint16(i)
		if len(name) > 63 {
			t.Fatalf("name %q exceeds 63 octets", name)
		}
		if len(name) <= 5 {
			short++
		}
		if len(name) >= 12 {
			long++
		}
		if strings.Contains(name, "-") {
			hyphen = true
		}
		if strings.ToUpper(folded) != name {
			t.Errorf("folded name %q uppercases to %q, want %q", folded, strings.ToUpper(folded), name)
		}
		if got, ok := dns.StringToType[name]; !ok || got != code {
			t.Errorf("language lookup %q = %d, %v; want %d", name, got, ok, code)
		}
		if got, ok := dns.StringToType[strings.ToUpper(folded)]; !ok || got != code {
			t.Errorf("mixed-case lookup %q = %d, %v; want %d", folded, got, ok, code)
		}
		if _, ok := dns.StringToType[miss]; ok {
			t.Errorf("miss %q unexpectedly registered", miss)
		}
	}
	if short == 0 || long == 0 || !hyphen {
		t.Fatalf("corpus coverage short=%d long=%d hyphen=%v", short, long, hyphen)
	}
}

func bpvMixSetup(b *testing.B) {
	cfg := bpvLoad(b)
	b.Cleanup(nameMixRegister(cfg.code, nameMixCorpus(nameMixHitText)))
}

func bpvMixDirect(b *testing.B, names []string) {
	b.ResetTimer()
	var acc uint64
	n := len(names)
	for i := 0; i < b.N; i++ {
		acc += uint64(dns.StringToType[names[i%n]])
	}
	runtime.KeepAlive(acc)
}

func BenchmarkPrivateMixHit(b *testing.B) {
	bpvMixSetup(b)
	bpvMixDirect(b, nameMixCorpus(nameMixHitText))
}

func BenchmarkPrivateMixFold(b *testing.B) {
	bpvMixSetup(b)
	names := nameMixCorpus(nameMixFoldText)
	n := len(names)
	b.ResetTimer()
	var acc uint64
	for i := 0; i < b.N; i++ {
		acc += uint64(dns.StringToType[strings.ToUpper(names[i%n])])
	}
	runtime.KeepAlive(acc)
}

func BenchmarkPrivateMixMiss(b *testing.B) {
	bpvMixSetup(b)
	bpvMixDirect(b, nameMixCorpus(nameMixMissText))
}
