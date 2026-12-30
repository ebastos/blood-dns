package interop

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// updateOps are the oracle's op bytes for miekg's update.go builders.
var updateOps = []struct {
	op   byte
	zone bool // needs a question (miekg panics without one)
	f    func(*dns.Msg, []dns.RR)
}{
	{'u', true, (*dns.Msg).Used},
	{'i', true, (*dns.Msg).Insert},
	{'n', false, (*dns.Msg).NameUsed},
	{'N', false, (*dns.Msg).NameNotUsed},
	{'r', false, (*dns.Msg).RRsetUsed},
	{'R', false, (*dns.Msg).RRsetNotUsed},
	{'x', false, (*dns.Msg).Remove},
	{'X', false, (*dns.Msg).RemoveRRset},
	{'Y', false, (*dns.Msg).RemoveName},
}

func updateFrame(op byte, payload []byte) []byte {
	return append([]byte{op, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

// TestUpdateBuilders applies random sequences of SetUpdate and the
// RFC 2136 builders to random messages and records, with miekg and
// with Blood's oracle, and compares the uncompressed packs byte for
// byte.
func TestUpdateBuilders(t *testing.T) {
	r := rand.New(rand.NewSource(2136))
	var rrs []dns.RR
	for _, s := range newRRCorpus(r, 400) {
		// Only records whose miekg pack unpacks and packs again the
		// same: it parses some it will not pack (SVCB with repeated
		// keys) and packs some malformed (an NSEC3 hash length of 20
		// whatever the hash), as docs/API.md lists.
		if rr, err := dns.NewRR(s); err == nil && rr != nil {
			b, err := (&dns.Msg{Answer: []dns.RR{rr}}).Pack()
			var u dns.Msg
			if err == nil && u.Unpack(b) == nil {
				if b2, err := u.Pack(); err == nil && bytes.Equal(b, b2) {
					rrs = append(rrs, rr)
				}
			}
		}
	}
	if len(rrs) < 300 {
		t.Fatalf("only %d records", len(rrs))
	}
	zones := []string{"example.org.", ".", "Sub.Example.ORG.", "x\\.y.example."}
	// Set by set_update only, as the narrow buckets below.
	updateZones := append(zones, "example.org", "")
	classes := []uint16{dns.ClassINET, dns.ClassCHAOS, dns.ClassANY, 77}
	var in []byte
	var want []string
	used := map[byte]int{}
	relative, empty := 0, 0
	for c := 0; c < 300; c++ {
		m := new(dns.Msg)
		m.Id = uint16(r.Intn(65536))
		m.Response = r.Intn(2) == 0
		m.RecursionDesired = r.Intn(2) == 0
		m.Authoritative = r.Intn(2) == 0
		m.CheckingDisabled = r.Intn(2) == 0
		m.Truncated = r.Intn(2) == 0
		m.RecursionAvailable = r.Intn(2) == 0
		m.AuthenticatedData = r.Intn(2) == 0
		m.Zero = r.Intn(2) == 0
		m.Opcode = r.Intn(16)
		m.Rcode = r.Intn(16)
		// Sometimes a question, sometimes two (the zone is the first).
		for q := r.Intn(4) - 1; q > 0; q-- {
			m.Question = append(m.Question, dns.Question{Name: zones[r.Intn(len(zones))], Qtype: uint16(r.Intn(300)), Qclass: classes[r.Intn(len(classes))]})
		}
		base, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		ops := [][]byte{updateFrame('m', base)}
		for k := r.Intn(7); k > 0; k-- {
			if r.Intn(4) == 0 {
				z := updateZones[r.Intn(len(updateZones))]
				id := m.Id
				m.SetUpdate(z)
				m.Id = id // Blood's set_update keeps the ID.
				ops = append(ops, updateFrame('z', []byte(z)))
				used['z']++
				continue
			}
			u := updateOps[r.Intn(len(updateOps))]
			if u.zone && len(m.Question) == 0 {
				continue
			}
			var batch []dns.RR
			for j := r.Intn(4); j > 0; j-- {
				batch = append(batch, dns.Copy(rrs[r.Intn(len(rrs))]))
			}
			carrier := &dns.Msg{Answer: batch}
			payload, err := carrier.Pack()
			if err != nil {
				t.Fatal(err)
			}
			ops = append(ops, updateFrame(u.op, payload))
			used[u.op] += len(batch)
			u.f(m, batch)
		}
		m.Compress = false
		b, err := m.Pack()
		// Two buckets, the zone set_update was given. A relative zone
		// Blood packs as absolute, where miekg fails; and "" Blood fails
		// InvalidName, where miekg packs the root.
		switch zone := m.Question[0:min(1, len(m.Question))]; {
		case len(zone) == 1 && zone[0].Name == "example.org":
			if err == nil || err.Error() != "dns: domain must be fully qualified" {
				t.Fatalf("case %d: miekg packed a relative zone: %v", c, err)
			}
			m.Question[0].Name = "example.org."
			b, err = m.Pack()
			relative++
		case len(zone) == 1 && zone[0].Name == "":
			if err != nil || !strings.Contains(hex.EncodeToString(b), "000006") {
				t.Fatalf("case %d: miekg did not pack \"\" as the root: %v", c, err)
			}
			want = append(want, "err InvalidName")
			empty++
			goto next
		}
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, hex.EncodeToString(b))
	next:
		in = append(in, byte(len(ops)>>8), byte(len(ops)))
		for _, o := range ops {
			in = append(in, o...)
		}
	}
	// Each op on at least 40 records (set_update 40 times).
	for _, op := range []byte("zuinNrRxXY") {
		if used[op] < 40 {
			t.Fatalf("op %c used %d times", op, used[op])
		}
	}
	if relative < 5 || empty < 5 {
		t.Fatalf("relative %d, empty %d zones", relative, empty)
	}
	t.Logf("%d records, ops %v, relative %d, empty %d", len(rrs), used, relative, empty)
	cmd := oracle(t, "update")
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("oracle: %v: %s", err, out)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(want) {
		t.Fatalf("got %d results, want %d: %s", len(got), len(want), out)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("case %d:\n got %s\nwant %s", i, got[i], want[i])
		}
	}
}
