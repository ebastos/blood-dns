package interop

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// A ResponseWriter that keeps what the handler writes.
type muxWriter struct{ m *dns.Msg }

func (w *muxWriter) LocalAddr() net.Addr       { return &net.UDPAddr{} }
func (w *muxWriter) RemoteAddr() net.Addr      { return &net.UDPAddr{} }
func (w *muxWriter) WriteMsg(m *dns.Msg) error { w.m = m; return nil }
func (w *muxWriter) Write([]byte) (int, error) { return 0, nil }
func (w *muxWriter) Close() error              { return nil }
func (w *muxWriter) TsigStatus() error         { return nil }
func (w *muxWriter) TsigTimersOnly(bool)       {}
func (w *muxWriter) Hijack()                   {}

// Random names over labels with case, escaped dots and backslashes, and
// the root; some relative.
func muxName(r *rand.Rand) string {
	labels := []string{"a", "B", "example", "ORG", "org", "x\\.y", "\\065", "a\\\\", "*", "Sub"}
	switch r.Intn(12) {
	case 0:
		return "."
	case 1:
		return ""
	}
	var parts []string
	for n := 1 + r.Intn(4); n > 0; n-- {
		parts = append(parts, labels[r.Intn(len(labels))])
	}
	name := strings.Join(parts, ".")
	if r.Intn(4) != 0 {
		name += "."
	}
	return name
}

// The script for the oracle's mux mode, and the lines miekg's ServeMux
// gives for it.
func muxScript(r *rand.Rand, n int) (string, string) {
	var in, want strings.Builder
	mux := dns.NewServeMux()
	var matched string
	var patterns []string
	for i := 0; i < n; i++ {
		switch k := r.Intn(10); {
		case k < 3:
			p := muxName(r)
			if p == "" {
				p = "."
			}
			patterns = append(patterns, p)
			pattern := p
			mux.HandleFunc(p, func(w dns.ResponseWriter, req *dns.Msg) {
				matched = pattern
				acceptAnswer(w, req)
			})
			fmt.Fprintf(&in, "+\t%s\n", p)
		case k < 4 && len(patterns) > 0:
			p := patterns[r.Intn(len(patterns))]
			if r.Intn(2) == 0 {
				p = strings.ToUpper(p)
			}
			mux.HandleRemove(p)
			fmt.Fprintf(&in, "-\t%s\n", p)
		default:
			req := new(dns.Msg)
			id, flags := uint16(r.Intn(1<<16)), uint16(r.Intn(1<<16))
			qtypes := []uint16{dns.TypeA, dns.TypeA, dns.TypeDS, dns.TypeDS, dns.TypeSOA}
			qtype := qtypes[r.Intn(len(qtypes))]
			fmt.Fprintf(&in, "?\t%d\t%d\t%d", id, flags, qtype)
			for q := r.Intn(4) % 3; q > 0; q-- {
				// Relative names are left to the patterns: Blood packs
				// them, miekg does not.
				name := dns.Fqdn(muxName(r))
				// A name the request can ask about from a pattern, under it.
				if len(patterns) > 0 && r.Intn(2) == 0 {
					name = "w." + dns.Fqdn(patterns[r.Intn(len(patterns))])
					if name == "w.." {
						name = "w."
					}
				}
				req.Question = append(req.Question, dns.Question{Name: name, Qtype: qtype, Qclass: dns.ClassINET})
				fmt.Fprintf(&in, "\t%s", name)
			}
			in.WriteString("\n")
			// Set the header from the raw bits, as Blood's Msg holds them.
			hdr := make([]byte, 12)
			hdr[0], hdr[1], hdr[2], hdr[3] = byte(id>>8), byte(id), byte(flags>>8), byte(flags)
			questions := req.Question
			if err := req.Unpack(hdr); err != nil {
				panic(err)
			}
			req.Question = questions
			matched = "-"
			w := &muxWriter{}
			mux.ServeDNS(w, req)
			wire, err := w.m.Pack()
			reply := "packfail"
			if err == nil {
				reply = hex.EncodeToString(wire)
			}
			fmt.Fprintf(&want, "%s\t%s\n", matched, reply)
		}
	}
	return in.String(), want.String()
}

// Blood's ServeMux against miekg's: the same handler matched (longest
// zone, DS to the parent, the root as the fallback, case and escapes)
// across Handle and HandleRemove, and the same replies, REFUSED included.
func testServeMux(t *testing.T, seed int64) {
	in, want := muxScript(rand.New(rand.NewSource(seed)), 600)
	cmd := oracle(t, "mux")
	cmd.Stdin = strings.NewReader(in)
	got, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(err, string(got))
	}
	if !bytes.Equal(got, []byte(want)) {
		gl, wl := strings.Split(string(got), "\n"), strings.Split(want, "\n")
		for i := range wl {
			if i >= len(gl) || gl[i] != wl[i] {
				g := ""
				if i < len(gl) {
					g = gl[i]
				}
				t.Fatalf("request %d:\nBlood %s\nmiekg %s\nscript:\n%s", i, g, wl[i], in)
			}
		}
		t.Fatalf("Blood has extra lines: %q", gl[len(wl):])
	}
}

func TestServeMux(t *testing.T) { testServeMux(t, 1) }
