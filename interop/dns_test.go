package interop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/miekg/dns"
)

// oracle runs the Blood oracle, killed after 5s. Use oracleWithin for a
// batch that waits on timeouts or does heavy crypto, which can take
// seconds under load.
func oracle(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	return oracleWithin(t, 5*time.Second, args...)
}

// oracleWithin is oracle, killed after d.
func oracleWithin(t *testing.T, d time.Duration, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return exec.CommandContext(ctx, "./oracle", args...)
}

func TestWire(t *testing.T) {
	msg := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	msg.Response = true
	for _, line := range []string{
		"example.org. 30 IN A 192.0.2.1",
		"example.org. 31 IN AAAA 2001:db8::1",
		"example.org. 32 IN MX 10 mail.example.org.",
		"example.org. 33 IN NS ns.example.org.",
		"example.org. 34 IN SOA ns.example.org. admin.example.org. 42 10 20 30 40",
		"example.org. 35 IN TXT \"foo\" \"bar\"",
		"_svc._tcp.example.org. 36 IN SRV 1 2 3 host.example.org.",
		"example.org. 37 IN CAA 0 issue \"ca.example\"",
		"www.example.org. 38 IN CNAME example.org.",
		"sub.example.org. 39 IN DNAME sub.example.net.",
		"1.2.0.192.in-addr.arpa. 40 IN PTR example.org.",
		"example.org. 41 IN TYPE65400 \\# 3 FF0102",
	} {
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		msg.Answer = append(msg.Answer, rr)
	}
	msg.SetEdns0(1232, true)
	msg.IsEdns0().Option = append(msg.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: 65001, Data: []byte{0, 1, 255}})
	for _, compress := range []bool{true, false} {
		msg.Compress = compress
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		cmd := oracle(t, "wire")
		cmd.Stdin = bytes.NewReader(wire)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pack: %s: %v", out, err)
		}
		var got dns.Msg
		if err := got.Unpack(out); err != nil {
			t.Fatal(err)
		}
		// Compare uncompressed wire bytes, not the presentation case of RFC3597 hex.
		msg.Compress, got.Compress = false, false
		want, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		actual, err := got.Pack()
		if err != nil || !bytes.Equal(actual, want) {
			t.Fatalf("want %x got %x (%v)", want, actual, err)
		}
	}
}

func TestBloodClient(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		switch q.Question[0].Name {
		case "timeout.":
			return
		case "negative.":
			r.Rcode = dns.RcodeNameError
		case "fallback.":
			r.Truncated = w.LocalAddr().Network() == "udp"
		case "mismatch.":
			wrong := new(dns.Msg).SetReply(q)
			wrong.Question[0].Name = "unrelated."
			_ = w.WriteMsg(wrong)
			wrong.Id++
			_ = w.WriteMsg(wrong)
		}
		if !r.Truncated && r.Rcode == 0 {
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10}, A: net.IPv4(192, 0, 2, 1)}}
		}
		if err := w.WriteMsg(r); err != nil {
			t.Error(err)
		}
	})
	for _, srv := range []*dns.Server{{Listener: tcp, Handler: handler}, {PacketConn: udp, Handler: handler}} {
		go srv.ActivateAndServe()
		defer srv.Shutdown()
	}
	for _, tc := range []struct{ name, want string }{
		{"normal", "Udp:0:192.0.2.1"}, {"negative", "Udp:3:"}, {"fallback", "Tcp:0:192.0.2.1"}, {"mismatch", "Udp:0:192.0.2.1"}, {"timeout", "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := oracle(t, tc.name, tcp.Addr().String()).CombinedOutput()
			if err != nil || string(out) != tc.want {
				t.Fatalf("want %q, got %q (%v)", tc.want, out, err)
			}
		})
	}
}

func TestBloodServer(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			cmd := oracle(t, "serve-"+network)
			pipe, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			cmd.Stderr = &logs
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(pipe).ReadString('\n')
			if err != nil {
				_ = cmd.Wait()
				t.Fatal(err, logs.String())
			}
			port, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil {
				t.Fatal(err)
			}
			c := dns.Client{Net: network, Timeout: 2 * time.Second}
			q := new(dns.Msg).SetQuestion("local.example.", dns.TypeA)
			r, _, err := c.Exchange(q, fmt.Sprintf("127.0.0.1:%d", port))
			if wait := cmd.Wait(); wait != nil {
				t.Fatal(wait, logs.String())
			}
			if err != nil {
				t.Fatal(err)
			}
			if !r.Authoritative || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
				t.Fatal(r)
			}
		})
	}
}

func TestNameHelpers(t *testing.T) {
	l63 := strings.Repeat("a", 63)
	names := []string{
		"", ".", "..", "miek.nl", "miek.nl.", "www.Miek.NL.", ".www.miek.nl.", "a..b", "a.b..",
		`a\.`, `a\\.`, `a\\\.`, `a\.b.c\\.d`, `\000.\255.`, `\999.x`, `x\`, `a\0`, `\.\.`,
		"xmiek.nl.", "x.miek.nl", `x\.miek.nl.`, "WWW.miek.nl.",
		l63 + ".", l63 + "a.", l63[:62] + `\065.`, l63 + `\065.`,
		l63 + "." + l63 + "." + l63 + "." + l63[:61] + ".",
		l63 + "." + l63 + "." + l63 + "." + l63[:62] + ".",
		l63 + "." + l63 + "." + l63 + "." + l63[:62],
		"192.0.2.1", "2001:db8::ab", "::ffff:192.0.2.1", "::1", "::",
		// 256 octets of labels, then an escape: hits IsDomainName's off+1 > 256 branch.
		l63 + "." + l63 + "." + l63 + "." + l63 + `.\065.`,
		`A\.B.nl`, `a\.b.NL`, `A\.b.Nl.`, `\`,
	}
	var in strings.Builder
	var want strings.Builder
	for _, a := range names {
		for _, b := range []string{".", "", "miek.nl.", "MIEK.nl", "www.miek.nl", "www.miek.nl.", "nl.", `a\.b.NL`, a} {
			fmt.Fprintf(&in, "%s\t%s\n", a, b)
			valid := "-"
			if n, ok := dns.IsDomainName(a); ok {
				valid = strconv.Itoa(n)
			}
			ptr := "-"
			if net.ParseIP(a) != nil {
				ptr, _ = dns.ReverseAddr(a)
			}
			fmt.Fprintf(&want, "%t\t%s\t%s\t%d\t%d\t%t\t%s\t%s\n", dns.IsFqdn(a), dns.Fqdn(a),
				strings.Join(dns.SplitDomainName(a), "|"), dns.CountLabel(a), dns.CompareDomainName(a, b),
				dns.IsSubDomain(a, b), valid, ptr)
		}
	}
	cmd := oracle(t, "names")
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("names: %s: %v", out, err)
	}
	got := strings.Split(string(out), "\n")
	exp := strings.Split(want.String(), "\n")
	inputs := strings.Split(in.String(), "\n")
	if len(got) != len(exp) {
		t.Fatalf("want %d rows got %d; oracle output:\n%s", len(exp), len(got), out)
	}
	for i := range exp {
		if got[i] != exp[i] {
			t.Errorf("%q\n want %q\n  got %q", inputs[i], exp[i], got[i])
		}
	}
}

func TestExtendedRcode(t *testing.T) {
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeRefused, dns.RcodeBadSig, dns.RcodeBadCookie, 0xFFF} {
		// miekg to Blood: Pack splits the rcode into header and OPT bits.
		msg := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
		msg.Response = true
		msg.SetEdns0(1232, true)
		msg.Rcode = rcode
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		cmd := oracle(t, "wire")
		cmd.Stdin = bytes.NewReader(wire)
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Equal(out, wire) {
			t.Fatalf("rcode %d round trip: want %x got %x (%v)", rcode, wire, out, err)
		}

		// Blood to miekg: Msg.reply adds OPT only for an extended rcode, as
		// SetRcode plus the SetEdns0 that miekg's Pack would demand.
		query := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
		query.CheckingDisabled = true
		qwire, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		cmd = oracle(t, "reply", strconv.Itoa(rcode))
		cmd.Stdin = bytes.NewReader(qwire)
		out, err = cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("reply %d: %s: %v", rcode, out, err)
		}
		want := new(dns.Msg).SetRcode(query, rcode)
		if rcode > 0xF {
			want.SetEdns0(1232, false)
		}
		wantWire, err := want.Pack()
		if err != nil {
			t.Fatal(err)
		}
		var got dns.Msg
		if err := got.Unpack(out); err != nil || got.Rcode != rcode || !bytes.Equal(out, wantWire) {
			t.Fatalf("reply %d: want %x got %x rcode %d (%v)", rcode, wantWire, out, got.Rcode, err)
		}
	}
}

func TestSetReply(t *testing.T) {
	receiver := func() *dns.Msg {
		m := new(dns.Msg).SetQuestion("receiver.example.", dns.TypeMX)
		m.Id = 99
		m.RecursionDesired, m.CheckingDisabled, m.Authoritative = true, true, true
		rr, err := dns.NewRR("receiver.example. 60 IN MX 10 mx.receiver.example.")
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = append(m.Answer, rr)
		m.SetEdns0(1232, true)
		m.Rcode = dns.RcodeBadCookie
		return m
	}
	query := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	query.Id = 7
	query.RecursionDesired, query.CheckingDisabled = false, false
	notify := new(dns.Msg).SetNotify("example.org.")
	notify.Id = 8
	empty := new(dns.Msg)
	empty.Id = 9
	empty.Opcode = dns.OpcodeUpdate
	cdQuery := new(dns.Msg).SetQuestion("example.net.", dns.TypeAAAA)
	cdQuery.Id = 10
	cdQuery.CheckingDisabled = true
	for name, request := range map[string]*dns.Msg{"query": query, "notify": notify, "empty": empty, "cd": cdQuery} {
		reqWire, err := request.Pack()
		if err != nil {
			t.Fatal(err)
		}
		recvWire, err := receiver().Pack()
		if err != nil {
			t.Fatal(err)
		}
		in := append([]byte{byte(len(reqWire) >> 8), byte(len(reqWire))}, reqWire...)
		cmd := oracle(t, "set-reply")
		cmd.Stdin = bytes.NewReader(append(in, recvWire...))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %s: %v", name, out, err)
		}
		want, err := receiver().SetReply(request).Pack()
		if err != nil {
			t.Fatal(err)
		}
		// Blood compresses; compare uncompressed repacks.
		var got dns.Msg
		if err := got.Unpack(out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got.Compress = false
		actual, err := got.Pack()
		if err != nil || !bytes.Equal(actual, want) {
			t.Fatalf("%s: want %x got %x (%v)", name, want, actual, err)
		}
	}
}

// queryWire is a header with qd questions followed by body.
func queryWire(qd int, body []byte) []byte {
	return append([]byte{0, 1, 0, 0, 0, byte(qd), 0, 0, 0, 0, 0, 0}, body...)
}

// pointerChain ends with a question that follows pairs+1 backward pointers
// to the root; earlier questions carry the pointers as binary label data.
// Each label holds up to 31 pairs (62 octets) and each carrier question up
// to 4 labels, so every carrier stays a valid name. The first pointer leads
// to offset 4, QDCOUNT's high byte, which is zero (qd < 256) and so reads
// as the root name. Each later pair points at the pair before it.
func pointerChain(pairs int) []byte {
	var body []byte
	qd, prev := 1, 4 // offset 4 is QDCOUNT's zero high byte
	for pairs > 0 {
		for labels := 0; pairs > 0 && labels < 4; labels++ {
			n := min(pairs, 31)
			body = append(body, byte(n*2))
			for i := 0; i < n; i++ {
				at := 12 + len(body)
				body = append(body, 0xC0|byte(prev>>8), byte(prev))
				prev = at
			}
			pairs -= n
		}
		body = append(body, 0, 0, 1, 0, 1)
		qd++
	}
	body = append(body, 0xC0|byte(prev>>8), byte(prev), 0, 1, 0, 1)
	return queryWire(qd, body)
}

// bloodStricter reports whether miekg's walk of a question name takes a
// path Blood refuses: a pointer that is not strictly backwards, or labels
// after a jump that run into the pointer. Blood lowers a ceiling to each
// pointer it follows, which makes loops impossible; miekg only counts
// pointers. Both cap a name at 126 pointers.
func bloodStricter(msg []byte) bool {
	off := 12
	for q := 0; q < int(msg[5]); q++ {
		at, ceiling, jumped, hops := off, len(msg), false, 0
		for at < len(msg) && hops <= 126 {
			c := int(msg[at])
			if c == 0 {
				at++
				break
			}
			if c&0xC0 == 0xC0 {
				if at+2 > ceiling {
					return true
				}
				target := (c&0x3F)<<8 | int(msg[at+1])
				if target >= at {
					return true
				}
				if !jumped {
					off, jumped = at+2, true
				}
				at, ceiling, hops = target, at, hops+1
				continue
			}
			if c&0xC0 == 0 && at+1+c > ceiling {
				return true
			}
			at += 1 + c
		}
		if !jumped {
			off = at
		}
		off += 4
	}
	return false
}

// fuzzSeed drives the random frames; override with DNS_FUZZ_SEED=<n>.
var fuzzSeed int64 = 57

func TestNameWireFuzz(t *testing.T) {
	label := func(bs ...byte) []byte { return append([]byte{byte(len(bs))}, bs...) }
	l63 := bytes.Repeat([]byte{'a'}, 63)
	long := func(last int) []byte {
		var b []byte
		for i := 0; i < 3; i++ {
			b = append(b, label(l63...)...)
		}
		return append(append(b, label(l63[:last]...)...), 0, 0, 1, 0, 1)
	}
	binary := make([]byte, 0, 256)
	for i := 0; i < 256; i++ {
		binary = append(binary, byte(i))
	}
	// Every byte value, split over two questions to stay within 255 octets.
	special := append(label(binary[:63]...), label(binary[63:126]...)...)
	special = append(special, 0, 0, 1, 0, 1)
	special = append(special, label(binary[126:189]...)...)
	special = append(special, label(binary[189:252]...)...)
	special = append(special, label(binary[252:]...)...)
	frames := [][]byte{
		pointerChain(125), pointerChain(126), pointerChain(1),
		queryWire(1, []byte{0xC0, 12, 0, 1, 0, 1}),                   // self loop
		queryWire(1, []byte{0xC0, 14, 0xC0, 12, 0, 1, 0, 1}),         // forward then back
		queryWire(1, []byte{1, 'a', 0xC0, 0, 0, 1, 0, 1}),            // into the header
		queryWire(1, []byte{1, 'a', 0x40, 1, 'b', 0, 0, 0, 1, 0, 1}), // reserved 0x40
		queryWire(1, []byte{1, 'a', 0x80, 1, 'b', 0, 0, 0, 1, 0, 1}), // reserved 0x80
		queryWire(2, append(special, 0, 0, 1, 0, 1)),
		queryWire(1, append(label('A', '.', ' ', '"', '\\', '@'), 0, 0, 1, 0, 1)),
		queryWire(1, long(61)), queryWire(1, long(62)),
		queryWire(2, append(append(label('x', 'Y'), 0, 0, 1, 0, 1), 1, 'z', 0xC0, 12, 0, 1, 0, 1)),
	}
	seed := fuzzSeed
	if v := os.Getenv("DNS_FUZZ_SEED"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatalf("DNS_FUZZ_SEED: %v", err)
		}
		seed = n
	}
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewSource(seed))
	for len(frames) < 600 {
		qd := 1 + r.Intn(3)
		var body []byte
		for q := 0; q < qd; q++ {
			for tokens := r.Intn(5); tokens >= 0; tokens-- {
				switch k := r.Intn(12); {
				case k < 7:
					n := 1 + r.Intn(63) // a zero length would end the name early
					if r.Intn(10) == 0 {
						n = 64 + r.Intn(8) // reserved length byte
					}
					bs := make([]byte, n)
					for i := range bs {
						if r.Intn(2) == 0 {
							bs[i] = byte(r.Intn(256))
						} else {
							bs[i] = "a.Z\\\" ';@()-"[r.Intn(12)]
						}
					}
					body = append(body, label(bs...)...)
				case k < 11:
					target := r.Intn(12 + len(body) + 4)
					body = append(body, 0xC0|byte(target>>8), byte(target))
					goto end
				default:
					body = append(body, byte(0x40+r.Intn(0x80)))
				}
			}
			body = append(body, 0)
		end:
			body = append(body, 0, 1, 0, 1)
		}
		frames = append(frames, queryWire(qd, body))
	}

	var in bytes.Buffer
	for _, f := range frames {
		in.Write([]byte{byte(len(f) >> 8), byte(len(f))})
		in.Write(f)
	}
	cmd := oracle(t, "names-wire")
	cmd.Stdin = &in
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("names-wire: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(frames) {
		t.Fatalf("want %d rows got %d; oracle output:\n%s", len(frames), len(rows), out)
	}
	// Boundaries both sides must agree on, whatever the shared comparison says.
	for i, accept := range map[int]bool{0: true, 1: false, 3: false, 6: false, 7: false, 8: true, 10: true, 11: false} {
		if strings.HasPrefix(rows[i], "err") == accept {
			t.Errorf("frame %d: accept=%v, got %q", i, accept, rows[i])
		}
	}
	accepted, stricter := 0, 0
	for i, f := range frames {
		want := "err"
		var m dns.Msg
		if m.Unpack(f) == nil {
			var b strings.Builder
			for _, q := range m.Question {
				b.WriteString(q.Name + "\t")
			}
			repack, err := m.Pack()
			if err != nil {
				t.Fatalf("frame %d: miekg repack: %v", i, err)
			}
			b.WriteString(hex.EncodeToString(repack))
			want = b.String()
		}
		got := rows[i]
		blood := !strings.HasPrefix(got, "err")
		predicted := want != "err" && bloodStricter(f)
		if predicted && blood {
			t.Errorf("frame %d %x: bloodStricter predicts rejection, Blood accepted %q", i, f, got)
			continue
		}
		if predicted && got == "err BadPointer" {
			stricter++
			continue
		}
		if !blood && want == "err" {
			continue
		}
		if got != want {
			t.Errorf("frame %d %x\n want %q\n  got %q", i, f, want, got)
		}
		if want != "err" {
			accepted++
		}
	}
	t.Logf("%d frames: %d accepted by both, %d rejected only by Blood's pointer rule", len(frames), accepted, stricter)
	if stricter*10 > len(frames) {
		t.Errorf("%d of %d frames rejected only by Blood's pointer rule (over 10%%)", stricter, len(frames))
	}
	if accepted < 100 {
		t.Fatalf("fuzz corpus too weak: only %d accepted", accepted)
	}
}

// truncCorpus builds replies over the record types Blood models, with names
// sharing suffixes and case variants so compression has work to do. Some
// carry OPT (not always last, so Truncate must move it) or end in TSIG.
func truncCorpus(r *rand.Rand) []*dns.Msg {
	names := []string{"example.org.", "www.example.org.", "WWW.Example.org.", "a.b.example.org.",
		"mail.example.net.", "x\\.y.example.org.", "_sip._tcp.example.org.", "ns1.example.net."}
	pick := func() string { return names[r.Intn(len(names))] }
	hdr := func(t uint16) dns.RR_Header {
		return dns.RR_Header{Name: pick(), Rrtype: t, Class: dns.ClassINET, Ttl: uint32(r.Intn(4000))}
	}
	text := func(n int) string { return strings.Repeat(string(rune('a'+r.Intn(26))), n) }
	record := func() dns.RR {
		switch r.Intn(43) {
		case 0:
			return &dns.A{Hdr: hdr(dns.TypeA), A: net.IPv4(192, 0, 2, byte(r.Intn(256))).To4()}
		case 1:
			return &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: net.ParseIP(fmt.Sprintf("2001:db8::%x", r.Intn(65536)))}
		case 2:
			return &dns.NS{Hdr: hdr(dns.TypeNS), Ns: pick()}
		case 3:
			return &dns.CNAME{Hdr: hdr(dns.TypeCNAME), Target: pick()}
		case 4:
			return &dns.MX{Hdr: hdr(dns.TypeMX), Preference: uint16(r.Intn(50)), Mx: pick()}
		case 5:
			return &dns.TXT{Hdr: hdr(dns.TypeTXT), Txt: []string{text(1 + r.Intn(200)), text(r.Intn(60))}}
		case 6:
			return &dns.SRV{Hdr: hdr(dns.TypeSRV), Priority: 1, Weight: 2, Port: 5060, Target: pick()}
		case 7:
			return &dns.DNAME{Hdr: hdr(dns.TypeDNAME), Target: pick()}
		case 8:
			return &dns.SOA{Hdr: hdr(dns.TypeSOA), Ns: pick(), Mbox: pick(), Serial: 1, Refresh: 2, Retry: 3, Expire: 4, Minttl: 5}
		case 9:
			return &dns.PTR{Hdr: hdr(dns.TypePTR), Ptr: pick()}
		case 10:
			return &dns.CAA{Hdr: hdr(dns.TypeCAA), Tag: "issue", Value: text(1 + r.Intn(40))}
		case 11:
			return &dns.RP{Hdr: hdr(dns.TypeRP), Mbox: pick(), Txt: pick()}
		case 12:
			return &dns.AFSDB{Hdr: hdr(dns.TypeAFSDB), Subtype: 1, Hostname: pick()}
		case 13:
			return &dns.HINFO{Hdr: hdr(dns.TypeHINFO), Cpu: text(r.Intn(20)), Os: text(r.Intn(20))}
		case 14:
			return &dns.TLSA{Hdr: hdr(dns.TypeTLSA), Usage: 3, Selector: 1, MatchingType: 1, Certificate: hex.EncodeToString([]byte(text(r.Intn(64))))}
		case 15:
			return &dns.SPF{Hdr: hdr(dns.TypeSPF), Txt: []string{text(1 + r.Intn(200))}}
		case 16:
			return &dns.URI{Hdr: hdr(dns.TypeURI), Priority: 1, Weight: 2, Target: text(r.Intn(40))}
		case 17:
			return &dns.NULL{Hdr: hdr(dns.TypeNULL), Data: text(r.Intn(40))}
		case 18:
			return &dns.SSHFP{Hdr: hdr(dns.TypeSSHFP), Algorithm: 4, Type: 2, FingerPrint: hex.EncodeToString([]byte(text(32)))}
		case 19:
			return &dns.SMIMEA{Hdr: hdr(dns.TypeSMIMEA), Usage: 3, Selector: 0, MatchingType: 1, Certificate: hex.EncodeToString([]byte(text(r.Intn(600))))}
		case 20:
			// miekg's Len counts base64 DecodedLen, exact only for multiples
			// of 3 octets (see README); Blood's len is always exact.
			return &dns.OPENPGPKEY{Hdr: hdr(dns.TypeOPENPGPKEY), PublicKey: base64.StdEncoding.EncodeToString([]byte(text(3 * r.Intn(27))))}
		case 21:
			return &dns.NAPTR{Hdr: hdr(dns.TypeNAPTR), Order: 100, Preference: 10, Flags: text(r.Intn(4)), Service: text(r.Intn(30)),
				Regexp: text(r.Intn(60)), Replacement: pick()}
		case 22:
			// A multiple of 3 octets, as for OPENPGPKEY.
			return &dns.CERT{Hdr: hdr(dns.TypeCERT), Type: 1, KeyTag: uint16(r.Intn(65536)), Algorithm: 8,
				Certificate: base64.StdEncoding.EncodeToString([]byte(text(3 * r.Intn(100))))}
		case 23:
			return &dns.LOC{Hdr: hdr(dns.TypeLOC), Size: 0x12, HorizPre: 0x16, VertPre: 0x13, Latitude: r.Uint32(), Longitude: r.Uint32(), Altitude: r.Uint32()}
		case 24, 25:
			// The target is never compressed, but later names may point
			// into it.
			v := []dns.SVCBKeyValue{&dns.SVCBAlpn{Alpn: []string{"h2", text(1 + r.Intn(20))}}, &dns.SVCBPort{Port: 443},
				&dns.SVCBLocal{KeyCode: 9, Data: []byte(text(r.Intn(30)))}}
			s := dns.SVCB{Hdr: hdr(dns.TypeSVCB), Priority: 1, Target: pick(), Value: v[:r.Intn(4)]}
			if r.Intn(2) == 0 {
				return &s
			}
			s.Hdr.Rrtype = dns.TypeHTTPS
			return &dns.HTTPS{SVCB: s}
		case 26:
			return &dns.DS{Hdr: hdr(dns.TypeDS), KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: hex.EncodeToString([]byte(text(32)))}
		case 27:
			// Multiples of 3 octets, as for OPENPGPKEY.
			return &dns.DNSKEY{Hdr: hdr(dns.TypeDNSKEY), Flags: 257, Protocol: 3, Algorithm: 13,
				PublicKey: base64.StdEncoding.EncodeToString([]byte(text(3 * r.Intn(30))))}
		case 28:
			// The signer and next names are never compressed, but later
			// names may point into them. miekg's Len counts an empty type
			// bitmap as 2 octets and NSEC3 hashes by their base32 text, so
			// bitmaps here are non-empty and NSEC3 is left out.
			return &dns.RRSIG{Hdr: hdr(dns.TypeRRSIG), TypeCovered: dns.TypeA, Algorithm: 13, Labels: 2, OrigTtl: 300,
				Expiration: r.Uint32(), Inception: r.Uint32(), KeyTag: 1, SignerName: pick(),
				Signature: base64.StdEncoding.EncodeToString([]byte(text(3 * r.Intn(30))))}
		case 29:
			return &dns.NSEC{Hdr: hdr(dns.TypeNSEC), NextDomain: pick(), TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC, uint16(1000 + r.Intn(64000))}}
		case 30:
			return &dns.NSEC3PARAM{Hdr: hdr(dns.TypeNSEC3PARAM), Hash: 1, Iterations: 0, SaltLength: 4, Salt: "aabbccdd"}
		case 31:
			return &dns.KEY{DNSKEY: dns.DNSKEY{Hdr: hdr(dns.TypeKEY), Flags: 512, Protocol: 3, Algorithm: 15,
				PublicKey: base64.StdEncoding.EncodeToString([]byte(text(3 * r.Intn(30))))}}
		case 32:
			return &dns.SIG{RRSIG: dns.RRSIG{Hdr: hdr(dns.TypeSIG), Algorithm: 15, Expiration: r.Uint32(), Inception: r.Uint32(),
				KeyTag: 1, SignerName: pick(), Signature: base64.StdEncoding.EncodeToString([]byte(text(3 * r.Intn(30))))}}
		case 33:
			return &dns.DLV{DS: dns.DS{Hdr: hdr(dns.TypeDLV), KeyTag: 1, Algorithm: 8, DigestType: 2, Digest: hex.EncodeToString([]byte(text(32)))}}
		case 34:
			return &dns.TA{Hdr: hdr(dns.TypeTA), KeyTag: 2, Algorithm: 13, DigestType: 2, Digest: hex.EncodeToString([]byte(text(r.Intn(48))))}
		case 35:
			return &dns.CSYNC{Hdr: hdr(dns.TypeCSYNC), Serial: r.Uint32(), Flags: 3, TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, uint16(1000 + r.Intn(64000))}}
		case 36:
			return &dns.ZONEMD{Hdr: hdr(dns.TypeZONEMD), Serial: r.Uint32(), Scheme: 1, Hash: 1, Digest: hex.EncodeToString([]byte(text(48)))}
		case 37, 38, 39:
			return miscRR(r, hdr, pick, func() string { return text(r.Intn(40)) }, func(n int) []byte { return []byte(text(n)) }, true)
		case 40, 41:
			return specialRR(r, hdr, pick, func(n int) []byte { return []byte(text(n)) }, true)
		default:
			return &dns.RFC3597{Hdr: hdr(65280), Rdata: hex.EncodeToString([]byte(text(r.Intn(30))))}
		}
	}
	var out []*dns.Msg
	for len(out) < 120 {
		m := new(dns.Msg)
		m.SetQuestion(pick(), dns.TypeANY)
		m.Response, m.Authoritative = true, r.Intn(2) == 0
		m.Truncated = r.Intn(10) == 0
		for _, sec := range []*[]dns.RR{&m.Answer, &m.Ns, &m.Extra} {
			for n := r.Intn(25); n > 0; n-- {
				*sec = append(*sec, record())
			}
		}
		if r.Intn(3) > 0 {
			opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
			opt.SetUDPSize(uint16(512 + r.Intn(4000)))
			opt.SetDo(r.Intn(2) == 0)
			if r.Intn(2) == 0 {
				opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{Code: 65001, Data: []byte(text(r.Intn(300)))})
			}
			at := r.Intn(len(m.Extra) + 1)
			m.Extra = append(m.Extra[:at], append([]dns.RR{opt}, m.Extra[at:]...)...)
			if r.Intn(4) == 0 {
				m.Rcode = dns.RcodeBadCookie
			}
		}
		if r.Intn(15) == 0 {
			m.Extra = append(m.Extra, &dns.TSIG{Hdr: dns.RR_Header{Name: "key.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
				Algorithm: dns.HmacSHA256, TimeSigned: 1, Fudge: 300, MACSize: 4, MAC: "01020304", OrigId: m.Id})
		}
		out = append(out, m)
	}
	return out
}

func TestTruncateAndLen(t *testing.T) {
	type frame struct {
		wire []byte
		size int
	}
	var frames []frame
	for _, m := range truncCorpus(rand.New(rand.NewSource(7))) {
		m.Compress = false
		wire, err := m.Pack()
		if err != nil {
			t.Fatalf("corpus pack: %v", err)
		}
		m.Compress = true
		short := m.Len()
		sizes := []int{0, 511, 512, 513, short - 1, short, short + 1, len(wire) - 1, len(wire), len(wire) + 1}
		for s := 520; s < len(wire); s += 97 {
			sizes = append(sizes, s)
		}
		for _, s := range sizes {
			if s >= 0 && s < 65536 {
				frames = append(frames, frame{wire, s})
			}
		}
	}
	var in bytes.Buffer
	for _, f := range frames {
		in.Write([]byte{byte(f.size >> 8), byte(f.size), byte(len(f.wire) >> 8), byte(len(f.wire))})
		in.Write(f.wire)
	}
	cmd := oracle(t, "truncate")
	cmd.Stdin = &in
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("truncate: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(frames) {
		t.Fatalf("want %d rows got %d; oracle output:\n%s", len(frames), len(rows), out)
	}
	cut, tc, kept := 0, 0, 0
	for i, f := range frames {
		var m dns.Msg
		if err := m.Unpack(f.wire); err != nil {
			t.Fatalf("frame %d: unpack: %v", i, err)
		}
		m.Compress = true
		long, short := m.Copy(), m.Copy()
		long.Compress = false
		packed, err := short.Pack()
		if err != nil || len(packed) != short.Len() {
			t.Fatalf("frame %d: miekg Len %d != len(Pack) %d (%v)", i, short.Len(), len(packed), err)
		}
		m.Truncate(f.size)
		after, err := m.Pack()
		if err != nil {
			t.Fatalf("frame %d: miekg pack after Truncate: %v", i, err)
		}
		compress := "0"
		if m.Compress {
			compress = "1"
		}
		want := fmt.Sprintf("%d %d %s %x", short.Len(), long.Len(), compress, after)
		if rows[i] != want {
			t.Errorf("frame %d size %d\n want %.200s\n  got %.200s", i, f.size, want, rows[i])
		}
		if len(m.Answer)+len(m.Ns)+len(m.Extra) < len(short.Answer)+len(short.Ns)+len(short.Extra) {
			cut++
		}
		if m.Truncated && !short.Truncated {
			tc++
		}
		if !m.Compress {
			kept++
		}
	}
	t.Logf("%d frames: %d truncated, %d gained TC, %d fit uncompressed", len(frames), cut, tc, kept)
	if cut < len(frames)/4 || kept < len(frames)/20 {
		t.Fatalf("corpus too weak: %d truncated, %d untouched of %d", cut, kept, len(frames))
	}
}

// escapeBytes renders raw bytes in miekg's escaped string form, for names
// (label=true, using its label specials) or TXT/CAA strings.
func escapeBytes(raw []byte, label bool) string {
	var b strings.Builder
	for _, c := range raw {
		switch {
		case label && strings.IndexByte(". '@;()\"\\", c) >= 0, !label && (c == '"' || c == '\\'):
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < ' ' || c > '~':
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// presentCorpus covers every record type Blood models, all EDNS0 options
// miekg prints specially, odd header bits, UPDATE and unnamed opcodes and
// rcodes, binary names and IPv6 zero runs.
// Each frame keeps the raw EDNS0 options it was built with: miekg's repack
// of parsed options normalizes them (LLQ cut to 18 bytes, SUBNET address
// re-encoded) while Blood keeps option bytes as received.
type presentFrame struct {
	wire    []byte
	options []dns.EDNS0
}

func presentCorpus(r *rand.Rand) []presentFrame {
	pool := []string{".", "example.org.", "WWW.Example.org.", "x\\.y.example.org.", "_sip._tcp.example.org."}
	randBytes := func(n int, alphabet string) []byte {
		b := make([]byte, n)
		for i := range b {
			if alphabet == "" {
				b[i] = byte(r.Intn(256))
			} else {
				b[i] = alphabet[r.Intn(len(alphabet))]
			}
		}
		return b
	}
	name := func() string {
		if r.Intn(3) > 0 {
			return pool[r.Intn(len(pool))]
		}
		s := ""
		for n := 1 + r.Intn(3); n > 0; n-- {
			s += escapeBytes(randBytes(1+r.Intn(8), "ab.\\\" ;()@'\x00\x7f\xff-"), true) + "."
		}
		return s
	}
	classes := []uint16{dns.ClassINET, dns.ClassINET, dns.ClassCHAOS, dns.ClassHESIOD, dns.ClassNONE, dns.ClassANY, 77}
	hdr := func(t uint16) dns.RR_Header {
		return dns.RR_Header{Name: name(), Rrtype: t, Class: classes[r.Intn(len(classes))], Ttl: r.Uint32()}
	}
	v6 := func() net.IP {
		ip := make(net.IP, 16)
		switch r.Intn(5) {
		case 0: // all zero
		case 1:
			copy(ip[10:], []byte{255, 255, 192, 0, 2, byte(r.Intn(256))})
		case 2:
			copy(ip[12:], []byte{192, 0, 2, 1}) // IPv4-compatible, printed in hex
		default:
			for g := 0; g < 8; g++ {
				if r.Intn(2) == 0 {
					v := r.Intn(65536) >> (4 * r.Intn(4))
					ip[2*g], ip[2*g+1] = byte(v>>8), byte(v)
				}
			}
		}
		return ip
	}
	txt := func() string { return escapeBytes(randBytes(r.Intn(20), ""), false) }
	record := func() dns.RR {
		switch r.Intn(55) {
		case 0:
			return &dns.A{Hdr: hdr(dns.TypeA), A: net.IP(randBytes(4, ""))}
		case 1:
			return &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: v6()}
		case 2:
			return &dns.NS{Hdr: hdr(dns.TypeNS), Ns: name()}
		case 3:
			return &dns.CNAME{Hdr: hdr(dns.TypeCNAME), Target: name()}
		case 4:
			return &dns.PTR{Hdr: hdr(dns.TypePTR), Ptr: name()}
		case 5:
			return &dns.DNAME{Hdr: hdr(dns.TypeDNAME), Target: name()}
		case 6:
			return &dns.MX{Hdr: hdr(dns.TypeMX), Preference: uint16(r.Intn(65536)), Mx: name()}
		case 7:
			return &dns.SOA{Hdr: hdr(dns.TypeSOA), Ns: name(), Mbox: name(), Serial: r.Uint32(), Refresh: r.Uint32(), Retry: 3, Expire: 4, Minttl: r.Uint32()}
		case 8:
			var chunks []string
			for n := r.Intn(4); n > 0; n-- {
				chunks = append(chunks, txt())
			}
			return &dns.TXT{Hdr: hdr(dns.TypeTXT), Txt: chunks}
		case 9:
			return &dns.SRV{Hdr: hdr(dns.TypeSRV), Priority: uint16(r.Intn(65536)), Weight: 7, Port: 443, Target: name()}
		case 10:
			// The value is kept raw by miekg, so backslashes and digits in it
			// exercise sprintTxtOctet's escape handling.
			return &dns.CAA{Hdr: hdr(dns.TypeCAA), Flag: uint8(r.Intn(256)), Tag: escapeBytes(randBytes(1+r.Intn(6), "issuewild\"\\"), false),
				Value: string(randBytes(r.Intn(16), "ab;\\.0129 \"\x01\xfe"))}
		case 11, 12:
			// RDLENGTH 0, as in RFC 2136 deletes: miekg's ANY struct packs
			// only the header and keeps the type.
			codes := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeNS, dns.TypeCNAME, dns.TypePTR, dns.TypeDNAME,
				dns.TypeMX, dns.TypeSOA, dns.TypeSRV, dns.TypeCAA, dns.TypeTXT, uint16(65280 + r.Intn(250)),
				dns.TypeNULL, dns.TypeHINFO, dns.TypeRP, dns.TypeAFSDB, dns.TypeSSHFP, dns.TypeTLSA,
				dns.TypeSMIMEA, dns.TypeOPENPGPKEY, dns.TypeURI, dns.TypeSPF, dns.TypeNAPTR, dns.TypeCERT, dns.TypeLOC,
				dns.TypeSVCB, dns.TypeHTTPS, dns.TypeDS, dns.TypeCDS, dns.TypeDNSKEY, dns.TypeCDNSKEY,
				dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeKEY, dns.TypeSIG,
				dns.TypeDLV, dns.TypeTA, dns.TypeCSYNC, dns.TypeZONEMD, dns.TypeMB, dns.TypeMD, dns.TypeMF,
				dns.TypeMG, dns.TypeMR, dns.TypeMINFO, dns.TypeNSAPPTR, dns.TypeTALINK, dns.TypeKX, dns.TypePX,
				dns.TypeRT, dns.TypeLP, dns.TypeL32, dns.TypeL64, dns.TypeNID, dns.TypeEUI48, dns.TypeEUI64,
				dns.TypeUID, dns.TypeGID, dns.TypeX25, dns.TypeUINFO, dns.TypeGPOS, dns.TypeHIP, dns.TypeIPSECKEY,
				dns.TypeAMTRELAY, dns.TypeRKEY, dns.TypeTKEY}
			return &dns.ANY{Hdr: hdr(codes[r.Intn(len(codes))])}
		case 13:
			// CAA with only the flag byte, or a flag and a tag.
			rdata := []byte{byte(r.Intn(256))}
			if r.Intn(2) == 0 {
				rdata = append(rdata, 5, 'i', 's', 's', 'u', 'e')
			}
			return &dns.RFC3597{Hdr: hdr(dns.TypeCAA), Rdata: hex.EncodeToString(rdata)}
		case 14:
			// Raw data: half the time arbitrary bytes, which need not be
			// UTF-8 (see expectNullText).
			data := randBytes(r.Intn(12), "ab \t\n;\"\\")
			if r.Intn(2) == 0 {
				data = randBytes(r.Intn(12), "")
			} else if r.Intn(2) == 0 {
				data = append(data, "é"...)
			}
			return &dns.NULL{Hdr: hdr(dns.TypeNULL), Data: string(data)}
		case 15:
			return &dns.HINFO{Hdr: hdr(dns.TypeHINFO), Cpu: txt(), Os: txt()}
		case 16:
			return &dns.RP{Hdr: hdr(dns.TypeRP), Mbox: name(), Txt: name()}
		case 17:
			return &dns.AFSDB{Hdr: hdr(dns.TypeAFSDB), Subtype: uint16(r.Intn(65536)), Hostname: name()}
		case 18:
			return &dns.SSHFP{Hdr: hdr(dns.TypeSSHFP), Algorithm: uint8(r.Intn(256)), Type: uint8(r.Intn(256)),
				FingerPrint: hex.EncodeToString(randBytes(r.Intn(33), ""))}
		case 19:
			return &dns.TLSA{Hdr: hdr(dns.TypeTLSA), Usage: uint8(r.Intn(256)), Selector: uint8(r.Intn(256)),
				MatchingType: uint8(r.Intn(256)), Certificate: hex.EncodeToString(randBytes(r.Intn(40), ""))}
		case 20:
			// Around miekg's 1024-digit split, which leaves a trailing
			// empty chunk at exact multiples.
			n := []int{0, 3, 511, 512, 513, 1024, 1100}[r.Intn(7)]
			return &dns.SMIMEA{Hdr: hdr(dns.TypeSMIMEA), Usage: uint8(r.Intn(256)), Selector: uint8(r.Intn(256)),
				MatchingType: uint8(r.Intn(256)), Certificate: hex.EncodeToString(randBytes(n, ""))}
		case 21:
			return &dns.OPENPGPKEY{Hdr: hdr(dns.TypeOPENPGPKEY), PublicKey: base64.StdEncoding.EncodeToString(randBytes(r.Intn(40), ""))}
		case 22:
			// Raw like the CAA value (see expectRepack).
			return &dns.URI{Hdr: hdr(dns.TypeURI), Priority: uint16(r.Intn(65536)), Weight: uint16(r.Intn(65536)),
				Target: string(randBytes(r.Intn(16), "ab;\\.0129 \"\x01\xfe"))}
		case 23:
			var chunks []string
			for n := r.Intn(4); n > 0; n-- {
				chunks = append(chunks, txt())
			}
			return &dns.SPF{Hdr: hdr(dns.TypeSPF), Txt: chunks}
		case 24:
			return &dns.NAPTR{Hdr: hdr(dns.TypeNAPTR), Order: uint16(r.Intn(65536)), Preference: uint16(r.Intn(65536)),
				Flags: txt(), Service: txt(), Regexp: txt(), Replacement: name()}
		case 25:
			certTypes := []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9, 253, 254, 255, uint16(r.Intn(65536))}
			return &dns.CERT{Hdr: hdr(dns.TypeCERT), Type: certTypes[r.Intn(len(certTypes))], KeyTag: uint16(r.Intn(65536)),
				Algorithm: uint8(r.Intn(256)), Certificate: base64.StdEncoding.EncodeToString(randBytes(r.Intn(40), ""))}
		case 26:
			// Coordinates near the 2^31 origin and the altitude's whole-metre
			// and negative cases, as well as arbitrary values.
			coord := func() uint32 {
				switch r.Intn(4) {
				case 0:
					return 1<<31 + uint32(r.Intn(5)) - 2
				case 1:
					return uint32(r.Intn(3)) * 0x7fffffff
				}
				return r.Uint32()
			}
			alt := r.Uint32()
			switch r.Intn(4) {
			case 0:
				alt = 10000000 + uint32(r.Intn(20001)) - 10000
			case 1:
				alt = uint32(r.Intn(2000)) * 100 * uint32(r.Intn(2)*10000+1)
			}
			return &dns.LOC{Hdr: hdr(dns.TypeLOC), Version: uint8(r.Intn(256)), Size: uint8(r.Intn(256)), HorizPre: uint8(r.Intn(256)),
				VertPre: uint8(r.Intn(256)), Latitude: coord(), Longitude: coord(), Altitude: alt}
		case 27:
			return &dns.SVCB{Hdr: hdr(dns.TypeSVCB), Priority: uint16(r.Intn(3)), Target: name(), Value: svcbParams(r, v6, randBytes)}
		case 28:
			return &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr(dns.TypeHTTPS), Priority: uint16(r.Intn(65536)), Target: name(), Value: svcbParams(r, v6, randBytes)}}
		case 29, 30:
			ds := dns.DS{Hdr: hdr(dns.TypeDS), KeyTag: uint16(r.Intn(65536)), Algorithm: uint8(r.Intn(256)),
				DigestType: uint8(r.Intn(256)), Digest: hex.EncodeToString(randBytes(r.Intn(49), ""))}
			if r.Intn(2) == 0 {
				return &ds
			}
			ds.Hdr.Rrtype = dns.TypeCDS
			return &dns.CDS{DS: ds}
		case 31, 32:
			key := dns.DNSKEY{Hdr: hdr(dns.TypeDNSKEY), Flags: []uint16{256, 257, uint16(r.Intn(65536))}[r.Intn(3)],
				Protocol: uint8(r.Intn(256)), Algorithm: uint8(r.Intn(256)), PublicKey: base64.StdEncoding.EncodeToString(randBytes(r.Intn(70), ""))}
			if r.Intn(2) == 0 {
				return &key
			}
			key.Hdr.Rrtype = dns.TypeCDNSKEY
			return &dns.CDNSKEY{DNSKEY: key}
		case 33, 34:
			// Times around the epoch, 2^31 and 2^32, leap days and arbitrary.
			when := func() uint32 {
				switch r.Intn(4) {
				case 0:
					return []uint32{0, 1, 951782399, 951782400, 1<<31 - 1, 1 << 31, 1<<32 - 1}[r.Intn(7)]
				case 1:
					return uint32(time.Now().Unix()) + uint32(r.Intn(1<<20))
				}
				return r.Uint32()
			}
			covered := []uint16{dns.TypeA, dns.TypeSOA, dns.TypeNSEC3, 0, 65535, uint16(r.Intn(65536))}[r.Intn(6)]
			return &dns.RRSIG{Hdr: hdr(dns.TypeRRSIG), TypeCovered: covered, Algorithm: uint8(r.Intn(256)), Labels: uint8(r.Intn(256)),
				OrigTtl: r.Uint32(), Expiration: when(), Inception: when(), KeyTag: uint16(r.Intn(65536)), SignerName: name(),
				Signature: base64.StdEncoding.EncodeToString(randBytes(r.Intn(70), ""))}
		case 35:
			return &dns.NSEC{Hdr: hdr(dns.TypeNSEC), NextDomain: name(), TypeBitMap: typeBitmap(r)}
		case 36, 37:
			salt := hex.EncodeToString(randBytes([]int{0, 0, 1, 4, 8, 255}[r.Intn(6)], ""))
			next := base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(randBytes([]int{0, 1, 20, 32, 255}[r.Intn(5)], ""))
			if r.Intn(2) == 0 {
				return &dns.NSEC3PARAM{Hdr: hdr(dns.TypeNSEC3PARAM), Hash: uint8(r.Intn(256)), Flags: uint8(r.Intn(256)),
					Iterations: uint16(r.Intn(65536)), SaltLength: uint8(len(salt) / 2), Salt: salt}
			}
			return &dns.NSEC3{Hdr: hdr(dns.TypeNSEC3), Hash: uint8(r.Intn(256)), Flags: uint8(r.Intn(256)), Iterations: uint16(r.Intn(65536)),
				SaltLength: uint8(len(salt) / 2), Salt: salt, HashLength: uint8(len(next) * 5 / 8), NextDomain: next, TypeBitMap: typeBitmap(r)}
		case 38:
			return &dns.KEY{DNSKEY: dns.DNSKEY{Hdr: hdr(dns.TypeKEY), Flags: uint16(r.Intn(65536)), Protocol: uint8(r.Intn(256)),
				Algorithm: uint8(r.Intn(256)), PublicKey: base64.StdEncoding.EncodeToString(randBytes(r.Intn(70), ""))}}
		case 39:
			// SIG(0) often has type covered 0, and times a few minutes apart.
			inc := r.Uint32()
			return &dns.SIG{RRSIG: dns.RRSIG{Hdr: hdr(dns.TypeSIG), TypeCovered: uint16(r.Intn(2) * r.Intn(65536)), Algorithm: uint8(r.Intn(256)),
				Labels: uint8(r.Intn(256)), OrigTtl: r.Uint32(), Expiration: inc + uint32(r.Intn(600)), Inception: inc,
				KeyTag: uint16(r.Intn(65536)), SignerName: name(), Signature: base64.StdEncoding.EncodeToString(randBytes(r.Intn(70), ""))}}
		case 40:
			ds := dns.DS{Hdr: hdr(dns.TypeDLV), KeyTag: uint16(r.Intn(65536)), Algorithm: uint8(r.Intn(256)),
				DigestType: uint8(r.Intn(256)), Digest: hex.EncodeToString(randBytes(r.Intn(49), ""))}
			if r.Intn(2) == 0 {
				return &dns.DLV{DS: ds}
			}
			return &dns.TA{Hdr: hdr(dns.TypeTA), KeyTag: ds.KeyTag, Algorithm: ds.Algorithm, DigestType: ds.DigestType, Digest: ds.Digest}
		case 41:
			return &dns.CSYNC{Hdr: hdr(dns.TypeCSYNC), Serial: r.Uint32(), Flags: uint16(r.Intn(65536)), TypeBitMap: typeBitmap(r)}
		case 42, 43:
			return &dns.ZONEMD{Hdr: hdr(dns.TypeZONEMD), Serial: r.Uint32(), Scheme: uint8(r.Intn(256)), Hash: uint8(r.Intn(256)),
				Digest: hex.EncodeToString(randBytes([]int{0, 1, 48, 64, 200}[r.Intn(5)], ""))}
		case 44, 45, 46, 47, 48, 49:
			return miscRR(r, hdr, name, txt, func(n int) []byte { return randBytes(n, "") }, false)
		case 50, 51, 52, 53:
			return specialRR(r, hdr, name, func(n int) []byte { return randBytes(n, "") }, false)
		default:
			return &dns.RFC3597{Hdr: hdr(uint16(65280 + r.Intn(250))), Rdata: hex.EncodeToString(randBytes(r.Intn(12), ""))}
		}
	}
	option := func() dns.EDNS0 {
		codes := []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 13, 65001}
		code := codes[r.Intn(len(codes))]
		var data []byte
		switch code {
		case 1:
			data = randBytes(18+r.Intn(3), "")
		case 2:
			data = randBytes(4*(1+r.Intn(2)), "")
		case 4:
			data = []byte("sip:+1é@example.org")[:r.Intn(20)]
		case 5, 6, 7:
			data = randBytes(r.Intn(6), "\x01\x02\x03\x04\x05\x06\x08\x0a\x0d\x0f\x10\xfc\xfd\xfe\x63")
		case 8:
			fam := r.Intn(3)
			n := []int{0, 4, 16}[fam]
			data = append([]byte{0, byte(fam), byte(r.Intn(n*8 + 1)), byte(r.Intn(n*8 + 1))}, randBytes(r.Intn(n+1), "")...)
			if fam == 2 && r.Intn(3) == 0 {
				data = append(data[:4], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 10, 0, 0, 1)
			}
		case 9:
			data = randBytes(4*r.Intn(2), "")
		case 11:
			data = randBytes(2*r.Intn(2), "")
		case 15:
			// Cutting é in half, or a stray 0xff, gives text that is not
			// UTF-8, which Blood prints as LOCAL OPT (see expectLocalText).
			data = append(randBytes(2, "\x00\x01\x02\x05\x0f\x18\x19\x30"), "bad sig é"[:r.Intn(11)]...)
			if r.Intn(8) == 0 {
				data = append(data, 0xff)
			}
		default:
			data = randBytes(r.Intn(12), "")
		}
		return &dns.EDNS0_LOCAL{Code: code, Data: data}
	}
	var out []presentFrame
	for len(out) < 400 {
		m := new(dns.Msg)
		m.Id = uint16(r.Intn(65536))
		m.Opcode = []int{0, 0, 1, 2, 3, 4, 5, 15}[r.Intn(8)]
		m.Response, m.Authoritative, m.Truncated = r.Intn(2) == 0, r.Intn(2) == 0, r.Intn(4) == 0
		m.RecursionDesired, m.RecursionAvailable, m.Zero = r.Intn(2) == 0, r.Intn(2) == 0, r.Intn(6) == 0
		m.AuthenticatedData, m.CheckingDisabled = r.Intn(4) == 0, r.Intn(4) == 0
		m.Rcode = r.Intn(16)
		for n := r.Intn(3); n > 0; n-- {
			m.Question = append(m.Question, dns.Question{Name: name(), Qtype: uint16(r.Intn(300)), Qclass: classes[r.Intn(len(classes))]})
		}
		for _, sec := range []*[]dns.RR{&m.Answer, &m.Ns, &m.Extra} {
			for n := r.Intn(5); n > 0; n-- {
				*sec = append(*sec, record())
			}
		}
		if m.Opcode == dns.OpcodeUpdate && r.Intn(2) == 0 {
			// RFC 2136 deletes: class ANY (an RRset, or all RRsets with
			// type ANY) or NONE, TTL 0, no RDATA.
			codes := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeMX, dns.TypeSOA, dns.TypeSRV, dns.TypeCAA, dns.TypeTXT, dns.TypeANY, dns.TypeANY}
			for n := 1 + r.Intn(3); n > 0; n-- {
				h := dns.RR_Header{Name: name(), Rrtype: codes[r.Intn(len(codes))], Class: []uint16{dns.ClassANY, dns.ClassNONE}[r.Intn(2)]}
				m.Ns = append(m.Ns, &dns.ANY{Hdr: h})
			}
		}
		if r.Intn(3) > 0 {
			opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: uint16(r.Intn(65536))}}
			opt.Hdr.Ttl = uint32(r.Intn(3))<<16 | uint32(r.Intn(2))<<15
			if r.Intn(4) == 0 {
				opt.Hdr.Ttl |= uint32(1 + r.Intn(0x7fff))
			}
			for n := r.Intn(4); n > 0; n-- {
				opt.Option = append(opt.Option, option())
			}
			at := r.Intn(len(m.Extra) + 1)
			m.Extra = append(m.Extra[:at], append([]dns.RR{opt}, m.Extra[at:]...)...)
			m.Rcode = []int{0, 3, 16, 23, 30, 4095}[r.Intn(6)]
		}
		m.Compress = r.Intn(2) == 0
		wire, err := m.Pack()
		if err != nil {
			continue
		}
		if r.Intn(8) == 0 {
			// miekg's Unpack ignores bytes after the last record.
			wire = append(wire, randBytes(1+r.Intn(5), "")...)
		}
		var options []dns.EDNS0
		if opt := m.IsEdns0(); opt != nil {
			options = opt.Option
		}
		out = append(out, presentFrame{wire, options})
	}
	return out
}

// unescapeString undoes miekg's unpackString escaping (\X and \DDD).
func unescapeString(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out = append(out, s[i])
			continue
		}
		if i+3 < len(s) && isDigits(s[i+1:i+4]) {
			n, _ := strconv.Atoi(s[i+1 : i+4])
			out = append(out, byte(n))
			i += 3
		} else {
			out = append(out, s[i+1])
			i++
		}
	}
	return out
}

func isDigits(s string) bool {
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// emptyForm lists the types Blood decodes as Data.Empty when RDLENGTH is 0.
var emptyForm = map[uint16]bool{
	dns.TypeA: true, dns.TypeAAAA: true, dns.TypeNS: true, dns.TypeCNAME: true, dns.TypePTR: true,
	dns.TypeDNAME: true, dns.TypeMX: true, dns.TypeSOA: true, dns.TypeSRV: true, dns.TypeCAA: true,
	dns.TypeANY: true, dns.TypeHINFO: true, dns.TypeRP: true, dns.TypeAFSDB: true, dns.TypeSSHFP: true,
	dns.TypeTLSA: true, dns.TypeSMIMEA: true, dns.TypeURI: true, dns.TypeNAPTR: true, dns.TypeCERT: true,
	dns.TypeLOC: true, dns.TypeSVCB: true, dns.TypeHTTPS: true, dns.TypeDS: true, dns.TypeCDS: true,
	dns.TypeDNSKEY: true, dns.TypeCDNSKEY: true, dns.TypeRRSIG: true, dns.TypeNSEC: true, dns.TypeNSEC3: true,
	dns.TypeNSEC3PARAM: true, dns.TypeKEY: true, dns.TypeSIG: true, dns.TypeDLV: true, dns.TypeTA: true,
	dns.TypeCSYNC: true, dns.TypeZONEMD: true, dns.TypeMB: true, dns.TypeMD: true, dns.TypeMF: true,
	dns.TypeMG: true, dns.TypeMR: true, dns.TypeMINFO: true, dns.TypeNSAPPTR: true, dns.TypeTALINK: true,
	dns.TypeKX: true, dns.TypePX: true, dns.TypeRT: true, dns.TypeLP: true, dns.TypeL32: true, dns.TypeL64: true,
	dns.TypeNID: true, dns.TypeEUI48: true, dns.TypeEUI64: true, dns.TypeUID: true, dns.TypeGID: true,
	dns.TypeX25: true, dns.TypeUINFO: true, dns.TypeGPOS: true, dns.TypeHIP: true, dns.TypeIPSECKEY: true,
	dns.TypeAMTRELAY: true, dns.TypeRKEY: true, dns.TypeTKEY: true, dns.TypeTSIG: true,
}

// expectRepack is the uncompressed wire Blood should repack m as: miekg's
// own Pack, except that a record that arrived with RDLENGTH 0 stays empty
// (miekg writes the zero values of the emptyForm types' fields instead), and
// CAA values and URI targets are written as received.
// It reports how many records arrived empty.
func expectRepack(m *dns.Msg, options []dns.EDNS0) ([]byte, int, error) {
	c := m.Copy()
	if opt := c.IsEdns0(); opt != nil {
		opt.Option = options
	}
	empty := 0
	for _, sec := range [][]dns.RR{c.Answer, c.Ns, c.Extra} {
		for i, rr := range sec {
			if h := rr.Header(); h.Rdlength == 0 && h.Rrtype != dns.TypeOPT {
				empty++
				if emptyForm[h.Rrtype] {
					sec[i] = &dns.ANY{Hdr: *h}
				}
			} else if caa, ok := rr.(*dns.CAA); ok {
				// miekg keeps the value raw on unpack but reads escapes in
				// it on pack; Blood writes the bytes as received.
				tag := unescapeString(caa.Tag)
				rdata := append([]byte{caa.Flag, byte(len(tag))}, tag...)
				sec[i] = &dns.RFC3597{Hdr: *h, Rdata: hex.EncodeToString(append(rdata, caa.Value...))}
			} else if uri, ok := rr.(*dns.URI); ok {
				rdata := []byte{byte(uri.Priority >> 8), byte(uri.Priority), byte(uri.Weight >> 8), byte(uri.Weight)}
				sec[i] = &dns.RFC3597{Hdr: *h, Rdata: hex.EncodeToString(append(rdata, uri.Target...))}
			}
		}
	}
	c.Compress = false
	wire, err := c.Pack()
	return wire, empty, err
}

// expectLocalText applies Blood's documented rule to an unpacked message:
// ESU and EDE options whose text is not UTF-8 print as LOCAL OPT (miekg
// prints the raw bytes). It reports whether any option was rewritten.
func expectLocalText(m *dns.Msg) bool {
	opt := m.IsEdns0()
	if opt == nil {
		return false
	}
	changed := false
	for i, o := range opt.Option {
		switch v := o.(type) {
		case *dns.EDNS0_ESU:
			if !utf8.ValidString(v.Uri) {
				opt.Option[i] = &dns.EDNS0_LOCAL{Code: v.Option(), Data: []byte(v.Uri)}
				changed = true
			}
		case *dns.EDNS0_EDE:
			if !utf8.ValidString(v.ExtraText) {
				data := append([]byte{byte(v.InfoCode >> 8), byte(v.InfoCode)}, v.ExtraText...)
				opt.Option[i] = &dns.EDNS0_LOCAL{Code: v.Option(), Data: data}
				changed = true
			}
		}
	}
	return changed
}

// nullText prints a NULL record whose data is not UTF-8 the way Blood does:
// miekg's comment line with the data in RFC 3597 form.
type nullText struct{ *dns.NULL }

func (n nullText) String() string {
	return ";" + n.Hdr.String() + fmt.Sprintf("\\# %d %x", len(n.Data), n.Data)
}

// expectNullText applies that rule to an unpacked message and reports how
// many records it rewrote.
func expectNullText(m *dns.Msg) int {
	n := 0
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for i, rr := range sec {
			if v, ok := rr.(*dns.NULL); ok && !utf8.ValidString(v.Data) {
				sec[i] = nullText{v}
				n++
			}
		}
	}
	return n
}

func TestPresentationFormat(t *testing.T) {
	frames := presentCorpus(rand.New(rand.NewSource(11)))
	var in bytes.Buffer
	for _, pf := range frames {
		in.Write([]byte{byte(len(pf.wire) >> 8), byte(len(pf.wire))})
		in.Write(pf.wire)
	}
	cmd := oracle(t, "present")
	cmd.Stdin = &in
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("present: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(frames) {
		t.Fatalf("want %d rows got %d; oracle output:\n%s", len(frames), len(rows), out)
	}
	compared, records, skipped, localText, emptyRecords, deletes, nullBinary := 0, 0, 0, 0, 0, 0, 0
	for i, pf := range frames {
		f := pf.wire
		var m dns.Msg
		if err := m.Unpack(f); err != nil {
			skipped++
			t.Errorf("frame %d: miekg refused %x: %v", i, f, err)
			continue
		}
		wantWire, n, err := expectRepack(&m, pf.options)
		if err != nil {
			t.Fatalf("frame %d: miekg repack: %v", i, err)
		}
		emptyRecords += n
		if m.Opcode == dns.OpcodeUpdate {
			for _, rr := range m.Ns {
				if h := rr.Header(); h.Rdlength == 0 && (h.Class == dns.ClassANY || h.Class == dns.ClassNONE) {
					deletes++
				}
			}
		}
		if expectLocalText(&m) {
			localText++
		}
		nullBinary += expectNullText(&m)
		if strings.HasPrefix(rows[i], "err") {
			t.Errorf("frame %d: Blood %s, miekg accepted %x", i, rows[i], f)
			continue
		}
		fields := strings.Split(rows[i], "\t")
		if got := fields[0]; got != hex.EncodeToString(wantWire) {
			t.Errorf("frame %d repack\n want %x\n  got %s", i, wantWire, got)
		}
		fields = fields[1:]
		want := []string{m.String()}
		for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
			for _, rr := range sec {
				want = append(want, rr.String())
			}
		}
		if len(fields) != len(want) {
			t.Errorf("frame %d: %d strings, want %d", i, len(fields), len(want))
			continue
		}
		for j, w := range want {
			got, _ := hex.DecodeString(fields[j])
			if string(got) != w {
				t.Errorf("frame %d string %d\n want %q\n  got %q", i, j, w, got)
			}
		}
		compared++
		records += len(want) - 1
	}
	t.Logf("%d frames: %d compared (%d records, %d with empty RDATA, %d UPDATE deletes), %d with non-UTF-8 ESU/EDE text, %d non-UTF-8 NULL, %d refused by miekg",
		len(frames), compared, records, emptyRecords, deletes, localText, nullBinary, skipped)
	if skipped != 0 || compared < 300 || localText == 0 || emptyRecords < 100 || deletes < 20 || nullBinary == 0 {
		t.Fatalf("corpus too weak: %d compared, %d empty RDATA, %d deletes, %d non-UTF-8 text, %d non-UTF-8 NULL, %d refused", compared, emptyRecords, deletes, localText, nullBinary, skipped)
	}
}

// svcbParams picks distinct SvcParam keys in random order, with values that
// miekg's unpack accepts: non-empty ALPN IDs and hint lists, and no
// IPv4-mapped IPv6 hints. ALPN IDs, the DoH path and local values carry the
// bytes miekg escapes: comma, backslash, quote, semicolon, space and
// nonprintables.
func svcbParams(r *rand.Rand, v6 func() net.IP, randBytes func(int, string) []byte) []dns.SVCBKeyValue {
	special := "ab,\\\"; \x00\x7f\xff0"
	var out []dns.SVCBKeyValue
	used := map[uint16]bool{}
	for n := r.Intn(6); n > 0; n-- {
		k := uint16(r.Intn(9))
		if k == 8 {
			k = uint16(8 + r.Intn(65527))
		}
		if used[k] {
			continue
		}
		used[k] = true
		switch k {
		case 0:
			var codes []dns.SVCBKey
			for m := r.Intn(4); m > 0; m-- {
				// 65535 prints as "", and miekg packs and unpacks it here.
				codes = append(codes, []dns.SVCBKey{dns.SVCBKey(r.Intn(12)), 65535}[r.Intn(2)])
			}
			out = append(out, &dns.SVCBMandatory{Code: codes})
		case 1:
			var ids []string
			for m := r.Intn(4); m > 0; m-- {
				ids = append(ids, string(randBytes(1+r.Intn(8), special)))
			}
			out = append(out, &dns.SVCBAlpn{Alpn: ids})
		case 2:
			out = append(out, &dns.SVCBNoDefaultAlpn{})
		case 3:
			out = append(out, &dns.SVCBPort{Port: uint16(r.Intn(65536))})
		case 4:
			var hints []net.IP
			for m := 1 + r.Intn(3); m > 0; m-- {
				hints = append(hints, net.IP(randBytes(4, "")))
			}
			out = append(out, &dns.SVCBIPv4Hint{Hint: hints})
		case 5:
			out = append(out, &dns.SVCBECHConfig{ECH: randBytes(r.Intn(20), "")})
		case 6:
			var hints []net.IP
			for len(hints) < 1+r.Intn(3) {
				if ip := v6(); ip.To4() == nil {
					hints = append(hints, ip)
				}
			}
			out = append(out, &dns.SVCBIPv6Hint{Hint: hints})
		case 7:
			out = append(out, &dns.SVCBDoHPath{Template: string(randBytes(r.Intn(16), special+"/{?}"))})
		default:
			out = append(out, &dns.SVCBLocal{KeyCode: dns.SVCBKey(k), Data: randBytes(r.Intn(12), special)})
		}
	}
	return out
}

// TestSVCBRejectionParity feeds raw SVCB and HTTPS RDATA (packed through
// dns.RFC3597, so miekg does not validate it) to both sides: Blood must
// reject exactly the frames miekg's Unpack rejects, and print and repack
// the rest as miekg does. The RDATA is priority 1 or 0, target "." and
// these pairs, mostly the cases in wire_tests.blood. RDATA cut off before the
// pairs is left out: miekg accepts it, Blood does not (see README).
func TestSVCBRejectionParity(t *testing.T) {
	pairs := []string{
		// Rejected by miekg.
		"00030002000100010000",     // keys out of order
		"00030002000100030002000a", // key repeated
		"ffff0000",                 // reserved key
		"0001000268320000ffff0000", // reserved key after a lower one
		"000000030001ff",           // odd mandatory length
		"0002000100",               // no-default-alpn with a value
		"000300010a",               // port of 1 octet
		"0003000300000a",           // port of 3 octets
		"00040000",                 // empty ipv4hint
		"00040005c000020101",       // ipv4hint of 5 octets
		"00060000",                 // empty ipv6hint
		"0006001000000000000000000000ffffc0000201",   // IPv4-mapped hint
		"0006001100000000000000000000000000000001ff", // ipv6hint of 17 octets
		"00010003036832", // alpn id overflows its value
		"000100",         // pair header cut off
		"0001000568",     // pair value overflows the RDATA
		// Accepted by miekg, though RFC 9460 calls some of them malformed.
		"",
		"0000000000010003000000",         // empty mandatory, empty alpn ids
		"000000060005ffff00050005000000", // mandatory unsorted, repeated, 65535, absent keys
		"000100000002000000050000",       // empty alpn, no-default-alpn, empty ech
		"0007000300ff2f",                 // dohpath not UTF-8, no {?dns}
		"0008000000090001ff",             // local keys, empty and binary
		"0003000201bb0004000cc0000201c0000202c0000203",
		"0006002020010db800000000000000000000000100000000000000000000000000000001",
	}
	var frames [][]byte
	for i, p := range pairs {
		// Priority 0 (AliasMode) with params is accepted too.
		for j, rt := range []uint16{dns.TypeSVCB, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeHTTPS} {
			rdata, err := hex.DecodeString([]string{"0001", "0000"}[j/2] + "00" + p)
			if err != nil {
				t.Fatalf("pairs %d: %v", i, err)
			}
			m := new(dns.Msg)
			m.Answer = []dns.RR{&dns.RFC3597{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: rt, Class: dns.ClassINET, Ttl: 300},
				Rdata: hex.EncodeToString(rdata)}}
			wire, err := m.Pack()
			if err != nil {
				t.Fatalf("pairs %d: %v", i, err)
			}
			frames = append(frames, wire)
		}
	}
	var in bytes.Buffer
	for _, f := range frames {
		in.Write([]byte{byte(len(f) >> 8), byte(len(f))})
		in.Write(f)
	}
	cmd := oracle(t, "present")
	cmd.Stdin = &in
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("present: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(frames) {
		t.Fatalf("want %d rows got %d; oracle output:\n%s", len(frames), len(rows), out)
	}
	rejected, accepted := 0, 0
	for i, f := range frames {
		var m dns.Msg
		miekgErr := m.Unpack(f)
		bloodErr := strings.HasPrefix(rows[i], "err")
		if (miekgErr != nil) != bloodErr {
			t.Errorf("pairs %q: miekg %v, Blood %q", pairs[i/4], miekgErr, rows[i])
			continue
		}
		if bloodErr {
			rejected++
			continue
		}
		accepted++
		fields := strings.Split(rows[i], "\t")
		// Empty ALPN IDs unpack but do not pack, on both sides.
		if want, err := m.Pack(); err != nil {
			if !strings.HasPrefix(fields[0], "packerr") {
				t.Errorf("pairs %q: miekg repack: %v, Blood %s", pairs[i/4], err, fields[0])
			}
		} else if fields[0] != hex.EncodeToString(want) {
			t.Errorf("pairs %q repack\n want %x\n  got %s", pairs[i/4], want, fields[0])
		}
		if got, _ := hex.DecodeString(fields[2]); string(got) != m.Answer[0].String() {
			t.Errorf("pairs %q\n want %q\n  got %q", pairs[i/4], m.Answer[0].String(), got)
		}
	}
	t.Logf("%d frames: %d rejected by both, %d accepted by both", len(frames), rejected, accepted)
}

// miscRR returns one of the remaining simple types miekg defines (see
// misc.blood). With lenExact set it avoids what miekg's Len overcounts:
// a DHCID digest that is not a multiple of 3 octets. Callers with lenExact
// pass escape-free str.
func miscRR(r *rand.Rand, hdr func(uint16) dns.RR_Header, name func() string, str func() string, blob func(int) []byte, lenExact bool) dns.RR {
	pref := func() uint16 { return []uint16{0, 1, 10, 65535, uint16(r.Intn(65536))}[r.Intn(5)] }
	switch r.Intn(27) {
	case 0:
		return &dns.MB{Hdr: hdr(dns.TypeMB), Mb: name()}
	case 1:
		return &dns.MD{Hdr: hdr(dns.TypeMD), Md: name()}
	case 2:
		return &dns.MF{Hdr: hdr(dns.TypeMF), Mf: name()}
	case 3:
		return &dns.MG{Hdr: hdr(dns.TypeMG), Mg: name()}
	case 4:
		return &dns.MR{Hdr: hdr(dns.TypeMR), Mr: name()}
	case 5:
		return &dns.MINFO{Hdr: hdr(dns.TypeMINFO), Rmail: name(), Email: name()}
	case 6:
		return &dns.NSAPPTR{Hdr: hdr(dns.TypeNSAPPTR), Ptr: name()}
	case 7:
		return &dns.TALINK{Hdr: hdr(dns.TypeTALINK), PreviousName: name(), NextName: name()}
	case 8:
		return &dns.KX{Hdr: hdr(dns.TypeKX), Preference: pref(), Exchanger: name()}
	case 9:
		return &dns.PX{Hdr: hdr(dns.TypePX), Preference: pref(), Map822: name(), Mapx400: name()}
	case 10:
		return &dns.RT{Hdr: hdr(dns.TypeRT), Preference: pref(), Host: name()}
	case 11:
		return &dns.LP{Hdr: hdr(dns.TypeLP), Preference: pref(), Fqdn: name()}
	case 12:
		return &dns.L32{Hdr: hdr(dns.TypeL32), Preference: pref(), Locator32: net.IP(blob(4))}
	case 13:
		return &dns.L64{Hdr: hdr(dns.TypeL64), Preference: pref(), Locator64: r.Uint64()}
	case 14:
		return &dns.NID{Hdr: hdr(dns.TypeNID), Preference: pref(), NodeID: r.Uint64()}
	case 15:
		return &dns.EUI48{Hdr: hdr(dns.TypeEUI48), Address: r.Uint64() >> 16}
	case 16:
		return &dns.EUI64{Hdr: hdr(dns.TypeEUI64), Address: r.Uint64()}
	case 17:
		return &dns.UID{Hdr: hdr(dns.TypeUID), Uid: r.Uint32()}
	case 18:
		return &dns.GID{Hdr: hdr(dns.TypeGID), Gid: r.Uint32()}
	case 19:
		return &dns.X25{Hdr: hdr(dns.TypeX25), PSDNAddress: str()}
	case 20:
		return &dns.UINFO{Hdr: hdr(dns.TypeUINFO), Uinfo: str()}
	case 21:
		return &dns.GPOS{Hdr: hdr(dns.TypeGPOS), Longitude: str(), Latitude: str(), Altitude: str()}
	case 22:
		return &dns.AVC{Hdr: hdr(dns.TypeAVC), Txt: []string{str(), str()}[:1+r.Intn(2)]}
	case 23:
		return &dns.NINFO{Hdr: hdr(dns.TypeNINFO), ZSData: []string{str()}}
	case 24:
		return &dns.EID{Hdr: hdr(dns.TypeEID), Endpoint: hex.EncodeToString(blob(r.Intn(20)))}
	case 25:
		return &dns.NIMLOC{Hdr: hdr(dns.TypeNIMLOC), Locator: hex.EncodeToString(blob(r.Intn(20)))}
	}
	n := r.Intn(40)
	if lenExact {
		n -= n % 3
	}
	return &dns.DHCID{Hdr: hdr(dns.TypeDHCID), Digest: base64.StdEncoding.EncodeToString(blob(n))}
}

// specialRR returns an APL, HIP, IPSECKEY, AMTRELAY, RKEY, TKEY or TSIG
// (see special.blood). With lenExact set it avoids what miekg's Len
// overcounts: base64 fields that are not a multiple of 3 octets, APL
// addresses whose masked octets end in zero, and gateway hosts that are
// not a plain name.
func specialRR(r *rand.Rand, hdr func(uint16) dns.RR_Header, name func() string, blob func(int) []byte, lenExact bool) dns.RR {
	b64 := func() string {
		n := r.Intn(40)
		if lenExact {
			n -= n % 3
		}
		return base64.StdEncoding.EncodeToString(blob(n))
	}
	v6 := func() net.IP {
		if r.Intn(4) == 0 {
			return append(net.IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255}, blob(4)...)
		}
		return net.IP(blob(16))
	}
	host := name
	if lenExact {
		host = func() string { return "gw.example.org." }
	}
	gateway := func(t uint8) (net.IP, string) {
		switch t {
		case 1:
			return net.IP(blob(4)), ""
		case 2:
			return v6(), ""
		case 3:
			return nil, host()
		}
		return nil, ""
	}
	u8 := func() uint8 { return uint8(r.Intn(256)) }
	u16 := func() uint16 { return uint16(r.Intn(65536)) }
	switch r.Intn(7) {
	case 0:
		var ps []dns.APLPrefix
		for n := r.Intn(4); n > 0; n-- {
			ip := net.IP(blob(4))
			if r.Intn(2) == 0 {
				ip = v6()
			}
			bits := r.Intn(8*len(ip) + 1)
			if lenExact {
				bits -= bits % 8
				for i := range ip {
					ip[i] |= 1
				}
			}
			ps = append(ps, dns.APLPrefix{Negation: r.Intn(2) == 0, Network: net.IPNet{IP: ip, Mask: net.CIDRMask(bits, 8*len(ip))}})
		}
		return &dns.APL{Hdr: hdr(dns.TypeAPL), Prefixes: ps}
	case 1:
		hit := blob(r.Intn(20))
		key := b64()
		k, _ := base64.StdEncoding.DecodeString(key)
		var servers []string
		for n := r.Intn(3); n > 0; n-- {
			servers = append(servers, name())
		}
		return &dns.HIP{Hdr: hdr(dns.TypeHIP), HitLength: uint8(len(hit)), PublicKeyAlgorithm: u8(), PublicKeyLength: uint16(len(k)),
			Hit: hex.EncodeToString(hit), PublicKey: key, RendezvousServers: servers}
	case 2:
		t := []uint8{0, 1, 2, 3, uint8(4 + r.Intn(252))}[r.Intn(5)]
		addr, h := gateway(t)
		return &dns.IPSECKEY{Hdr: hdr(dns.TypeIPSECKEY), Precedence: u8(), GatewayType: t, Algorithm: u8(), GatewayAddr: addr, GatewayHost: h, PublicKey: b64()}
	case 3:
		t := []uint8{0, 1, 2, 3, uint8(4 + r.Intn(124))}[r.Intn(5)]
		addr, h := gateway(t)
		if (t == 0 || t > 3) && r.Intn(3) == 0 {
			t |= 0x80 // miekg reads no gateway with the D bit set
		}
		return &dns.AMTRELAY{Hdr: hdr(dns.TypeAMTRELAY), Precedence: u8(), GatewayType: t, GatewayAddr: addr, GatewayHost: h}
	case 4:
		return &dns.RKEY{Hdr: hdr(dns.TypeRKEY), Flags: u16(), Protocol: u8(), Algorithm: u8(), PublicKey: b64()}
	case 5:
		key, other := blob(r.Intn(20)), blob([]int{0, 6}[r.Intn(2)])
		return &dns.TKEY{Hdr: hdr(dns.TypeTKEY), Algorithm: name(), Inception: r.Uint32(), Expiration: r.Uint32(), Mode: u16(), Error: u16(),
			KeySize: uint16(len(key)), Key: hex.EncodeToString(key), OtherLen: uint16(len(other)), OtherData: hex.EncodeToString(other)}
	}
	mac, other := blob([]int{0, 16, 32, 64}[r.Intn(4)]), blob([]int{0, 6}[r.Intn(2)])
	return &dns.TSIG{Hdr: hdr(dns.TypeTSIG), Algorithm: name(), TimeSigned: r.Uint64() >> 16, Fudge: u16(), MACSize: uint16(len(mac)),
		MAC: hex.EncodeToString(mac), OrigId: u16(), Error: u16(), OtherLen: uint16(len(other)), OtherData: hex.EncodeToString(other)}
}

// typeBitmap is a sorted, duplicate-free type list as miekg's packDataNsec
// needs: window 0 types, window boundaries, the top of the range and
// arbitrary codes, empty a fifth of the time.
func typeBitmap(r *rand.Rand) []uint16 {
	if r.Intn(5) == 0 {
		return nil
	}
	seen := map[uint16]bool{}
	var out []uint16
	for n := 1 + r.Intn(10); n > 0; n-- {
		t := []uint16{uint16(r.Intn(64)), uint16(r.Intn(300)), 255, 256, 511, 65535, uint16(r.Intn(65536))}[r.Intn(7)]
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// TestDNSSECRejectionParity feeds raw DNSSEC RDATA (packed through
// dns.RFC3597) to both sides: Blood must reject what miekg's Unpack
// rejects, and print and repack the rest as miekg does, except for RDATA
// cut off between fields, which miekg accepts and Blood rejects (see
// README). The cases follow wire_tests.blood.
func TestDNSSECRejectionParity(t *testing.T) {
	type rcase struct {
		rt     uint16
		rdata  string
		cutOff bool
	}
	bitmaps := []string{
		"01014000014000", "0001400001c0", "0000", "0021" + strings.Repeat("ab", 33), "000240", "00", // refused
		"", "0001400101c0", "ff20" + strings.Repeat("ab", 32), "000100010140", // accepted
	}
	cases := []rcase{
		{dns.TypeDS, "00", false}, {dns.TypeDS, "0001", true}, {dns.TypeDS, "000108", true}, {dns.TypeDS, "00010802", false},
		{dns.TypeCDS, "000108", true}, {dns.TypeDNSKEY, "0101", true}, {dns.TypeDNSKEY, "010103", true},
		{dns.TypeDNSKEY, "0101030d", false}, {dns.TypeCDNSKEY, "0101030dff", false},
		{dns.TypeRRSIG, "0001", true}, {dns.TypeRRSIG, "00010d", true}, {dns.TypeRRSIG, "00010d02", true},
		{dns.TypeRRSIG, "00010d020000012c", true}, {dns.TypeRRSIG, "00010d020000012c00000009", true},
		{dns.TypeRRSIG, "00010d020000012c0000000900000001", true}, {dns.TypeRRSIG, "00010d020000012c00000009000000010007", true},
		{dns.TypeRRSIG, "00010d020000012c0000000900000001000700", false}, {dns.TypeRRSIG, "00010d020000012c000000090000000100070001", false},
		{dns.TypeRRSIG, "00010d020000012c00000009000000010007c000", false},
		{dns.TypeNSEC3, "01", true}, {dns.TypeNSEC3, "0100", true}, {dns.TypeNSEC3, "0100000a", true},
		{dns.TypeNSEC3, "0100000a00", true}, {dns.TypeNSEC3, "0100000a02", true}, {dns.TypeNSEC3, "0100000a0005", true},
		{dns.TypeNSEC3, "0100000a02aa", false}, {dns.TypeNSEC3, "0100000a02aabb", false}, {dns.TypeNSEC3, "0100000a000001", false},
		{dns.TypeNSEC3PARAM, "01", true}, {dns.TypeNSEC3PARAM, "0100", true}, {dns.TypeNSEC3PARAM, "0100000a", true},
		{dns.TypeNSEC3PARAM, "0100000a04", true}, {dns.TypeNSEC3PARAM, "0100000a02aa", false},
		{dns.TypeNSEC3PARAM, "0100000a00", false}, {dns.TypeNSEC3PARAM, "0100000a01aabb", false},
		{dns.TypeNSEC, "", false}, {dns.TypeNSEC, "01", false},
		{dns.TypeKEY, "0200", true}, {dns.TypeKEY, "020003", true}, {dns.TypeKEY, "0200030f", false},
		{dns.TypeSIG, "0000", true}, {dns.TypeSIG, "00000f000000000000000001000000011092", true},
		{dns.TypeSIG, "00000f00000000000000000100000001109200", false}, {dns.TypeDLV, "0001", true},
		{dns.TypeDLV, "000108", true}, {dns.TypeTA, "000108", true}, {dns.TypeTA, "00010802ab", false},
		{dns.TypeCSYNC, "00", false}, {dns.TypeCSYNC, "00000001", true}, {dns.TypeCSYNC, "0000000100", false},
		{dns.TypeZONEMD, "000000", false}, {dns.TypeZONEMD, "00000001", true}, {dns.TypeZONEMD, "0000000101", true},
		{dns.TypeZONEMD, "000000010101", false}, {dns.TypeZONEMD, "000000010101abcd", false},
		{dns.TypeKEY, "02", false}, {dns.TypeDLV, "00", false}, {dns.TypeTA, "00", false},
		// The other typed RRs (misc.blood).
		{dns.TypeMB, "01", false}, {dns.TypeMB, "00", false}, {dns.TypeMB, "0000", false},
		{dns.TypeMINFO, "00", true}, {dns.TypeMINFO, "0000", false}, {dns.TypeTALINK, "00", true},
		{dns.TypeKX, "00", false}, {dns.TypeKX, "000a", true}, {dns.TypeKX, "000a00", false},
		{dns.TypePX, "000a", true}, {dns.TypePX, "000a00", true}, {dns.TypePX, "000a0000", false},
		{dns.TypeRT, "0001", true}, {dns.TypeLP, "0002", true}, {dns.TypeLP, "000200", false},
		{dns.TypeL32, "0003", true}, {dns.TypeL32, "00030a", false}, {dns.TypeL32, "00030a010203", false},
		{dns.TypeL64, "0004", true}, {dns.TypeL64, "000420010db8", false}, {dns.TypeL64, "000420010db81140abcd", false},
		{dns.TypeNID, "0005", true}, {dns.TypeNID, "00050014", false}, {dns.TypeNID, "000500144fffff20ee6400", false},
		{dns.TypeEUI48, "00005e00", false}, {dns.TypeEUI48, "00005e0053ab", false}, {dns.TypeEUI48, "00005e0053ab00", false},
		{dns.TypeEUI64, "00005e0053ab", false}, {dns.TypeEUI64, "00005eef10000042", false},
		{dns.TypeUID, "01", false}, {dns.TypeGID, "00000001", false}, {dns.TypeGID, "0000000100", false},
		{dns.TypeX25, "05", false}, {dns.TypeX25, "0531", false}, {dns.TypeX25, "00", false}, {dns.TypeX25, "0131", false},
		{dns.TypeX25, "013100", false}, {dns.TypeUINFO, "02ff22", false}, {dns.TypeUINFO, "0300", false},
		{dns.TypeGPOS, "00", true}, {dns.TypeGPOS, "0000", true}, {dns.TypeGPOS, "000000", false},
		{dns.TypeGPOS, "01310132", true}, {dns.TypeGPOS, "0131013201", false},
		{dns.TypeAVC, "", false}, {dns.TypeAVC, "02", false}, {dns.TypeAVC, "0161", false}, {dns.TypeAVC, "016100", false},
		{dns.TypeNINFO, "05", false}, {dns.TypeEID, "ab", false}, {dns.TypeNIMLOC, "00ff", false}, {dns.TypeDHCID, "000201", false},
		// APL, HIP, IPSECKEY, AMTRELAY, RKEY, TKEY and TSIG (special.blood).
		{dns.TypeAPL, "", false}, {dns.TypeAPL, "00011803c00002", false}, {dns.TypeAPL, "00011003c00002", false},
		{dns.TypeAPL, "00011883c00002", false}, {dns.TypeAPL, "000108030a0b0c", false}, {dns.TypeAPL, "00011403c0ff2f", false}, {dns.TypeAPL, "00021503200100ff", false}, {dns.TypeAPL, "00010000", false},
		{dns.TypeAPL, "0002801000000000000000000000ffffc0000201", false}, {dns.TypeAPL, "000220040db8ab00", false},
		{dns.TypeAPL, "0002200420010db800011803c00002", false}, {dns.TypeAPL, "000118", false}, {dns.TypeAPL, "00011802c0", false},
		{dns.TypeAPL, "00030000", false}, {dns.TypeAPL, "00012100", false}, {dns.TypeAPL, "00028100", false},
		{dns.TypeAPL, "000120050102030405", false}, {dns.TypeAPL, "00011803c00000", false}, {dns.TypeAPL, "0002000100", false},
		{dns.TypeHIP, "01", true}, {dns.TypeHIP, "0102", true}, {dns.TypeHIP, "01020000", true}, {dns.TypeHIP, "00020001", true},
		{dns.TypeHIP, "00020000", false}, {dns.TypeHIP, "01020000aa", false}, {dns.TypeHIP, "01020001aabb00", false},
		{dns.TypeHIP, "01020000aa0377777700", false}, {dns.TypeHIP, "01020001aa", false}, {dns.TypeHIP, "000200", false},
		{dns.TypeIPSECKEY, "01", true}, {dns.TypeIPSECKEY, "0101", true}, {dns.TypeIPSECKEY, "010102", true},
		{dns.TypeIPSECKEY, "010302", true}, {dns.TypeIPSECKEY, "010002", false}, {dns.TypeIPSECKEY, "010402abcd", false},
		{dns.TypeIPSECKEY, "0101020a000001", false}, {dns.TypeIPSECKEY, "0101020a0000", false}, {dns.TypeIPSECKEY, "0103020000", false},
		{dns.TypeIPSECKEY, "01020200000000000000000000ffffc0000201", false}, {dns.TypeIPSECKEY, "010202200100", false},
		{dns.TypeIPSECKEY, "0103020377777700ff", false}, {dns.TypeIPSECKEY, "010302c00c", false},
		{dns.TypeAMTRELAY, "01", true}, {dns.TypeAMTRELAY, "0102", true}, {dns.TypeAMTRELAY, "0181", true}, {dns.TypeAMTRELAY, "0183", true},
		{dns.TypeAMTRELAY, "0100", false}, {dns.TypeAMTRELAY, "0180", false}, {dns.TypeAMTRELAY, "0184", false}, {dns.TypeAMTRELAY, "01ff", false},
		{dns.TypeAMTRELAY, "0101c0000201", false}, {dns.TypeAMTRELAY, "010300", false}, {dns.TypeAMTRELAY, "01030000", false},
		{dns.TypeAMTRELAY, "0181c0000201", false}, {dns.TypeAMTRELAY, "018300", false}, {dns.TypeAMTRELAY, "01022001", false},
		{dns.TypeAMTRELAY, "010000", false}, {dns.TypeAMTRELAY, "0184ab", false},
		{dns.TypeRKEY, "0100", true}, {dns.TypeRKEY, "010003", true}, {dns.TypeRKEY, "01000308aabb", false}, {dns.TypeRKEY, "01", false},
		{dns.TypeTKEY, "00", true}, {dns.TypeTKEY, "0000000001", true}, {dns.TypeTKEY, "000000000100000002", true},
		{dns.TypeTKEY, "0000000001000000020003", true}, {dns.TypeTKEY, "00000000010000000200030000", true},
		{dns.TypeTKEY, "000000000100000002000300000000", true}, {dns.TypeTKEY, "000000000100000002000300000001", true},
		{dns.TypeTKEY, "0000000001000000020003000000000001", true}, {dns.TypeTKEY, "000000000100000002000300000001aa", false},
		{dns.TypeTKEY, "000000000100000002000300000001aa0000", false}, {dns.TypeTKEY, "000000000100000002000300120001aa0001bb", false},
		{dns.TypeTKEY, "0000000001000000020003000000000000", false}, {dns.TypeTKEY, "00000000010000000200030000000000000a", false},
		{dns.TypeTKEY, "000000", false},
		{dns.TypeTSIG, "00", true}, {dns.TypeTSIG, "00000000000001", true}, {dns.TypeTSIG, "00000000000001012c", true},
		{dns.TypeTSIG, "00000000000001012c0000", true}, {dns.TypeTSIG, "00000000000001012c00000007", true},
		{dns.TypeTSIG, "00000000000001012c000000070000", true}, {dns.TypeTSIG, "00000000000001012c0000000700000001", true},
		{dns.TypeTSIG, "00000000000001012c0001aa", false}, {dns.TypeTSIG, "00000000000001012c0000000700000002bb", false},
		{dns.TypeTSIG, "00000000000001012c0001aa000700000000", false}, {dns.TypeTSIG, "00ffffffffffff00000000000000000000", false},
		{dns.TypeTSIG, "0b686d61632d73686132353600006553f100012c0002abcd123400120006000000000000", false},
		{dns.TypeTSIG, "00000000000001012c000000070000000000", false}, {dns.TypeTSIG, "000000", false},
	}
	for _, b := range bitmaps {
		cases = append(cases, rcase{dns.TypeNSEC, "00" + b, false}, rcase{dns.TypeNSEC3, "010000000000" + b, false},
			rcase{dns.TypeNSEC3, "0100000a02aabb02cafe" + b, false}, rcase{dns.TypeCSYNC, "000000010003" + b, false})
	}
	var frames [][]byte
	for i, c := range cases {
		m := new(dns.Msg)
		m.Answer = []dns.RR{&dns.RFC3597{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: c.rt, Class: dns.ClassINET, Ttl: 300}, Rdata: c.rdata}}
		wire, err := m.Pack()
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		frames = append(frames, wire)
	}
	var in bytes.Buffer
	for _, f := range frames {
		in.Write([]byte{byte(len(f) >> 8), byte(len(f))})
		in.Write(f)
	}
	cmd := oracle(t, "present")
	cmd.Stdin = &in
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("present: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(frames) {
		t.Fatalf("want %d rows got %d; oracle output:\n%s", len(frames), len(rows), out)
	}
	rejected, accepted, cut := 0, 0, 0
	for i, f := range frames {
		c := cases[i]
		var m dns.Msg
		miekgErr := m.Unpack(f)
		bloodErr := strings.HasPrefix(rows[i], "err")
		if c.cutOff {
			if miekgErr != nil || !bloodErr {
				t.Errorf("type %d %q: cut off, want miekg to accept (%v) and Blood to reject (%q)", c.rt, c.rdata, miekgErr, rows[i])
			}
			cut++
			continue
		}
		if (miekgErr != nil) != bloodErr {
			t.Errorf("type %d %q: miekg %v, Blood %q", c.rt, c.rdata, miekgErr, rows[i])
			continue
		}
		if bloodErr {
			rejected++
			continue
		}
		accepted++
		fields := strings.Split(rows[i], "\t")
		if want, err := m.Pack(); err != nil {
			t.Errorf("type %d %q: miekg repack: %v", c.rt, c.rdata, err)
		} else if fields[0] != hex.EncodeToString(want) {
			t.Errorf("type %d %q repack\n want %x\n  got %s", c.rt, c.rdata, want, fields[0])
		}
		if got, _ := hex.DecodeString(fields[2]); string(got) != m.Answer[0].String() {
			t.Errorf("type %d %q\n want %q\n  got %q", c.rt, c.rdata, m.Answer[0].String(), got)
		}
	}
	t.Logf("%d frames: %d rejected by both, %d accepted by both, %d cut off", len(frames), rejected, accepted, cut)
}

// optionCase is one hand-built typed option: the oracle's input line and
// the miekg option built from the same fields.
type optionCase struct {
	line string
	opt  dns.EDNS0
}

// optionCases covers every typed option, with the subnet edge cases (each
// family, netmask bounds, unmasked bits, IPv4 in family 2, IPv6 in family
// 1) and Local options under both unknown and typed codes.
func optionCases(r *rand.Rand) []optionCase {
	rb := func(n int) []byte {
		b := make([]byte, n)
		r.Read(b)
		return b
	}
	texts := []string{"", "x", "sip:+1@example.org", "bad sig é", "π\t;\"()"}
	var out []optionCase
	add := func(line string, opt dns.EDNS0) { out = append(out, optionCase{line, opt}) }
	for i := 0; i < 40; i++ {
		l := &dns.EDNS0_LLQ{Version: uint16(r.Intn(65536)), Opcode: uint16(r.Intn(65536)), Error: uint16(r.Intn(65536)), Id: r.Uint64(), LeaseLife: r.Uint32()}
		add(fmt.Sprintf("llq\t%d\t%d\t%d\t%d\t%d", l.Version, l.Opcode, l.Error, l.Id, l.LeaseLife), l)
		u := &dns.EDNS0_UL{Lease: r.Uint32()}
		if r.Intn(2) == 0 {
			u.KeyLease = r.Uint32()
		}
		add(fmt.Sprintf("ul\t%d\t%d", u.Lease, u.KeyLease), u)
		b := rb(r.Intn(12))
		add("nsid\t"+hex.EncodeToString(b), &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: hex.EncodeToString(b)})
		s := texts[r.Intn(len(texts))]
		add("esu\t"+hex.EncodeToString([]byte(s)), &dns.EDNS0_ESU{Code: dns.EDNS0ESU, Uri: s})
		algs := []byte{1, 2, 3, 5, 8, 13, 15, 16, 200, 252}
		a := make([]byte, r.Intn(5))
		for j := range a {
			a[j] = algs[r.Intn(len(algs))]
		}
		ah := hex.EncodeToString(a)
		add("dau\t"+ah, &dns.EDNS0_DAU{Code: dns.EDNS0DAU, AlgCode: a})
		add("dhu\t"+ah, &dns.EDNS0_DHU{Code: dns.EDNS0DHU, AlgCode: a})
		add("n3u\t"+ah, &dns.EDNS0_N3U{Code: dns.EDNS0N3U, AlgCode: a})
		if r.Intn(3) == 0 {
			add("expire\t-", &dns.EDNS0_EXPIRE{Code: dns.EDNS0EXPIRE, Empty: true})
		} else {
			e := r.Uint32()
			add(fmt.Sprintf("expire\t%d", e), &dns.EDNS0_EXPIRE{Code: dns.EDNS0EXPIRE, Expire: e})
		}
		c := rb([]int{8, 16, 24, 40, 3}[r.Intn(5)])
		add("cookie\t"+hex.EncodeToString(c), &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex.EncodeToString(c)})
		k := uint16([]int{0, 1, 50, 655, 656, 65535}[r.Intn(6)])
		add(fmt.Sprintf("keepalive\t%d", k), &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE, Timeout: k})
		p := make([]byte, r.Intn(10))
		if r.Intn(2) == 0 {
			p = rb(len(p))
		}
		add("padding\t"+hex.EncodeToString(p), &dns.EDNS0_PADDING{Padding: p})
		info := uint16([]int{0, 6, 18, 24, 25, 300}[r.Intn(6)])
		s = texts[r.Intn(len(texts))]
		add(fmt.Sprintf("ede\t%d\t%s", info, hex.EncodeToString([]byte(s))), &dns.EDNS0_EDE{InfoCode: info, ExtraText: s})
		code := uint16([]int{13, 14, 16, 65001, 65534, 65535, 2, 3, 8, 9, 10, 11, 15}[r.Intn(13)])
		d := rb(r.Intn(10))
		add(fmt.Sprintf("local\t%d\t%s", code, hex.EncodeToString(d)), &dns.EDNS0_LOCAL{Code: code, Data: d})
	}
	for i := 0; i < 200; i++ {
		family := uint16([]int{0, 1, 1, 2, 2, 3}[r.Intn(6)])
		e := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family}
		var blood []byte
		switch r.Intn(3) {
		case 0:
			blood = rb(4)
			e.Address = net.IP(blood).To16()
		case 1:
			blood = append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255}, rb(4)...)
			e.Address = net.IP(blood)
		default:
			blood = rb(16)
			e.Address = net.IP(blood)
		}
		width := []int{0, 32, 128, 32}[family]
		e.SourceNetmask = uint8([]int{0, r.Intn(width + 1), width, width + 1}[r.Intn(4)])
		e.SourceScope = uint8([]int{0, r.Intn(width + 1), width + 1}[r.Intn(3)])
		add(fmt.Sprintf("subnet\t%d\t%d\t%d\t%s", e.Family, e.SourceNetmask, e.SourceScope, hex.EncodeToString(blood)), e)
	}
	return out
}

// sameAfterUnpack reports whether a packed typed option should unpack to
// the value Blood packed. Only a subnet can change: pack drops address bits
// past the netmask (and the whole address for family 0), and Blood unpacks
// families 0 and 1 as IPv4 and family 2 as IPv6, whatever form it was given.
func sameAfterUnpack(c optionCase, wire []byte) bool {
	s, ok := c.opt.(*dns.EDNS0_SUBNET)
	if !ok {
		return true
	}
	var u dns.Msg
	if u.Unpack(wire) != nil {
		return false
	}
	back := u.IsEdns0().Option[0].(*dns.EDNS0_SUBNET)
	f := strings.Split(c.line, "\t")
	v4Given := len(f[4]) == 8
	return back.Address.Equal(s.Address) && v4Given == (s.Family != 2)
}

// optionMsg is a message holding just opt in a class-512 OPT record.
func optionMsg(opt dns.EDNS0) *dns.Msg {
	m := new(dns.Msg)
	m.Extra = []dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 512}, Option: []dns.EDNS0{opt}}}
	return m
}

// TestEdnsOptionPack packs hand-built typed options on both sides and
// compares the wire and the OPT text. Known divergences: Blood refuses a
// subnet scope wider than the family (miekg packs one its unpack rejects),
// and a Local option under a typed code prints as miekg prints that option
// after unpacking the octets (miekg prints LOCAL OPT for the hand-built
// value). Every typed option Blood packs must unpack to the same value.
func TestEdnsOptionPack(t *testing.T) {
	cases := optionCases(rand.New(rand.NewSource(17)))
	var in strings.Builder
	for _, c := range cases {
		in.WriteString(c.line + "\n")
	}
	cmd := oracle(t, "options")
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("options: %s: %v", out, err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(cases) {
		t.Fatalf("want %d rows got %d; oracle output:\n%s", len(cases), len(rows), out)
	}
	packed, refused, scope, same := 0, 0, 0, 0
	kinds := map[string]int{}
	for i, c := range cases {
		fields := strings.Split(rows[i], "\t")
		m := optionMsg(c.opt)
		wire, err := m.Pack()
		want := hex.EncodeToString(wire)
		if s, ok := c.opt.(*dns.EDNS0_SUBNET); ok && err == nil && s.Family != 0 {
			if width := map[uint16]uint8{1: 32, 2: 128}[s.Family]; s.SourceScope > width {
				want, err = "refused", fmt.Errorf("scope")
				scope++
			}
		}
		if err != nil {
			want = "refused"
			refused++
		} else {
			packed++
		}
		if fields[0] != want {
			t.Errorf("%q pack\n want %s\n  got %s", c.line, want, fields[0])
		}
		text := m.Extra[0].String()
		if _, ok := c.opt.(*dns.EDNS0_LOCAL); ok && wire != nil {
			var u dns.Msg
			if u.Unpack(wire) == nil {
				expectLocalText(&u)
				text = u.Extra[0].String()
			}
		}
		if got, _ := hex.DecodeString(fields[1]); string(got) != text {
			t.Errorf("%q text\n want %q\n  got %q", c.line, text, got)
		}
		kind := strings.SplitN(c.line, "\t", 2)[0]
		if kind != "local" && want != "refused" {
			if wantSame := sameAfterUnpack(c, wire); (fields[2] == "same") != wantSame {
				t.Errorf("%q: Blood unpacks its packed option %s, want same=%v", c.line, fields[2], wantSame)
			} else if wantSame {
				same++
			}
		}
		kinds[kind]++
	}
	t.Logf("%d options (%v): %d packed by both, %d refused (%d by Blood only, for the scope), %d typed ones unpack unchanged", len(cases), kinds, packed, refused, scope, same)
}
