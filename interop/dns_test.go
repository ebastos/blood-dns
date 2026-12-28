package interop

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func oracle(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
