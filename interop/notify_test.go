package interop

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// NOTIFY (RFC 1996): miekg's client to Blood's server and miekg's, the
// replies compared; Blood's Client.notify to miekg's server and Blood's,
// the NOTIFY miekg's server read compared with miekg's SetNotify.

// notifyMux is serve-tsig's secondary of example. (and below), as
// tsig_serve_ok's: an AA acknowledgment, signed if the NOTIFY verified;
// miekg's mux refuses any other zone.
var notifyMux = func() *dns.ServeMux {
	mux := dns.NewServeMux()
	mux.HandleFunc("example.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg).SetReply(r)
		m.Authoritative = true
		if t := r.IsTsig(); t != nil && w.TsigStatus() == nil {
			m.SetTsig(t.Hdr.Name, t.Algorithm, t.Fudge, time.Now().Unix())
		}
		_ = w.WriteMsg(m)
	})
	return mux
}()

// notifySeen: the NOTIFYs miekg's serve-tsig read, by ID: the message
// (TSIG MAC and time zeroed) in hex, and its TSIG status.
var notifySeen sync.Map

func notifyServe(w dns.ResponseWriter, r *dns.Msg) {
	b, err := r.Pack()
	if err == nil {
		status := "nil"
		if err := w.TsigStatus(); err != nil {
			status = err.Error()
		}
		s, _ := notifyStrip(b)
		notifySeen.Store(r.Id, s+" "+status)
	}
	notifyMux.ServeDNS(w, r)
}

// notifyStrip is xoStrip without a *testing.T: the message less its
// TSIG MAC and time, uncompressed, in hex.
func notifyStrip(b []byte) (string, error) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return "", err
	}
	if ts := m.IsTsig(); ts != nil {
		ts.MAC, ts.MACSize, ts.TimeSigned = "", 0, 0
	}
	m.Compress = false
	p, err := m.Pack()
	return hex.EncodeToString(p), err
}

type notifyCase struct {
	zone   string
	soa    bool
	secret string // "": unsigned
}

var notifyCases = []notifyCase{
	{"example.", false, ""},
	{"example.", true, ""},
	{"Sub.Example.", true, ""},
	{"example.", true, serveTsigSecret},
	{"a.example.", false, serveTsigSecret},
	// Another zone: refused, unsigned.
	{"other.org.", true, ""},
	{"other.org.", false, serveTsigSecret},
	// A wrong secret: the server's TsigStatus fails, so it answers
	// unsigned.
	{"example.", true, connSecret},
}

// notifyMsg is the NOTIFY of c, as miekg's SetNotify builds it.
func notifyMsg(c notifyCase, id uint16) *dns.Msg {
	m := new(dns.Msg).SetNotify(c.zone)
	m.Id = id
	if c.soa {
		m.Answer = []dns.RR{serveTsigSoa(c.zone)}
	}
	if c.secret != "" {
		m.SetTsig("key.", dns.HmacSHA256, 300, time.Now().Unix())
	}
	return m
}

func TestNotify(t *testing.T) {
	id := uint16(4000)
	for _, network := range []string{"udp", "tcp"} {
		sides := map[string]*tsigSide{"miekg": miekgTsigServer(t, network), "blood": bloodTsigServer(t, network)}
		// miekg's client to both: the same replies (unsigned byte for
		// byte, signed TSIG MAC and time aside), each verified.
		for _, c := range notifyCases {
			id++
			var replies []string
			for _, side := range []string{"miekg", "blood"} {
				cl := &dns.Client{Net: network, Timeout: 5 * time.Second}
				if c.secret != "" {
					cl.TsigSecret = map[string]string{"key.": c.secret}
				}
				q := notifyMsg(c, id)
				// RD set: neither server's reply copies it (SetReply
				// copies RD for a QUERY only).
				q.RecursionDesired = id%2 == 0
				r, _, err := cl.Exchange(q, sides[side].addr)
				if err != nil {
					t.Fatalf("%s %s %+v: %v", network, side, c, err)
				}
				b, err := r.Pack()
				if err != nil {
					t.Fatal(err)
				}
				s, err := notifyStrip(b)
				if err != nil {
					t.Fatal(err)
				}
				want := dns.RcodeSuccess
				if !dns.IsSubDomain("example.", c.zone) {
					want = dns.RcodeRefused
				}
				signed := r.IsTsig() != nil
				if r.Id != id || r.Opcode != dns.OpcodeNotify || r.Rcode != want || r.Authoritative != (want == dns.RcodeSuccess) || signed != (c.secret == serveTsigSecret && want == dns.RcodeSuccess) {
					t.Errorf("%s %s %+v: reply %v", network, side, c, r)
				}
				replies = append(replies, s)
			}
			if replies[0] != replies[1] {
				t.Errorf("%s %+v:\nmiekg %s\nblood %s", network, c, replies[0], replies[1])
			}
		}
		// Blood's Client.notify to both: the NOTIFY miekg's server read
		// is miekg's SetNotify, and both servers' replies read the same.
		var lines, wants []string
		var ids []uint16
		for _, c := range notifyCases {
			for _, side := range []string{"miekg", "blood"} {
				id++
				ids = append(ids, id)
				soa, keys := "-", "-"
				if c.soa {
					soa = hex.EncodeToString([]byte(serveTsigSoa(c.zone).String()))
				}
				if c.secret != "" {
					keys = "key.:" + dns.HmacSHA256 + ":" + c.secret
				}
				lines = append(lines, strings.Join([]string{network, sides[side].addr, fmt.Sprint(id), c.zone, soa, keys}, "\t"))
				q := new(dns.Msg).SetNotify(c.zone)
				q.Id = id
				want := fmt.Sprintf("%d 0 %d %s/6/1 0", id, dns.OpcodeNotify<<11|1<<15|1<<10, c.zone)
				if !dns.IsSubDomain("example.", c.zone) {
					want = fmt.Sprintf("%d 5 %d %s/6/1 0", id, dns.OpcodeNotify<<11|1<<15|dns.RcodeRefused, c.zone)
				}
				// An unsigned reply to a signed NOTIFY (a wrong secret, a
				// refusal): Blood's client refuses it, where miekg's takes
				// it (7f).
				if c.secret == connSecret || (c.secret != "" && !dns.IsSubDomain("example.", c.zone)) {
					want = "!dns: no signature found"
				}
				wants = append(wants, want)
			}
		}
		cmd := oracleWithin(t, time.Minute, "notify")
		cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("oracle: %v: %s", err, out)
		}
		got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		if len(got) != len(wants) {
			t.Fatalf("%s: got %d lines, want %d: %s", network, len(got), len(wants), out)
		}
		for i := range wants {
			if got[i] != wants[i] {
				t.Errorf("%s %+v: Blood notify: got %q, want %q", network, notifyCases[i/2], got[i], wants[i])
			}
			if i%2 != 0 {
				continue
			}
			// Sent to miekg's server: what it read.
			c := notifyCases[i/2]
			b, err := notifyMsg(c, ids[i]).Pack()
			if err != nil {
				t.Fatal(err)
			}
			s, _ := notifyStrip(b)
			status := "nil"
			if c.secret == connSecret {
				status = dns.ErrSig.Error()
			}
			if seen, _ := notifySeen.Load(ids[i]); seen != s+" "+status {
				t.Errorf("%s %+v: miekg read\n%v\nwant\n%s %s", network, c, seen, s, status)
			}
		}
		if got := strings.TrimSpace(sides["blood"].stop()); got != "served ok 0" {
			t.Errorf("%s blood server: %q", network, got)
		}
		sides["miekg"].stop()
	}
}

// notifyOddServer is a miekg server that does not answer a NOTIFY as
// RFC 1996 has it: "notimp" rejects the opcode (MsgAcceptFunc), so its
// NOTIMP carries no question; "wrongname" acknowledges it with another
// question.
func notifyOddServer(t *testing.T, network, kind string) (string, func()) {
	srv := &dns.Server{Net: network, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg).SetReply(r)
		m.Authoritative = true
		m.Question[0].Name = "other."
		_ = w.WriteMsg(m)
	})}
	if kind == "notimp" {
		srv.MsgAcceptFunc = func(dh dns.Header) dns.MsgAcceptAction {
			if int(dh.Bits>>11)&0xf == dns.OpcodeNotify {
				return dns.MsgRejectNotImplemented
			}
			return dns.DefaultMsgAcceptFunc(dh)
		}
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.PacketConn = pc
	} else {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.Listener = l
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	if srv.PacketConn != nil {
		return srv.PacketConn.LocalAddr().String(), func() { _ = srv.Shutdown() }
	}
	return srv.Listener.Addr().String(), func() { _ = srv.Shutdown() }
}

// TestNotifyChecked: Blood's Client.notify takes a NOTIMP with no
// question (RFC 1996 3.12: the NOTIFY is complete) but not an
// acknowledgment of another question: over UDP it is skipped until the
// read timeout, over TCP it fails Mismatch. miekg's client, which
// checks only the ID, takes both.
func TestNotifyChecked(t *testing.T) {
	id := uint16(6000)
	for _, network := range []string{"udp", "tcp"} {
		var lines, wants []string
		var stops []func()
		for _, kind := range []string{"notimp", "wrongname"} {
			addr, stop := notifyOddServer(t, network, kind)
			stops = append(stops, stop)
			id++
			cl := &dns.Client{Net: network, Timeout: 5 * time.Second}
			r, _, err := cl.Exchange(new(dns.Msg).SetNotify("example."), addr)
			if err != nil {
				t.Fatalf("%s %s: miekg: %v", network, kind, err)
			}
			want := fmt.Sprintf("%d 4 %d 0q 0", id, 1<<15|dns.OpcodeNotify<<11|dns.RcodeNotImplemented)
			if kind == "notimp" {
				if r.Rcode != dns.RcodeNotImplemented || len(r.Question) != 0 || r.Opcode != dns.OpcodeNotify || r.Authoritative {
					t.Errorf("%s %s: miekg took %v", network, kind, r)
				}
			} else {
				if r.Rcode != dns.RcodeSuccess || r.Question[0].Name != "other." {
					t.Errorf("%s %s: miekg took %v", network, kind, r)
				}
				want = "!Mismatch"
				if network == "udp" {
					want = "!i/o timeout"
				}
			}
			lines = append(lines, strings.Join([]string{network, addr, fmt.Sprint(id), "example.", "-", "-"}, "\t"))
			wants = append(wants, want)
		}
		cmd := oracleWithin(t, time.Minute, "notify")
		cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("oracle: %v: %s", err, out)
		}
		if got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n"); strings.Join(got, "|") != strings.Join(wants, "|") {
			t.Errorf("%s: Blood notify: got %q, want %q", network, got, wants)
		}
		for _, stop := range stops {
			stop()
		}
	}
}
