package interop

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The handler both servers run: interop/main.blood's answer, an
// authoritative Msg.reply with an A record for a single question.
func acceptAnswer(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.Id = r.Id
	m.Response = true
	m.Opcode = r.Opcode
	m.RecursionDesired = r.RecursionDesired
	m.CheckingDisabled = r.CheckingDisabled
	m.Authoritative = true
	m.Question = r.Question
	if len(r.Question) == 1 {
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 42}, A: net.IPv4(127, 0, 0, 1)}}
	}
	_ = w.WriteMsg(m)
}

const sentinelName = "sentinel.invalid."

// Sent after every case: the first reply to it marks the end of the
// case's replies, as both servers answer a connection's requests in turn.
func sentinelQuery() []byte {
	q := new(dns.Msg).SetQuestion(sentinelName, dns.TypeA)
	q.Id = 0xbeef
	wire, _ := q.Pack()
	return wire
}

func isSentinel(reply []byte) bool {
	m := new(dns.Msg)
	return m.Unpack(reply) == nil && len(m.Question) == 1 && m.Question[0].Name == sentinelName && m.Authoritative
}

func packRRs(t *testing.T, rrs ...dns.RR) []byte {
	buf := make([]byte, 4096)
	off := 0
	for _, rr := range rrs {
		var err error
		off, err = dns.PackRR(rr, buf, off, nil, false)
		if err != nil {
			t.Fatal(rr, err)
		}
	}
	return buf[:off]
}

func acceptHeader(id, bits uint16, qd, an, ns, ar int) []byte {
	h := make([]byte, 12)
	for i, v := range []uint16{id, bits, uint16(qd), uint16(an), uint16(ns), uint16(ar)} {
		binary.BigEndian.PutUint16(h[2*i:], v)
	}
	return h
}

// Requests for the accept and reject paths: under 12 octets, a header
// alone, and messages whose counts and opcodes straddle the default
// accept function's limits, some cut short or with lying counts. All fit
// miekg's 512-octet UDP read.
func acceptCorpus(t *testing.T, r *rand.Rand, n int) [][]byte {
	names := []string{"example.org.", "A.Example.ORG.", "x.y.z.", ".", `a\.b.example.`, `\000.example.`}
	opcodes := []uint16{0, 0, 0, 0, 0, 4, 4, 1, 2, 5, uint16(r.Intn(16))}
	rr := func(name string, kind int) dns.RR {
		h := dns.RR_Header{Name: name, Class: dns.ClassINET, Ttl: 7}
		switch kind {
		case 0:
			h.Rrtype = dns.TypeA
			return &dns.A{Hdr: h, A: net.IPv4(192, 0, 2, 1)}
		case 1:
			h.Rrtype = dns.TypeSOA
			return &dns.SOA{Hdr: h, Ns: "ns.example.", Mbox: "admin.", Serial: 1}
		case 2:
			h.Rrtype = dns.TypeTXT
			return &dns.TXT{Hdr: h, Txt: []string{"t"}}
		default:
			h.Rrtype = dns.TypeNS
			return &dns.NS{Hdr: h, Ns: "ns.example."}
		}
	}
	// An empty frame or datagram, and a header an octet short.
	out := [][]byte{{}, acceptHeader(1, 0, 1, 0, 0, 0)[:11]}
	for len(out) < n {
		bits := uint16(r.Intn(1<<16)) &^ (0x8000 | 0x7800)
		if r.Intn(8) == 0 {
			bits |= 0x8000
		}
		bits |= opcodes[r.Intn(len(opcodes))] << 11
		id := uint16(r.Intn(1 << 16))
		switch r.Intn(8) {
		case 0:
			b := make([]byte, r.Intn(12))
			r.Read(b)
			out = append(out, b)
			continue
		case 1:
			out = append(out, acceptHeader(id, bits, r.Intn(3), r.Intn(3), r.Intn(3), r.Intn(4)))
			continue
		}
		name := names[r.Intn(len(names))]
		qd, an, ns, ar := r.Intn(4)%3, r.Intn(3), r.Intn(3), r.Intn(4)
		if r.Intn(2) == 0 {
			qd, an, ns, ar = 1, r.Intn(2), r.Intn(2), r.Intn(3)
		}
		var body []byte
		for i := 0; i < qd; i++ {
			q := new(dns.Msg)
			q.Question = []dns.Question{{Name: name, Qtype: uint16(1 + r.Intn(40)), Qclass: dns.ClassINET}}
			wire, err := q.Pack()
			if err != nil {
				t.Fatal(err)
			}
			body = append(body, wire[12:]...)
		}
		for i := 0; i < an+ns; i++ {
			body = append(body, packRRs(t, rr(name, r.Intn(4)))...)
		}
		for i := 0; i < ar; i++ {
			if i == 0 && r.Intn(2) == 0 {
				opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
				opt.SetUDPSize(1232)
				body = append(body, packRRs(t, opt)...)
				continue
			}
			body = append(body, packRRs(t, rr(name, r.Intn(4)))...)
		}
		// Lying counts, or a message cut short.
		if r.Intn(4) == 0 {
			qd, an, ns, ar = r.Intn(3), r.Intn(4), r.Intn(4), r.Intn(4)
		}
		if r.Intn(3) == 0 && len(body) > 0 {
			body = body[:r.Intn(len(body))]
		}
		out = append(out, append(acceptHeader(id, bits, qd, an, ns, ar), body...))
	}
	return out
}

// Edge cases: two OPT records, OPT in the answer section, and OPT named
// other than the root. miekg's unpack takes them, so its handler answers;
// Blood's unpack fails them (RFC 6891 section 6.1.1), so the Blood
// server replies FORMERR.
func acceptEdnsCases(t *testing.T) [][]byte {
	q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	qwire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	named := &dns.OPT{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeOPT}}
	named.SetUDPSize(1232)
	two := append(acceptHeader(1, 0x0100, 1, 0, 0, 2), qwire[12:]...)
	two = append(two, packRRs(t, opt, opt)...)
	answer := append(acceptHeader(2, 0, 1, 1, 0, 0), qwire[12:]...)
	answer = append(answer, packRRs(t, opt)...)
	name := append(acceptHeader(3, 0x0110, 1, 0, 0, 1), qwire[12:]...)
	name = append(name, packRRs(t, named)...)
	return [][]byte{two, answer, name}
}

// Bucket "edns": a request miekg accepts and unpacks, with OPT outside
// the additional section, two OPTs, or OPT not named the root. Blood
// replies FORMERR with the questions; the reply is returned.
func ednsBucket(c []byte) ([]byte, bool) {
	if len(c) < 12 {
		return nil, false
	}
	dh := dns.Header{Id: binary.BigEndian.Uint16(c), Bits: binary.BigEndian.Uint16(c[2:]),
		Qdcount: binary.BigEndian.Uint16(c[4:]), Ancount: binary.BigEndian.Uint16(c[6:]),
		Nscount: binary.BigEndian.Uint16(c[8:]), Arcount: binary.BigEndian.Uint16(c[10:])}
	m := new(dns.Msg)
	if dns.DefaultMsgAcceptFunc(dh) != dns.MsgAccept || m.Unpack(c) != nil {
		return nil, false
	}
	bad := false
	for _, rr := range append(m.Answer, m.Ns...) {
		bad = bad || rr.Header().Rrtype == dns.TypeOPT
	}
	opts := 0
	for _, rr := range m.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			opts++
			bad = bad || rr.Header().Name != "."
		}
	}
	if !bad && opts < 2 {
		return nil, false
	}
	rej := make([]byte, 12)
	copy(rej, c[:4])
	rej[2] = (rej[2] & 0x03) | 0x80
	rej[3] = (rej[3] & 0xb0) | dns.RcodeFormatError
	binary.BigEndian.PutUint16(rej[4:], uint16(len(m.Question)))
	qwire, _ := (&dns.Msg{Question: m.Question}).Pack()
	return append(rej, qwire[12:]...), true
}

type acceptPeer interface {
	send(wire []byte) error
	recv() ([]byte, error)
}

type udpPeer struct{ c net.Conn }

func (p udpPeer) send(wire []byte) error {
	_, err := p.c.Write(wire)
	return err
}

func (p udpPeer) recv() ([]byte, error) {
	buf := make([]byte, 65535)
	_ = p.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := p.c.Read(buf)
	return buf[:n], err
}

type tcpPeer struct{ c net.Conn }

func (p tcpPeer) send(wire []byte) error {
	frame := make([]byte, 2, 2+len(wire))
	binary.BigEndian.PutUint16(frame, uint16(len(wire)))
	_, err := p.c.Write(append(frame, wire...))
	return err
}

func (p tcpPeer) recv() ([]byte, error) {
	_ = p.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var n [2]byte
	if _, err := io.ReadFull(p.c, n[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(p.c, buf)
	return buf, err
}

// The replies to each case, the sentinel's left out.
func acceptExchange(p acceptPeer, cases [][]byte) ([][][]byte, error) {
	out := make([][][]byte, len(cases))
	for i, c := range cases {
		if err := p.send(c); err != nil {
			return nil, fmt.Errorf("case %d %x: %v", i, c, err)
		}
		if err := p.send(sentinelQuery()); err != nil {
			return nil, fmt.Errorf("case %d %x: %v", i, c, err)
		}
		for {
			reply, err := p.recv()
			if err != nil {
				return nil, fmt.Errorf("case %d %x: %v", i, c, err)
			}
			if isSentinel(reply) {
				break
			}
			out[i] = append(out[i], reply)
		}
	}
	return out, nil
}

// The action a miekg reply shows: the handler's replies are
// authoritative and NOERROR, the reject replies not authoritative.
func acceptAction(t *testing.T, replies [][]byte) string {
	if len(replies) == 0 {
		return "ignore"
	}
	m := new(dns.Msg)
	if err := m.Unpack(replies[0]); err != nil {
		t.Fatal(err)
	}
	switch {
	case m.Authoritative:
		return "accept"
	case m.Rcode == dns.RcodeFormatError:
		return "reject"
	case m.Rcode == dns.RcodeNotImplemented:
		return "notimp"
	}
	t.Fatalf("unexpected reply %v", m)
	return ""
}

// Handler replies are compared uncompressed (Blood compresses, miekg's
// handler does not); reject replies byte for byte.
func acceptNormal(t *testing.T, reply []byte) []byte {
	m := new(dns.Msg)
	if err := m.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	if !m.Authoritative {
		return reply
	}
	m.Compress = false
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// miekg's replies, from a server reading one TCP connection in turn
// (its UDP server answers from a goroutine per packet, so out of order).
func miekgAccept(t *testing.T, cases [][]byte) [][][]byte {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(acceptAnswer), MaxTCPQueries: -1}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	out, err := acceptExchange(tcpPeer{c}, cases)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The Blood server's replies over `network`, and the action it reported
// for each case.
func bloodAccept(t *testing.T, network string, cases [][]byte) ([][][]byte, []string) {
	cmd := oracleWithin(t, time.Minute, "serve-"+network, strconv.Itoa(2*len(cases)))
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	out := bufio.NewReader(pipe)
	line, err := out.ReadString('\n')
	if err != nil {
		_ = cmd.Wait()
		t.Fatal(err, logs.String())
	}
	addr := "127.0.0.1:" + strings.TrimSpace(line)
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	var p acceptPeer = udpPeer{c}
	if network == "tcp" {
		p = tcpPeer{c}
	}
	replies, err := acceptExchange(p, cases)
	c.Close()
	rest, _ := io.ReadAll(out)
	if wait := cmd.Wait(); err != nil || wait != nil {
		t.Fatal(err, wait, logs.String())
	}
	lines := strings.Fields(string(rest))
	var actions []string
	for i := 0; i+1 < len(lines); i += 2 {
		actions = append(actions, lines[i])
		if lines[i+1] != "accept" {
			t.Fatalf("sentinel %d: %s", i/2, lines[i+1])
		}
	}
	if len(actions) != len(cases) {
		t.Fatalf("%d actions for %d cases: %q", len(actions), len(cases), lines)
	}
	return replies, actions
}

// The Blood serve_udp_once and serve_tcp_once against miekg's serveDNS
// with DefaultMsgAcceptFunc: the same reject replies, byte for byte, the
// same requests ignored and handled, and Blood's reported action matching.
func testServerAccept(t *testing.T, seed int64) {
	cases := acceptCorpus(t, rand.New(rand.NewSource(seed)), 160)
	edns := acceptEdnsCases(t)
	cases = append(cases, edns...)
	want := miekgAccept(t, cases)
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			got, actions := bloodAccept(t, network, cases)
			ednsHits := 0
			for i := range cases {
				wantAction := acceptAction(t, want[i])
				wantReplies := want[i]
				if rej, ok := ednsBucket(cases[i]); ok {
					if wantAction != "accept" {
						t.Fatalf("edns case %d: miekg %s", i, wantAction)
					}
					wantAction = "reject"
					wantReplies = [][]byte{rej}
					ednsHits++
				} else if i >= len(cases)-len(edns) {
					t.Fatalf("edns case %d not in the bucket", i)
				}
				if actions[i] != wantAction {
					t.Errorf("case %d %s: Blood %s, miekg %s", i, hex.EncodeToString(cases[i]), actions[i], wantAction)
					continue
				}
				if len(got[i]) != len(wantReplies) {
					t.Errorf("case %d %s: %d replies, want %d", i, hex.EncodeToString(cases[i]), len(got[i]), len(wantReplies))
					continue
				}
				for k := range wantReplies {
					a, b := acceptNormal(t, got[i][k]), acceptNormal(t, wantReplies[k])
					if !bytes.Equal(a, b) {
						t.Errorf("case %d %s:\nBlood %x\nmiekg %x", i, hex.EncodeToString(cases[i]), a, b)
					}
				}
			}
			t.Logf("edns bucket: %d of %d cases", ednsHits, len(cases))
		})
	}
}

func TestServerAccept(t *testing.T) { testServerAccept(t, 1) }
