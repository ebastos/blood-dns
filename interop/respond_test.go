package interop

import (
	"bufio"
	"bytes"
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

// interop/main.blood's respond_reply: an authoritative reply with an A
// record of TTL 100+i, two for `two`.
func respondReply(r *dns.Msg, i int, two bool) *dns.Msg {
	m := new(dns.Msg)
	m.Id = r.Id
	m.Response = true
	m.Opcode = r.Opcode
	m.RecursionDesired = r.RecursionDesired
	m.CheckingDisabled = r.CheckingDisabled
	m.Authoritative = true
	m.Question = r.Question
	n := 1
	if two {
		n = 2
	}
	for k := 0; k < n; k++ {
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: uint32(100 + i + k)}, A: net.IPv4(127, 0, 0, 1)})
	}
	return m
}

// respondScript as interop/main.blood runs it, on miekg's
// ResponseWriter: the served line it prints.
func respondScript(w dns.ResponseWriter, r *dns.Msg) string {
	closed, hijacked := false, false
	var log []string
	label := strings.Split(r.Question[0].Name, ".")[0]
	for i := 1; i < len(label); i++ {
		var err error
		out := "ok"
		switch label[i] {
		case 'm':
			err = w.WriteMsg(respondReply(r, i, false))
		case 'z':
			m := respondReply(r, i, true)
			m.Compress = true
			err = w.WriteMsg(m)
		case 'w':
			wire, _ := respondReply(r, i, false).Pack()
			var n int
			n, err = w.Write(wire)
			out = "n=" + strconv.Itoa(n)
		case 'b':
			var n int
			n, err = w.Write(make([]byte, 70000))
			out = "n=" + strconv.Itoa(n)
		case 'B':
			var n int
			n, err = w.Write(make([]byte, 65535))
			out = "n=" + strconv.Itoa(n)
		case 'x':
			return "fail - - " + respondOps(log)
		case 'c':
			err = w.Close()
			closed = closed || err == nil
		case 'h':
			w.Hijack()
			hijacked = true
		case 's':
			time.Sleep(200 * time.Millisecond)
		}
		if err != nil {
			out = err.Error()
		}
		log = append(log, out)
	}
	return fmt.Sprintf("accept %s %s %s", respondBit(closed), respondBit(hijacked), respondOps(log))
}

func respondOps(log []string) string {
	if len(log) == 0 {
		return "-"
	}
	return strings.Join(log, ",")
}

func respondBit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

type respondCase struct {
	wire   []byte
	script string
	// "accept", "notimp" (an UPDATE) or "ignore" (a response).
	kind string
}

// Random scripts of m, z, w, c and h, ending in x at times (the
// handler fails), with b and B over TCP only
// (miekg's UDP Write fails at once on 70000 octets, Blood's when it
// sends; B is the largest frame).
func respondCorpus(r *rand.Rand, network string, n int) []respondCase {
	ops := "mzwch"
	if network == "tcp" {
		ops += "bB"
	}
	out := make([]respondCase, n)
	for i := range out {
		script := ""
		for k := r.Intn(6); k > 0; k-- {
			script += string(ops[r.Intn(len(ops))])
		}
		// A failing handler, its writes sent first. Not after c or h,
		// which a lost Served would not report.
		if r.Intn(6) == 0 && !strings.ContainsAny(script, "ch") {
			script += "x"
		}
		q := new(dns.Msg).SetQuestion("o"+script+".respond.example.", dns.TypeA)
		q.Id = uint16(r.Intn(1 << 16))
		kind := "accept"
		switch p := r.Intn(20); {
		case p == 0:
			q.Opcode = dns.OpcodeUpdate
			kind = "notimp"
		case p == 1:
			q.Response = true
			kind = "ignore"
		}
		wire, err := q.Pack()
		if err != nil {
			panic(err)
		}
		out[i] = respondCase{wire, script, kind}
	}
	return out
}

// The writes a served line for `script` reports as made.
func respondWrites(script, line string) int {
	f := strings.SplitN(line, " ", 4)
	if f[0] == "notimp" {
		return 1
	}
	if (f[0] != "accept" && f[0] != "fail") || f[3] == "-" {
		return 0
	}
	n := 0
	for i, out := range strings.Split(f[3], ",") {
		if strings.ContainsRune("mzwbB", rune(script[i])) && (out == "ok" || strings.HasPrefix(out, "n=")) {
			n++
		}
	}
	return n
}

// A server under test: serve one case, returning its served line, and
// the peer to read its replies from.
type respondSide struct {
	network string
	addr    string
	// The next served line.
	line func() (string, error)
	c    net.Conn
}

func (s *respondSide) peer() acceptPeer {
	if s.network == "tcp" {
		return tcpPeer{s.c}
	}
	return udpPeer{s.c}
}

func (s *respondSide) dial(t *testing.T) {
	if s.c != nil {
		s.c.Close()
	}
	c, err := net.Dial(s.network, s.addr)
	if err != nil {
		t.Fatal(err)
	}
	s.c = c
}

// Each case's served line and replies. The writes a line reports are
// read; a TCP connection closed or hijacked is redialed for the next
// case, once a closed one is seen to end.
func respondRun(t *testing.T, s *respondSide, cases []respondCase) ([]string, [][][]byte) {
	s.dial(t)
	defer func() { s.c.Close() }()
	lines := make([]string, len(cases))
	replies := make([][][]byte, len(cases))
	for i, c := range cases {
		if err := s.peer().send(c.wire); err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		line, err := s.line()
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		lines[i] = line
		for k := respondWrites(c.script, line); k > 0; k-- {
			reply, err := s.peer().recv()
			if err != nil {
				t.Fatalf("case %d %s: %v", i, line, err)
			}
			replies[i] = append(replies[i], reply)
		}
		f := strings.Fields(line)
		if s.network == "tcp" && (f[1] == "1" || f[2] == "1") {
			if f[1] == "1" {
				_ = s.c.SetReadDeadline(time.Now().Add(5 * time.Second))
				if n, err := s.c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
					t.Fatalf("case %d %q %s: read %d %v after close", i, c.script, line, n, err)
				}
			}
			if i+1 < len(cases) {
				s.dial(t)
			}
		}
	}
	return lines, replies
}

// miekg's server running respondScript, its served lines from the
// handler (or the case's kind where the handler does not run).
func miekgRespond(t *testing.T, network string, cases []respondCase) ([]string, [][][]byte) {
	lines := make(chan string, 1)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { lines <- respondScript(w, r) })
	srv := &dns.Server{Handler: h, MaxTCPQueries: -1}
	var addr string
	if network == "tcp" {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.Listener, addr = l, l.Addr().String()
	} else {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.PacketConn, addr = pc, pc.LocalAddr().String()
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()
	next := 0
	side := &respondSide{network: network, addr: addr, line: func() (string, error) {
		c := cases[next]
		next++
		switch c.kind {
		case "notimp":
			return "notimp 0 0 -", nil
		case "ignore":
			return "ignore 0 0 -", nil
		}
		select {
		case l := <-lines:
			return l, nil
		case <-time.After(5 * time.Second):
			return "", fmt.Errorf("no handler run")
		}
	}}
	return respondRun(t, side, cases)
}

// The Blood oracle's respond_udp_once or respond_tcp_once.
func bloodRespond(t *testing.T, network string, cases []respondCase) ([]string, [][][]byte) {
	cmd := oracleWithin(t, time.Minute, "respond-"+network, strconv.Itoa(len(cases)))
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
	port, err := out.ReadString('\n')
	if err != nil {
		_ = cmd.Wait()
		t.Fatal(err, logs.String())
	}
	side := &respondSide{network: network, addr: "127.0.0.1:" + strings.TrimSpace(port), line: func() (string, error) {
		l, err := out.ReadString('\n')
		if err != nil {
			err = fmt.Errorf("%v: %s", err, logs.String())
		}
		return strings.TrimSpace(l), err
	}}
	lines, replies := respondRun(t, side, cases)
	if err := cmd.Wait(); err != nil {
		t.Fatal(err, logs.String())
	}
	return lines, replies
}

// The Blood ResponseWriter against miekg's: the same outcome for each op
// (errors with miekg's messages, Write's counts), the same close and
// hijack, and the same replies byte for byte, compressed ones too; a
// failing handler's writes still sent.
func testRespond(t *testing.T, seed int64) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			cases := respondCorpus(rand.New(rand.NewSource(seed)), network, 150)
			wantLines, wantReplies := miekgRespond(t, network, cases)
			gotLines, gotReplies := bloodRespond(t, network, cases)
			compressed, failedWrites := 0, 0
			for i := range cases {
				if gotLines[i] != wantLines[i] {
					t.Errorf("case %d %q: Blood %q, miekg %q", i, cases[i].script, gotLines[i], wantLines[i])
					continue
				}
				for k := range wantReplies[i] {
					if !bytes.Equal(gotReplies[i][k], wantReplies[i][k]) {
						t.Errorf("case %d %q reply %d:\nBlood %x\nmiekg %x", i, cases[i].script, k, gotReplies[i][k], wantReplies[i][k])
					}
				}
				if strings.Contains(cases[i].script, "z") && cases[i].kind == "accept" {
					compressed++
				}
				if strings.HasPrefix(gotLines[i], "fail") && len(wantReplies[i]) > 0 {
					failedWrites++
				}
			}
			t.Logf("%d cases, %d with compressed writes, %d failing after writes", len(cases), compressed, failedWrites)
		})
	}
}

func TestRespond(t *testing.T) { testRespond(t, 1) }
