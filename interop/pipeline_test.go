package interop

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TCP pipelining (Blood's Pipeline; miekg has no client for it) against
// a miekg TCP server. miekg v1.1.57's serveTCPConn reads one query,
// runs the handler and only then reads the next, so the handler returns
// at once and answers from a goroutine after the query's delay: replies
// come in any order, some never, some after junk, and the server may
// close or reset the connection. Outcomes follow from the script; times
// are on a grid with 50ms margins (delays at 200k ms, deadlines at
// 200k+100, ends at 200k+50).

const pipeKey = "pipe.key."

// A pipeQuery is a pipelined query and how the server answers it.
type pipeQuery struct {
	name     string
	id       uint16
	signed   bool
	deadline int // ms from the start
	delay    int // ms after the server reads it
	// "reply", "tsig" (signed with the query's MAC), "badtsig" (with
	// another MAC), "unsigned" (to a signed query), "stray" (after a
	// reply with another ID), "wrongq" (after one with its ID and
	// another question), "noqr" (after one with its ID and QR clear),
	// "short" (after a frame under 12 octets) or "drop" (none). Blood
	// drops a reply that fails its TSIG checks, and the query fails with
	// the error at its deadline.
	action string
	rcode  int
	sent   []byte // the reply written
	status error  // miekg's TsigStatus for the query
}

// A pipeCase is one connection: up to max queries in flight, ended by
// the server ("close" or "reset") at ms after its first query, if end is
// set.
type pipeCase struct {
	kind    string
	max     int
	end     string
	at      int
	queries []*pipeQuery
	once    sync.Once
}

type pipeServer struct {
	mu      sync.Mutex // the scripts, and each write
	scripts map[string]*pipeQuery
	cases   map[string]*pipeCase
	conns   map[string]net.Conn // by remote address
	addr    string
}

// pipeListener records each connection for pipeServer.end.
type pipeListener struct {
	net.Listener
	s *pipeServer
}

func (l pipeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.s.mu.Lock()
		l.s.conns[c.RemoteAddr().String()] = c
		l.s.mu.Unlock()
	}
	return c, err
}

func startPipeServer(t *testing.T) *pipeServer {
	s := &pipeServer{scripts: map[string]*pipeQuery{}, cases: map[string]*pipeCase{}, conns: map[string]net.Conn{}}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = l.Addr().String()
	srv := &dns.Server{Listener: pipeListener{l, s}, Net: "tcp", Handler: dns.HandlerFunc(s.serve), TsigSecret: map[string]string{pipeKey: connSecret}}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return s
}

func (s *pipeServer) serve(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) != 1 {
		return
	}
	s.mu.Lock()
	q, c := s.scripts[r.Question[0].Name], s.cases[r.Question[0].Name]
	s.mu.Unlock()
	if q == nil {
		return
	}
	// The handler's TSIG state is the connection's, for this query only
	// until the next is read: take what the reply needs now.
	q.status = w.TsigStatus()
	mac := ""
	if ts := r.IsTsig(); ts != nil {
		mac = ts.MAC
	}
	c.once.Do(func() {
		if c.end == "" {
			return
		}
		s.mu.Lock()
		conn := s.conns[w.RemoteAddr().String()]
		s.mu.Unlock()
		time.AfterFunc(ms(c.at), func() {
			if tc, ok := conn.(*net.TCPConn); ok && c.end == "reset" {
				tc.SetLinger(0)
			}
			conn.Close()
		})
	})
	reply := pipeReply(q, r, mac)
	time.AfterFunc(ms(q.delay), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, m := range reply {
			w.Write(m)
		}
	})
}

// pipeReply is what the server writes for q, read as r with the
// request MAC mac; q.sent is the reply among it.
func pipeReply(q *pipeQuery, r *dns.Msg, mac string) [][]byte {
	if q.action == "drop" {
		return nil
	}
	m := new(dns.Msg).SetRcode(r, q.rcode)
	rr, _ := dns.NewRR(q.name + " 60 IN A 192.0.2.7")
	m.Answer = append(m.Answer, rr)
	var out [][]byte
	switch q.action {
	case "stray":
		other := m.Copy()
		other.Id ^= 0x8000
		w, err := other.Pack()
		if err != nil {
			panic(err)
		}
		out = append(out, w)
	case "wrongq", "noqr":
		other := m.Copy()
		if q.action == "wrongq" {
			other.Question[0].Name = "other." + q.name
		} else {
			other.Response = false
		}
		w, err := other.Pack()
		if err != nil {
			panic(err)
		}
		out = append(out, w)
	case "short":
		out = append(out, []byte{byte(m.Id >> 8), byte(m.Id), 0x81, 0})
	}
	var w []byte
	var err error
	switch q.action {
	case "tsig", "badtsig":
		if q.action == "badtsig" {
			mac = strings.Repeat("ab", 32)
		}
		m.SetTsig(pipeKey, dns.HmacSHA256, 300, time.Now().Unix())
		w, _, err = dns.TsigGenerate(m, connSecret, mac, false)
	default:
		w, err = m.Pack()
	}
	if err != nil {
		panic(err)
	}
	q.sent = w
	return append(out, w)
}

// pipeWant is q's outcome, as the oracle prints it.
func pipeWant(c *pipeCase, q *pipeQuery) string {
	arrive := q.delay
	if q.action == "drop" {
		arrive = 1 << 30
	}
	end := 1 << 30
	if c.end != "" {
		end = c.at
	}
	bad := ""
	switch {
	case q.action == "badtsig":
		bad = "dns: bad signature"
	case q.action != "tsig" && q.signed:
		bad = "dns: no signature found"
	}
	switch {
	case arrive < q.deadline && arrive < end && bad == "":
		m := new(dns.Msg)
		if err := m.Unpack(q.sent); err != nil {
			return "unpack " + err.Error()
		}
		m.Id = q.id
		return "ok " + repack(m)
	case q.deadline < end && arrive < q.deadline:
		return bad
	case q.deadline < end:
		return "i/o timeout"
	case c.end == "reset":
		return "io Connection reset by peer"
	}
	return "EOF"
}

func pipeCorpus(r *rand.Rand, n int) []*pipeCase {
	pick := func(v ...int) int { return v[r.Intn(len(v))] }
	actions := []string{"reply", "tsig", "badtsig", "unsigned", "stray", "wrongq", "noqr", "short"}
	var cases []*pipeCase
	for i := 0; i < n; i++ {
		c := &pipeCase{}
		count := 2 + r.Intn(5)
		// Bounded cases have every reply and no deadline, so their
		// outcomes do not hang on when a slot frees.
		bounded := i%4 == 3
		switch {
		case bounded:
			c.kind, c.max = "bounded", 1+r.Intn(count-1)
		case i%4 == 2:
			c.kind, c.max = []string{"close", "reset"}[r.Intn(2)], count+r.Intn(3)
			c.end, c.at = c.kind, pick(50, 250, 450)
		case i%4 == 1:
			c.kind, c.max = "lost", count
		default:
			c.kind, c.max = "reorder", count
		}
		ids := uint16(1 + r.Intn(3))
		for j := 0; j < count; j++ {
			q := &pipeQuery{name: fmt.Sprintf("q%d-%d.pipe.example.", i, j), id: uint16(r.Intn(int(ids)) + 1), signed: r.Intn(2) == 0, rcode: pick(dns.RcodeSuccess, dns.RcodeNameError, dns.RcodeRefused)}
			q.action = actions[r.Intn(len(actions))]
			if q.action == "unsigned" && !q.signed {
				q.action = "reply"
			}
			// A refused reply holds its slot until the deadline.
			if bounded && (q.action == "badtsig" || q.signed && q.action != "tsig") {
				q.action, q.signed = "tsig", true
			}
			switch {
			case bounded:
				q.delay, q.deadline = pick(0, 20, 40), 3000
			case c.kind == "reorder":
				q.delay, q.deadline = pick(0, 200, 400), 1500
			default:
				q.delay, q.deadline = pick(0, 200, 400), pick(300, 500, 1500)
				if c.kind == "lost" && r.Intn(3) == 0 {
					q.action = "drop"
				}
			}
			c.queries = append(c.queries, q)
		}
		cases = append(cases, c)
	}
	return cases
}

func TestPipeline(t *testing.T) { testPipeline(t, 71) }

func testPipeline(t *testing.T, seed int64) {
	s := startPipeServer(t)
	cases := pipeCorpus(rand.New(rand.NewSource(seed)), 12)
	// Refill a two-slot pipeline as soon as either reply arrives. Both
	// replies may share a read; the Blood sim pins that exact ordering.
	cases = append(cases, &pipeCase{kind: "refill", max: 2, queries: []*pipeQuery{
		{name: "a.refill.example.", id: 1, action: "reply", deadline: 500},
		{name: "b.refill.example.", id: 2, action: "reply", deadline: 500},
		{name: "c.refill.example.", id: 3, action: "reply", deadline: 1500},
	}})
	// A expires, its late reply arrives, then B succeeds on the same stream.
	cases = append(cases, &pipeCase{kind: "independent-deadlines", max: 2, queries: []*pipeQuery{
		{name: "a.deadline.example.", id: 1, action: "reply", delay: 200, deadline: 100},
		{name: "b.deadline.example.", id: 2, action: "reply", delay: 400, deadline: 1500},
	}})
	// Exceed the small-window limit, then refill after out-of-order
	// completions. Repeated caller IDs must still match the right tickets.
	indexed := &pipeCase{kind: "indexed-refill", max: 24}
	for i := 0; i < 48; i++ {
		indexed.queries = append(indexed.queries, &pipeQuery{
			name: fmt.Sprintf("q%d.indexed.example.", i), id: uint16(i%12)*256 + 255,
			action: "reply", delay: (i % 3) * 20, deadline: 3000,
		})
	}
	cases = append(cases, indexed)
	var in bytes.Buffer
	for _, c := range cases {
		fmt.Fprintf(&in, "%s\t%d\t%s", s.addr, c.max, connSecret)
		for _, q := range c.queries {
			m := new(dns.Msg).SetQuestion(q.name, dns.TypeA)
			m.Id = q.id
			if q.signed {
				m.SetTsig(pipeKey, dns.HmacSHA256, 300, time.Now().Unix())
			}
			w, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&in, "\t%s,%d", hex.EncodeToString(w), q.deadline)
			s.scripts[q.name], s.cases[q.name] = q, c
		}
		in.WriteByte('\n')
	}
	cmd := oracleWithin(t, time.Minute, "pipeline")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(cases) {
		t.Fatalf("%d rows for %d cases", len(rows), len(cases))
	}
	counts := map[string]int{}
	for i, c := range cases {
		got := strings.Split(rows[i], "|")
		if len(got) != len(c.queries) {
			t.Errorf("%s case %d: %d outcomes for %d queries: %.300s", c.kind, i, len(got), len(c.queries), rows[i])
			continue
		}
		for j, q := range c.queries {
			// miekg's server verified each signed query alone.
			if q.signed && q.status != nil {
				t.Errorf("%s: miekg's TsigStatus %v", q.name, q.status)
			}
			want := pipeWant(c, q)
			if got[j] != want {
				t.Errorf("%s %s (id %d, signed %t, %s after %dms, deadline %dms, end %s at %d, max %d): want %.200s\n got %.200s", c.kind, q.name, q.id, q.signed, q.action, q.delay, q.deadline, c.end, c.at, c.max, want, got[j])
			}
			label := want
			if strings.HasPrefix(want, "ok ") {
				label = "ok"
			}
			counts[c.kind+" "+q.action+": "+label]++
		}
	}
	t.Logf("%d cases: %v", len(cases), counts)
}

// bulkListener gives each connection a small send buffer, so the
// server blocks writing a reply the client is not reading. The receive
// buffer stays at 64 KiB: on Linux a 4 KB receive buffer puts a
// client's TCP in zero-window persist mode (about 8 KB every 200 ms),
// which cannot drain megabytes of queries before the server's 2 s idle
// read timeout or the queries' deadlines; macOS delivers fast enough
// that the smaller buffer works there.
type bulkListener struct{ net.Listener }

func (l bulkListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetReadBuffer(65536)
		tc.SetWriteBuffer(4096)
	}
	return c, err
}

// bulkRR is a TXT record for name of n 255-octet strings (one record:
// miekg's server rejects a query with more than 2 additional records).
func bulkRR(name string, n int) []dns.RR {
	var txt []string
	for i := 0; i < n; i++ {
		txt = append(txt, strings.Repeat(string(rune('a'+i%26)), 255))
	}
	return []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: txt}}
}

// TestPipelineBulk pipelines large queries to miekg's server, which
// answers one at a time (serveTCPConn) with large replies written
// before it reads the next query. The server's send buffer fills: it
// waits for its replies to be read. Blood reads replies while a write
// waits (and after all writes), so every query is answered well within
// its deadline.
func TestPipelineBulk(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	sent := map[string][]byte{}
	srv := &dns.Server{Listener: bulkListener{l}, Net: "tcp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg).SetReply(r)
		m.Answer = bulkRR(r.Question[0].Name, 200)
		p, err := m.Pack()
		if err != nil {
			panic(err)
		}
		mu.Lock()
		sent[r.Question[0].Name] = p
		mu.Unlock()
		w.Write(p)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	const n = 32
	var in bytes.Buffer
	fmt.Fprintf(&in, "%s\t%d\t-", l.Addr().String(), n)
	var names []string
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("bulk%d.pipe.example.", i)
		names = append(names, name)
		m := new(dns.Msg).SetQuestion(name, dns.TypeTXT)
		m.Id = uint16(i)
		m.Extra = bulkRR(name, 200)
		w, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&in, "\t%s,%d", hex.EncodeToString(w), 5000)
	}
	in.WriteByte('\n')
	size := in.Len() / n / 2
	start := time.Now()
	cmd := oracleWithin(t, time.Minute, "pipeline")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "|")
	if len(got) != n {
		t.Fatalf("%d outcomes for %d queries: %.300s", len(got), n, out)
	}
	for i, name := range names {
		m := new(dns.Msg)
		if err := m.Unpack(sent[name]); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := "ok " + repack(m); got[i] != want {
			t.Errorf("%s: want %.100s\n got %.100s", name, want, got[i])
		}
	}
	t.Logf("%d queries of about %d octets, replies of %d, in %v", n, size, len(sent[names[0]]), time.Since(start))
}
