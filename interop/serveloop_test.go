package interop

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A server loop's configuration, as the oracle's serve-loop takes it:
// 0 is miekg's default.
type loopConfig struct {
	network                         string
	maxQueries, readMs, idleMs, udp int
	// Blood's max_queued and workers (miekg has neither).
	maxQueued, workers int
}

// A long-running server under test.
type loopSide struct {
	addr string
	// The next handler's line: "ok <ops>" or "fail <ops>".
	line func() (string, error)
	// Shut down with a deadline of ms (0: none), then again; the two
	// results and what serving returned, one line each.
	shutdown func(ms int) string
}

// respondScript's line in the loop oracle's form.
func loopLine(served string) string {
	if strings.HasPrefix(served, "fail - - ") {
		return "fail " + strings.TrimPrefix(served, "fail - - ")
	}
	f := strings.SplitN(served, " ", 4)
	return "ok " + f[3]
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

// miekg's dns.Server with the config, on ActivateAndServe.
func miekgLoop(t *testing.T, cfg loopConfig) *loopSide {
	lines := make(chan string, 4)
	// Hijacked connections, kept reachable so no finalizer closes them
	// before the test does: miekg leaves them to the handler.
	var hijackMu sync.Mutex
	var hijacked []dns.ResponseWriter
	t.Cleanup(func() {
		hijackMu.Lock()
		defer hijackMu.Unlock()
		for _, w := range hijacked {
			_ = w.Close()
		}
	})
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) != 1 {
			lines <- "ok -"
			return
		}
		lines <- loopLine(respondScript(w, r))
		if strings.Contains(strings.Split(r.Question[0].Name, ".")[0], "h") {
			hijackMu.Lock()
			hijacked = append(hijacked, w)
			hijackMu.Unlock()
		}
	})
	srv := &dns.Server{Handler: h, MaxTCPQueries: cfg.maxQueries, UDPSize: cfg.udp}
	if cfg.readMs > 0 {
		srv.ReadTimeout = time.Duration(cfg.readMs) * time.Millisecond
	}
	if cfg.idleMs > 0 {
		idle := time.Duration(cfg.idleMs) * time.Millisecond
		srv.IdleTimeout = func() time.Duration { return idle }
	}
	var addr string
	if cfg.network == "tcp" {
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
	served := make(chan error, 1)
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { served <- srv.ActivateAndServe() }()
	<-started
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			_ = srv.Shutdown()
		}
	})
	return &loopSide{
		addr: addr,
		line: func() (string, error) {
			select {
			case l := <-lines:
				return l, nil
			case <-time.After(5 * time.Second):
				return "", errors.New("no handler run")
			}
		},
		shutdown: func(ms int) string {
			stopped = true
			stop := func() error {
				if ms == 0 {
					return srv.Shutdown()
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(ms)*time.Millisecond)
				defer cancel()
				return srv.ShutdownContext(ctx)
			}
			first := errText(stop())
			second := errText(stop())
			var end string
			select {
			case err := <-served:
				end = errText(err)
			case <-time.After(5 * time.Second):
				end = "still serving"
			}
			return fmt.Sprintf("shutdown %s %s\nserved %s", first, second, end)
		},
	}
}

// The Blood oracle's serve-loop: a dns.Server with the config.
func bloodLoop(t *testing.T, cfg loopConfig) *loopSide {
	cmd := oracleWithin(t, time.Minute, "serve-loop", cfg.network, strconv.Itoa(cfg.maxQueries), strconv.Itoa(cfg.readMs), strconv.Itoa(cfg.idleMs), strconv.Itoa(cfg.udp), strconv.Itoa(cfg.maxQueued), strconv.Itoa(cfg.workers))
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			in.Close()
			_ = cmd.Wait()
		}
	})
	out := bufio.NewReader(pipe)
	port, err := out.ReadString('\n')
	if err != nil {
		t.Fatal(err, logs.String())
	}
	next := func() (string, error) {
		l, err := out.ReadString('\n')
		if err != nil {
			err = fmt.Errorf("%v: %s", err, logs.String())
		}
		return strings.TrimSpace(l), err
	}
	return &loopSide{
		addr: "127.0.0.1:" + strings.TrimSpace(port),
		line: next,
		shutdown: func(ms int) string {
			fmt.Fprintf(in, "shutdown %d\n", ms)
			a, _ := next()
			b, _ := next()
			in.Close()
			waited = true
			if err := cmd.Wait(); err != nil {
				t.Error(err, logs.String())
			}
			return a + "\n" + b
		},
	}
}

// A miekg client connection to a loop side.
type loopClient struct {
	t   *testing.T
	s   *loopSide
	net string
	co  *dns.Conn
}

func (c *loopClient) dial() {
	if c.co != nil {
		c.co.Close()
	}
	nc, err := net.Dial(c.net, c.s.addr)
	if err != nil {
		c.t.Fatal(err)
	}
	c.co = &dns.Conn{Conn: nc}
}

func (c *loopClient) send(wire []byte) {
	if _, err := c.co.Write(wire); err != nil {
		c.t.Fatal(err)
	}
}

func (c *loopClient) recv() ([]byte, error) {
	_ = c.co.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 65535)
	n, err := c.co.Read(buf)
	return buf[:n], err
}

// "eof" if the server closes the connection within d, else what the
// read got.
func (c *loopClient) end(d time.Duration) string {
	_ = c.co.SetReadDeadline(time.Now().Add(d))
	n, err := c.co.Conn.Read(make([]byte, 1))
	switch {
	case n == 0 && err == io.EOF:
		return "eof"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "open"
	}
	return fmt.Sprintf("read %d %v", n, err)
}

// A query over 512 octets (a TXT record in the additional section): cut
// at the default UDPSize it gets FORMERR.
func loopOversize(id uint16) []byte {
	q := new(dns.Msg).SetQuestion("ocut.respond.example.", dns.TypeA)
	q.Id = id
	chunk := strings.Repeat("a", 250)
	q.Extra = append(q.Extra, &dns.TXT{Hdr: dns.RR_Header{Name: "ocut.respond.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{chunk, chunk, chunk}})
	wire, err := q.Pack()
	if err != nil {
		panic(err)
	}
	return wire
}

// An UPDATE, answered NOTIMP by the accept check.
func loopProbe() []byte {
	q := new(dns.Msg).SetQuestion("probe.respond.example.", dns.TypeA)
	q.Opcode = dns.OpcodeUpdate
	wire, err := q.Pack()
	if err != nil {
		panic(err)
	}
	return wire
}

// One run's transcript: an event per line.
type loopRun struct {
	events []string
	// Events that only differ by the hijack divergence (Blood closes a
	// hijacked connection, miekg leaves it to the handler).
	hijacks int
}

func (r *loopRun) add(format string, a ...any) {
	r.events = append(r.events, fmt.Sprintf(format, a...))
}

// The corpus over one long-running server: a miekg dns.Client
// exchange, then each case on a miekg dns.Conn, with its handler line
// and replies; at times an oversize query (UDP) or a frame under 12
// octets (TCP, a query unanswered). Over TCP a connection ends after c,
// after h and after maxQueries queries; then the shutdown's results.
func loopCorpus(t *testing.T, s *loopSide, cfg loopConfig, r *rand.Rand, cases []respondCase) *loopRun {
	run := &loopRun{}
	ex := &dns.Client{Net: cfg.network, Timeout: 5 * time.Second}
	q := new(dns.Msg).SetQuestion("om.respond.example.", dns.TypeA)
	if reply, _, err := ex.Exchange(q, s.addr); err != nil {
		run.add("exchange %v", err)
	} else {
		run.add("exchange %s %v", dns.RcodeToString[reply.Rcode], reply.Answer)
	}
	if l, err := s.line(); err != nil {
		t.Fatal(err)
	} else {
		run.add("line %s", l)
	}
	limit := cfg.maxQueries
	if limit == 0 {
		limit = 128
	}
	c := &loopClient{t: t, s: s, net: cfg.network}
	c.dial()
	defer func() { c.co.Close() }()
	queries := 0
	// Whether the last query sent draws nothing (a response, ignored).
	unanswered := false
	for i, k := range cases {
		if cfg.network == "udp" && r.Intn(10) == 0 {
			c.send(loopOversize(uint16(i)))
			reply, err := c.recv()
			run.add("%d oversize %x %v", i, reply, err)
		}
		if cfg.network == "tcp" && r.Intn(12) == 0 {
			c.send([]byte{1, 2, 3})
			queries++
			run.add("%d short", i)
			if queries == limit {
				run.add("%d limit %s", i, c.end(5*time.Second))
				c.dial()
				queries = 0
			}
		}
		c.send(k.wire)
		queries++
		unanswered = k.kind == "ignore"
		writes := 0
		line := ""
		switch k.kind {
		case "notimp":
			writes = 1
		case "accept":
			var err error
			if line, err = s.line(); err != nil {
				t.Fatalf("case %d: %v", i, err)
			}
			writes = respondWrites(k.script, "accept 0 0 "+strings.SplitN(line, " ", 2)[1])
		}
		run.add("%d %s %s", i, k.kind, line)
		for ; writes > 0; writes-- {
			reply, err := c.recv()
			if err != nil {
				t.Fatalf("case %d %q %s: %v", i, k.script, line, err)
			}
			run.add("%d reply %x", i, reply)
		}
		if cfg.network != "tcp" {
			continue
		}
		hijacked := k.kind == "accept" && strings.Contains(k.script, "h")
		closed := k.kind == "accept" && strings.Contains(k.script, "c")
		switch {
		case hijacked && !closed:
			// Blood: "eof"; miekg: "open" (or "eof" after a GC).
			run.add("%d hijacked %s", i, c.end(300*time.Millisecond))
			run.hijacks++
		case closed:
			run.add("%d closed %s", i, c.end(5*time.Second))
		case queries == limit:
			run.add("%d limit %s", i, c.end(5*time.Second))
		default:
			continue
		}
		c.dial()
		queries = 0
	}
	// An idle connection the shutdown closes.
	if cfg.network == "tcp" && queries == 0 {
		c.send(cases[0].wire)
		queries++
		unanswered = cases[0].kind == "ignore"
		if cases[0].kind == "accept" {
			_, _ = s.line()
		}
		for k := respondWrites(cases[0].script, "accept 0 0 -"); k > 0; k-- {
			_, _ = c.recv()
		}
	}
	if cfg.network == "tcp" && unanswered {
		// The ignored query may still be unread at the shutdown's close
		// (in miekg too), which then sends a reset, not a FIN: an
		// answered probe makes sure it was read.
		c.send(loopProbe())
		if _, err := c.recv(); err != nil {
			t.Fatalf("probe: %v", err)
		}
	}
	run.add("%s", s.shutdown(2000))
	if cfg.network == "tcp" {
		run.add("after shutdown %s", c.end(5*time.Second))
	}
	return run
}

// How long the server takes to close a connection: dialled and sent
// nothing (the read timeout), and after one answered query (the idle
// timeout), bucketed by the configured timeouts.
func loopTimeouts(t *testing.T, s *loopSide, cfg loopConfig) []string {
	// 0.8x-1.4x of each timeout, so a deadline put off by a partial
	// frame (idle/2+idle, or idle/2+read) lands in another bucket.
	bucket := func(d time.Duration) string {
		ms := int(d / time.Millisecond)
		switch {
		case ms < cfg.readMs*4/5:
			return "before read timeout"
		case ms < cfg.readMs*7/5:
			return "at read timeout"
		case ms < cfg.idleMs*4/5:
			return "between"
		case ms < cfg.idleMs*7/5:
			return "at idle timeout"
		}
		return "after idle timeout"
	}
	var out []string
	c := &loopClient{t: t, s: s, net: "tcp"}
	c.dial()
	start := time.Now()
	out = append(out, "silent "+c.end(5*time.Second)+" "+bucket(time.Since(start)))
	// A slowloris: a byte every read/3 does not put the deadline off.
	c.dial()
	start = time.Now()
	stop := make(chan struct{})
	trickled := make(chan struct{})
	go func(co net.Conn) {
		defer close(trickled)
		// A 200-octet frame, never finished.
		frame := append([]byte{0, 200}, make([]byte, 38)...)
		for i := range frame {
			if _, err := co.Write(frame[i : i+1]); err != nil {
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Duration(cfg.readMs/3) * time.Millisecond):
			}
		}
	}(c.co.Conn)
	end := c.end(5 * time.Second)
	if strings.HasSuffix(end, "connection reset by peer") {
		// A byte sent just after the close draws a reset instead.
		end = "eof"
	}
	out = append(out, "trickle "+end+" "+bucket(time.Since(start)))
	close(stop)
	<-trickled
	c.dial()
	q := new(dns.Msg).SetQuestion("om.respond.example.", dns.TypeA)
	wire, _ := q.Pack()
	c.send(wire)
	if _, err := c.recv(); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if _, err := s.line(); err != nil {
		t.Fatal(err)
	}
	out = append(out, "answered "+c.end(5*time.Second)+" "+bucket(time.Since(start)))
	// A frame begun idle/2 after an answer and not finished: the idle
	// deadline from the answer still applies.
	c.dial()
	c.send(wire)
	if _, err := c.recv(); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	_, _ = s.line()
	time.Sleep(time.Duration(cfg.idleMs/2) * time.Millisecond)
	_, _ = c.co.Conn.Write([]byte{0, 40, 1})
	out = append(out, "partial "+c.end(5*time.Second)+" "+bucket(time.Since(start)))
	c.co.Close()
	out = append(out, s.shutdown(0))
	return out
}

// A long-running Blood dns.Server against miekg's, with a miekg client:
// the same handler lines and replies byte for byte over UDP (an
// oversize query cut to UDPSize gets FORMERR) and TCP (several queries
// per connection, frames under 12 octets counted, closed after c and
// after MaxTCPQueries), the same read and idle timeouts, and the same
// shutdown: nil, then "dns: server not started", and idle connections
// closed. A hijacked connection is the one bucket: Blood closes it,
// miekg leaves it open to the handler.
func testServerLoop(t *testing.T, seed int64) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			r := rand.New(rand.NewSource(seed))
			cfg := loopConfig{network: network}
			if network == "tcp" {
				cfg.maxQueries = 2 + r.Intn(5)
			}
			cases := respondCorpus(r, network, 120)
			sub := r.Int63()
			want := loopCorpus(t, miekgLoop(t, cfg), cfg, rand.New(rand.NewSource(sub)), cases)
			got := loopCorpus(t, bloodLoop(t, cfg), cfg, rand.New(rand.NewSource(sub)), cases)
			if len(got.events) != len(want.events) {
				t.Fatalf("Blood %d events, miekg %d:\nBlood %q\nmiekg %q", len(got.events), len(want.events), got.events, want.events)
			}
			for i := range want.events {
				g, w := got.events[i], want.events[i]
				if strings.Contains(w, " hijacked ") {
					// Exactly: Blood closes the conn, miekg leaves it open
					// to the handler (which holds it till Cleanup).
					if !strings.HasSuffix(g, " hijacked eof") || !strings.HasSuffix(w, " hijacked open") {
						t.Errorf("event %d: Blood %q, miekg %q", i, g, w)
					}
					continue
				}
				if g != w {
					t.Errorf("event %d: Blood %q, miekg %q", i, g, w)
				}
			}
			count := func(kind string) int {
				n := 0
				for _, e := range want.events {
					if strings.Contains(e, kind) {
						n++
					}
				}
				return n
			}
			t.Logf("max queries %d, %d events: %d oversize, %d short, %d at the limit, %d closed, %d hijacked", cfg.maxQueries, len(want.events), count(" oversize "), count(" short"), count(" limit eof"), count(" closed eof"), want.hijacks)
		})
	}
	t.Run("timeouts", func(t *testing.T) {
		cfg := loopConfig{network: "tcp", maxQueries: -1, readMs: 300, idleMs: 1200}
		want := loopTimeouts(t, miekgLoop(t, cfg), cfg)
		got := loopTimeouts(t, bloodLoop(t, cfg), cfg)
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("Blood %q\nmiekg %q", got, want)
		}
		expect := []string{"silent eof at read timeout", "trickle eof at read timeout", "answered eof at idle timeout", "partial eof at idle timeout", "shutdown ok dns: server not started\nserved ok"}
		if strings.Join(want, "|") != strings.Join(expect, "|") {
			t.Errorf("miekg %q, expected %q", want, expect)
		}
		t.Logf("%q", want)
	})
}

func TestServerLoop(t *testing.T) { testServerLoop(t, 1) }
