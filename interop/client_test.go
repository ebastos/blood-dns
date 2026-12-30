package interop

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A clientCase is a miekg Client exchange and what the server sends back
// for its query's ID.
type clientCase struct {
	kind                       string
	net                        string // miekg's Client.Net
	addr                       string
	udpSize                    uint16
	timeout, dial, read, write int    // milliseconds
	via                        string // "once" for Exchange, "conn" for Dial and ExchangeWithConn
	preset                     uint16 // for "conn": the Conn's UDPSize, set after Dial
	query                      *dns.Msg
	replies                    [][]byte      // written in turn (miekg's server frames each over TCP)
	delay                      time.Duration // before the first reply
	// A context (ExchangeContext, or ExchangeWithConnContext after Dial),
	// if either is 0 or more: its deadline, and when it is cancelled, in
	// milliseconds from its start (0: before the exchange).
	ctxDeadline, cancel int
}

// context is c's context, if it has one, and its release.
func (c *clientCase) context() (context.Context, func()) {
	if c.ctxDeadline < 0 && c.cancel < 0 {
		return nil, func() {}
	}
	ctx, stop := context.Background(), func() {}
	if c.ctxDeadline >= 0 {
		ctx, stop = context.WithDeadline(ctx, time.Now().Add(ms(c.ctxDeadline)))
	}
	if c.cancel < 0 {
		return ctx, stop
	}
	ctx, cancel := context.WithCancel(ctx)
	if c.cancel == 0 {
		cancel()
		return ctx, stop
	}
	timer := time.AfterFunc(ms(c.cancel), cancel)
	return ctx, func() { timer.Stop(); cancel(); stop() }
}

// clientServers are miekg servers, UDP and TCP on one port, on 127.0.0.1
// and (if it can) on [::1], answering each query by its ID.
type clientServers struct {
	mu      sync.Mutex
	scripts map[uint16]*clientCase
	v4, v6  string // v6 is "" without IPv6
	closed  string // a port that refuses UDP and TCP (closedPort)
	hang    string // a TCP port whose connects hang (hangPort)
}

func (s *clientServers) script(id uint16) *clientCase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scripts[id]
}

func (s *clientServers) serve(t *testing.T, family, host string) string {
	tcp, err := net.Listen("tcp"+family, net.JoinHostPort(host, "0"))
	if err != nil {
		return ""
	}
	udp, err := net.ListenPacket("udp"+family, tcp.Addr().String())
	if err != nil {
		tcp.Close()
		return ""
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		c := s.script(q.Id)
		if c == nil {
			return
		}
		time.Sleep(c.delay)
		for _, r := range c.replies {
			// A client that timed out may be gone.
			w.Write(r)
		}
	})
	for _, srv := range []*dns.Server{{Listener: tcp, Handler: handler}, {PacketConn: udp, Handler: handler}} {
		// Shutdown fails on a server not yet started, so wait for it.
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go srv.ActivateAndServe()
		<-started
		t.Cleanup(func() { srv.Shutdown() })
	}
	return tcp.Addr().String()
}

func startClientServers(t *testing.T) *clientServers {
	s := &clientServers{scripts: map[uint16]*clientCase{}}
	if s.v4 = s.serve(t, "4", "127.0.0.1"); s.v4 == "" {
		t.Fatal("no 127.0.0.1 servers")
	}
	s.v6 = s.serve(t, "6", "::1")
	s.closed = closedPort(t)
	s.hang = hangPort(t)
	return s
}

// mapped is addr's IPv4 address as IPv4-mapped IPv6.
func mapped(addr string) string {
	host, port, _ := net.SplitHostPort(addr)
	return net.JoinHostPort("::ffff:"+host, port)
}

// buffer is the UDP buffer miekg's ExchangeWithConn reads c's reply into.
func (c *clientCase) buffer() int {
	size := c.udpSize
	if c.via == "conn" {
		size = c.preset
	}
	opt := c.query.IsEdns0()
	if opt != nil && opt.UDPSize() >= dns.MinMsgSize {
		size = opt.UDPSize()
	}
	if opt == nil && c.udpSize >= dns.MinMsgSize {
		size = c.udpSize
	}
	return max(int(size), dns.MinMsgSize)
}

func (c *clientCase) reply(r *rand.Rand, id uint16, size int) []byte {
	q := c.query.Copy()
	q.Id = id
	return connReply(r, q, size)
}

var clientNets = []string{"", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"}

func clientCorpus(r *rand.Rand, s *clientServers, n int) []*clientCase {
	var cases []*clientCase
	for i := 0; i < n; i++ {
		id := uint16(i + 1)
		q := new(dns.Msg).SetQuestion(fmt.Sprintf("q%d.example.", r.Intn(1000)), []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeMX}[r.Intn(4)])
		q.Id = id
		if r.Intn(2) == 0 {
			q.SetEdns0(connUDPSizes[r.Intn(len(connUDPSizes))], r.Intn(2) == 0)
		}
		c := &clientCase{kind: "reply", net: clientNets[r.Intn(len(clientNets))], query: q, via: []string{"once", "conn"}[r.Intn(2)], ctxDeadline: -1, cancel: -1}
		c.udpSize = connUDPSizes[r.Intn(len(connUDPSizes))]
		c.preset = connUDPSizes[r.Intn(len(connUDPSizes))]
		// Any of the timeouts but read do not end these exchanges.
		c.dial = []int{0, 1000, 3000}[r.Intn(3)]
		c.write = []int{0, 1000, 3000}[r.Intn(3)]
		c.read = []int{0, 1000, 3000}[r.Intn(3)]
		if r.Intn(3) == 0 {
			c.timeout = []int{1000, 3000}[r.Intn(2)]
		}
		// The address in the net's family: IPv4 (or IPv4-mapped, which Go
		// dials as IPv4), or IPv6.
		v6 := strings.HasSuffix(c.net, "6") || (!strings.HasSuffix(c.net, "4") && s.v6 != "" && r.Intn(3) == 0)
		switch {
		case v6 && s.v6 != "":
			c.addr = s.v6
		case v6:
			c.net = strings.TrimSuffix(c.net, "6")
			c.addr = s.v4
		case r.Intn(4) == 0:
			c.addr = mapped(s.v4)
		default:
			c.addr = s.v4
		}
		udp := !strings.HasPrefix(c.net, "tcp")
		max := 8000 // macOS's default UDP datagram limit is 9216
		if !udp {
			max = 65535
		}
		size := r.Intn(1500)
		if r.Intn(4) == 0 {
			size = r.Intn(max)
		}
		switch k := r.Intn(46); {
		case i < 8:
			// The buffer's edges over a Conn whose UDPSize is larger: a
			// udp_size or OPT size of exactly 512 sets it, a smaller OPT
			// size keeps it, and udp_size does not apply with an OPT.
			c.kind = "buffer edge"
			c.net, c.addr, c.via, c.preset, c.udpSize = "udp", s.v4, "conn", 4096, 512
			q.Extra = nil
			switch i / 2 {
			case 1:
				q.SetEdns0(511, false)
			case 2:
				c.udpSize = 0
				q.SetEdns0(512, false)
			case 3:
				c.udpSize = 1232
				q.SetEdns0(511, false)
			}
			c.replies = [][]byte{clientExact(q, c.buffer()+i%2)}
		case k >= 44:
			// A TCP dial that hangs, to its context's deadline or until
			// the context is cancelled.
			c.kind = "ctx dial"
			c.net, c.addr, c.via = "tcp4", s.hang, "once"
			if r.Intn(2) == 0 {
				c.ctxDeadline = 50
			} else {
				c.cancel = 50
			}
		case k >= 42:
			// A context's deadline, past, before a delayed reply or after
			// it, under the read timeout or over it.
			c.kind = "ctx deadline"
			c.delay = 100 * time.Millisecond
			c.replies = [][]byte{c.reply(r, id, size)}
			c.ctxDeadline = []int{0, 30, 400, 400}[r.Intn(4)]
			c.read = []int{0, 0, 30}[r.Intn(3)]
		case k >= 40:
			// A context cancelled before the exchange or during it, with
			// a prompt reply, a delayed one, or none.
			c.kind = "ctx canceled"
			// The margins keep a prompt reply well before the cancel and a
			// delayed one well after it, under load too.
			c.cancel = []int{0, 100}[r.Intn(2)]
			c.read = 600
			switch r.Intn(3) {
			case 0:
				c.replies = [][]byte{c.reply(r, id, size)}
			case 1:
				c.delay = 300 * time.Millisecond
				c.replies = [][]byte{c.reply(r, id, size)}
			}
		case k < 14:
			c.replies = [][]byte{c.reply(r, id, size)}
		case k < 18:
			// A reply of exactly the UDP buffer, or one more octet: cut.
			c.kind = "buffer edge"
			n := 512
			if udp && c.buffer() <= max {
				n = c.buffer()
			}
			c.replies = [][]byte{clientExact(q, n+r.Intn(2))}
		case k < 20:
			// miekg's UDP exchange skips it; over TCP it is ErrId.
			c.kind = "other id first"
			c.replies = [][]byte{c.reply(r, id^0x8000, 100), c.reply(r, id, size)}
		case k < 22:
			// Undecodable: miekg fails it, and Blood's UDP exchange skips
			// it by its ID before decoding (a bucket); over TCP both fail.
			c.kind = "garbage other id first"
			w := c.reply(r, id^0x8000, 100)
			c.replies = [][]byte{w[:12+r.Intn(len(w)-12)], c.reply(r, id, 100)}
		case k < 24:
			// The question is not checked.
			c.kind = "other question"
			o := new(dns.Msg).SetQuestion("other.example.", dns.TypeNS)
			o.Id = id
			c.replies = [][]byte{connReply(r, o, size)}
		case k < 26:
			c.kind = "other id only"
			c.replies = [][]byte{c.reply(r, id+1, size)}
			// Over UDP the exchange waits out the read timeout, so keep it
			// short; over TCP the reply fails at once, so leave room for a
			// loaded machine.
			c.read, c.timeout = 50, 0
			if !udp {
				c.read = 1000
			}
		case k < 28:
			// A delayed reply, within the read timeout or past it, which
			// Timeout overrides.
			c.kind = "delay"
			c.delay = 100 * time.Millisecond
			c.replies = [][]byte{c.reply(r, id, size)}
			c.read = []int{0, 30, 400}[r.Intn(3)]
			c.timeout = []int{0, 0, 30, 400}[r.Intn(4)]
		case k < 29:
			c.kind = "silent"
			c.read = 30 + r.Intn(50)
			c.timeout = []int{0, 0, 60}[r.Intn(3)]
		case k < 30:
			// An undecodable reply ends the exchange, over UDP too.
			c.kind = "cut"
			w := c.reply(r, id, size)
			c.replies = [][]byte{w[:12+r.Intn(len(w)-11)], c.reply(r, id, 100)}
		case k < 31:
			c.kind = "tsig query"
			q.SetTsig("testkey.", dns.HmacSHA256, 300, time.Now().Unix())
			c.replies = [][]byte{c.reply(r, id, size)}
		case k < 32:
			c.kind = "tsig reply"
			m := new(dns.Msg).SetReply(q)
			m.SetTsig("testkey.", dns.HmacSHA256, 300, time.Now().Unix())
			w, _, err := dns.TsigGenerate(m, connSecret, "", false)
			if err != nil {
				panic(err)
			}
			c.replies = [][]byte{w}
		case k < 34:
			c.kind = "refused"
			c.net, c.addr = strings.TrimSuffix(c.net, "6"), s.closed
			c.read, c.timeout = 300, 0
		case k < 37:
			// An address outside the net's family.
			c.kind = "family"
			switch r.Intn(5) {
			case 0:
				c.net, c.addr = []string{"udp6", "tcp6"}[r.Intn(2)], s.v4
			case 1:
				c.net, c.addr = []string{"udp6", "tcp6"}[r.Intn(2)], mapped(s.v4)
			default:
				c.net, c.addr = []string{"udp4", "tcp4"}[r.Intn(2)], "[::1]:53"
				if s.v6 != "" {
					c.addr = s.v6
				}
			}
		default:
			// Go's networks a DNS client does not take.
			c.kind = "unknown net"
			c.net = []string{"UDP", "Tcp", "ip", "udp46", "tcp5", "dns", " udp", "udp "}[r.Intn(8)]
		}
		cases = append(cases, c)
	}
	return cases
}

// clientExact is connExact, made faster: whole strings first.
func clientExact(q *dns.Msg, n int) []byte {
	m := new(dns.Msg).SetReply(q)
	txt := &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}}
	for i := 0; i < (n-300)/256; i++ {
		txt.Txt = append(txt.Txt, strings.Repeat("x", 255))
	}
	txt.Txt = append(txt.Txt, "")
	m.Answer = []dns.RR{txt}
	m.Compress = false
	for m.Len() < n {
		if last := txt.Txt[len(txt.Txt)-1]; len(last) < 255 {
			txt.Txt[len(txt.Txt)-1] = last + "x"
		} else {
			txt.Txt = append(txt.Txt, "")
		}
	}
	w, err := m.Pack()
	if err != nil || len(w) != n {
		panic(fmt.Sprint(len(w), err))
	}
	return w
}

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }

// clientWant is miekg's outcome for c, in the oracle's terms (see
// connWant), with "dns: id mismatch" for ErrId and Go's "unknown
// network" and "no suitable address found".
func clientWant(c *clientCase) string {
	cl := &dns.Client{Net: c.net, UDPSize: c.udpSize, Timeout: ms(c.timeout), DialTimeout: ms(c.dial), ReadTimeout: ms(c.read), WriteTimeout: ms(c.write)}
	var m *dns.Msg
	var rtt time.Duration
	var err error
	if c.via == "once" {
		if ctx, stop := c.context(); ctx != nil {
			m, rtt, err = cl.ExchangeContext(ctx, c.query, c.addr)
			stop()
		} else {
			m, rtt, err = cl.Exchange(c.query, c.addr)
		}
	} else {
		var co *dns.Conn
		if co, err = cl.Dial(c.addr); err == nil {
			co.UDPSize = c.preset
			if ctx, stop := c.context(); ctx != nil {
				m, rtt, err = cl.ExchangeWithConnContext(ctx, c.query, co)
				stop()
			} else {
				m, rtt, err = cl.ExchangeWithConn(c.query, co)
			}
			co.Close()
		}
	}
	if err != nil {
		return clientErr(m, err)
	}
	m.Compress = false
	w, err := m.Pack()
	if err != nil {
		return "repack " + err.Error()
	}
	if rtt <= 0 {
		return "ok rtt0"
	}
	return "ok " + hex.EncodeToString(w)
}

var goErrTexts = map[string]string{}

func clientErr(m *dns.Msg, err error) string {
	var unknown net.UnknownNetworkError
	var addr *net.AddrError
	switch {
	case err == dns.ErrId:
		return err.Error()
	case errors.Is(err, context.Canceled):
		// Go's net: "dial udp ...: operation was canceled".
		goErrTexts["canceled"] = err.Error()
		return "operation was canceled"
	case errors.Is(err, context.DeadlineExceeded):
		// Go's net: a dial past its context's deadline.
		return "i/o timeout"
	case errors.As(err, &unknown):
		goErrTexts["unknown network"] = err.Error()
		return "unknown network"
	case errors.As(err, &addr) && addr.Err == "no suitable address found":
		goErrTexts[addr.Err] = err.Error()
		return addr.Err
	}
	return connErr(m, err)
}

func TestClient(t *testing.T) { testClient(t, 61) }

func testClient(t *testing.T, seed int64) {
	s := startClientServers(t)
	r := rand.New(rand.NewSource(seed))
	cases := clientCorpus(r, s, 300)
	s.mu.Lock()
	for _, c := range cases {
		s.scripts[c.query.Id] = c
	}
	s.mu.Unlock()
	wants := make([]string, len(cases))
	var in bytes.Buffer
	for i, c := range cases {
		// Pack first: miekg's failed WriteMsg drops a TSIG record from it.
		q, err := c.query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&in, "%s\t%s\t%d\t%d\t%d\t%d\t%d\t%x\t%s\t%d\t%d\t%d\n", c.net, c.addr, c.udpSize, c.timeout, c.dial, c.read, c.write, q, c.via, c.preset, c.ctxDeadline, c.cancel)
		wants[i] = clientWant(c)
	}
	cmd := oracleWithin(t, time.Minute, "client")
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
		got, want := rows[i], wants[i]
		ok := got == want
		udp := !strings.HasPrefix(c.net, "tcp")
		switch {
		case c.kind == "garbage other id first" && udp && want == "unpack":
			// Blood skips it by its ID before decoding: the reply after
			// it, as miekg reads it alone (miekg decodes some cuts).
			m := new(dns.Msg)
			if err := m.Unpack(c.replies[1]); err != nil {
				t.Fatal(err)
			}
			ok = got == "ok "+repack(m)
			want = "bucket " + want
		case c.kind == "other id only" && udp && want == "unpack":
			// Cut by the buffer: Blood skips it by its ID, and times out.
			ok = got == "i/o timeout"
			want = "bucket " + want
		case c.kind == "ctx canceled" && !(c.via == "once" && c.cancel == 0) && (c.cancel == 0 || len(c.replies) == 0 || c.delay > 0):
			// miekg's ExchangeWithConnContext and its reads take only a
			// context's deadline; Blood's fail on its scope's cancellation
			// (API.md).
			ok = got == "operation was canceled"
			want = "bucket " + want
		case want == "unpack":
			// Unpack errors differ in kind and text (API.md).
			ok = strings.HasPrefix(got, "unpack ")
		case want == "refused":
			// std's text for ECONNREFUSED.
			ok = got == "io Connection refused"
		}
		if !ok {
			t.Errorf("%s net %q %s via %s udp_size %d preset %d timeouts %d/%d/%d/%d ctx %d/%d: want %.200s\n got %.200s", c.kind, c.net, c.addr, c.via, c.udpSize, c.preset, c.timeout, c.dial, c.read, c.write, c.ctxDeadline, c.cancel, want, got)
		}
		label := want
		if strings.HasPrefix(want, "ok ") {
			label = "ok"
		} else if strings.HasPrefix(want, "bucket ok ") {
			label = "bucket ok"
		}
		counts[c.kind+": "+label]++
	}
	t.Logf("%d cases, IPv6 %t: %v", len(cases), s.v6 != "", counts)
	t.Logf("Go's texts: %q", goErrTexts)
}
