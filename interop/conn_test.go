package interop

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A connCase is a query to send over a Conn and what the server sends
// back for its ID.
type connCase struct {
	net      string // "udp" or "tcp"
	addr     string
	udpSize  uint16
	deadline time.Duration
	query    *dns.Msg
	kind     string
	reply    []byte // written as one message (miekg's server frames it over TCP)
	silent   bool   // no reply
	raw      []byte // the raw TCP listener writes these octets and closes
	split    []int  // offsets in raw to pause at, so the client reads in parts
}

const connSecret = "pRZgBrBvI4NAHZYhxmhs/Q=="

// connServers are a miekg server (UDP and TCP on one port) and a raw TCP
// listener, answering each query by its ID from the scripts.
type connServers struct {
	mu      sync.Mutex
	scripts map[uint16]*connCase
	queries map[uint16][][]byte // the raw listener's queries, by ID, as read
	addr    string              // the miekg servers
	rawAddr string              // the raw TCP listener
	closed  string              // a port nothing listens on, UDP or TCP
}

func (s *connServers) script(id uint16) *connCase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scripts[id]
}

func startConnServers(t *testing.T) *connServers {
	s := &connServers{scripts: map[uint16]*connCase{}, queries: map[uint16][][]byte{}}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s.addr = tcp.Addr().String()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		c := s.script(q.Id)
		if c == nil || c.silent {
			return
		}
		if _, err := w.Write(c.reply); err != nil {
			t.Errorf("server write %s: %v", c.kind, err)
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
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	s.rawAddr = raw.Addr().String()
	go func() {
		for {
			conn, err := raw.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				// A client that never writes, or never reads, does not
				// hold the goroutine.
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				var n uint16
				if binary.Read(conn, binary.BigEndian, &n) != nil {
					return
				}
				q := make([]byte, n)
				if _, err := io.ReadFull(conn, q); err != nil || n < 2 {
					return
				}
				id := binary.BigEndian.Uint16(q)
				s.mu.Lock()
				s.queries[id] = append(s.queries[id], q)
				s.mu.Unlock()
				if c := s.script(id); c != nil {
					from := 0
					for _, at := range c.split {
						conn.Write(c.raw[from:at])
						time.Sleep(20 * time.Millisecond)
						from = at
					}
					conn.Write(c.raw[from:])
				}
			}()
		}
	}()
	// A port with no listener, UDP or TCP: the port spaces are
	// separate, so bind both on one port, note it, close both.
	for s.closed == "" {
		free, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if u, err := net.ListenPacket("udp4", free.Addr().String()); err == nil {
			s.closed = free.Addr().String()
			u.Close()
		}
		free.Close()
	}
	return s
}

func connRR(r *rand.Rand, name string) dns.RR {
	hdr := dns.RR_Header{Name: name, Class: dns.ClassINET, Ttl: uint32(r.Intn(1000))}
	switch r.Intn(4) {
	case 0:
		hdr.Rrtype = dns.TypeA
		return &dns.A{Hdr: hdr, A: net.IPv4(192, 0, 2, byte(r.Intn(256)))}
	case 1:
		hdr.Rrtype = dns.TypeAAAA
		return &dns.AAAA{Hdr: hdr, AAAA: net.ParseIP(fmt.Sprintf("2001:db8::%x", r.Intn(65536)))}
	case 2:
		hdr.Rrtype = dns.TypeMX
		return &dns.MX{Hdr: hdr, Preference: uint16(r.Intn(100)), Mx: fmt.Sprintf("mx%d.%s", r.Intn(50), name)}
	default:
		hdr.Rrtype = dns.TypeTXT
		var txt []string
		for i := 0; i <= r.Intn(4); i++ {
			txt = append(txt, strings.Repeat(string(rune('a'+r.Intn(26))), r.Intn(256)))
		}
		return &dns.TXT{Hdr: hdr, Txt: txt}
	}
}

// connReply is a reply to q of about size octets, or fewer.
func connReply(r *rand.Rand, q *dns.Msg, size int) []byte {
	m := new(dns.Msg).SetReply(q)
	if r.Intn(3) == 0 {
		m.SetEdns0(uint16(512+r.Intn(4000)), r.Intn(2) == 0)
	}
	// Capped uncompressed, so that the oracle's uncompressed repack fits
	// in 65535 octets.
	compress := r.Intn(2) == 0
	m.Compress = false
	for {
		m.Answer = append(m.Answer, connRR(r, q.Question[0].Name))
		if m.Len() > size {
			m.Answer = m.Answer[:len(m.Answer)-1]
			break
		}
	}
	m.Compress = compress
	wire, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return wire
}

// connExact is a reply to q of exactly n octets, uncompressed, its last
// record a TXT that ends at octet n.
func connExact(q *dns.Msg, n int) []byte {
	m := new(dns.Msg).SetReply(q)
	txt := &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{""}}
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

var connUDPSizes = []uint16{0, 1, 100, 511, 512, 513, 1232, 1400, 4096, 8000, 65535}

func connCorpus(r *rand.Rand, s *connServers, n int) []*connCase {
	var cases []*connCase
	for i := 0; i < n; i++ {
		id := uint16(i + 1)
		q := new(dns.Msg).SetQuestion(fmt.Sprintf("q%d.example.", r.Intn(1000)), []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeMX}[r.Intn(4)])
		q.Id = id
		if r.Intn(4) == 0 {
			q.SetEdns0(uint16(r.Intn(5000)), r.Intn(2) == 0)
		}
		// A record whose names compress, and the Conn's compress flag.
		// It is small: miekg's server reads a UDP query into 512 octets.
		if r.Intn(3) == 0 {
			name := q.Question[0].Name
			q.Answer = append(q.Answer, &dns.MX{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60}, Preference: 10, Mx: "mail." + name})
		}
		q.Compress = r.Intn(2) == 0
		c := &connCase{net: []string{"udp", "tcp"}[r.Intn(2)], addr: s.addr, query: q, deadline: 2 * time.Second}
		c.udpSize = connUDPSizes[r.Intn(len(connUDPSizes))]
		if r.Intn(3) == 0 {
			c.udpSize = uint16(r.Intn(9000))
		}
		max := 9000 // macOS's default UDP datagram limit is 9216
		if c.net == "tcp" {
			max = 65535
		}
		size := r.Intn(1500)
		if r.Intn(4) == 0 {
			size = r.Intn(max)
		}
		switch k := r.Intn(40); {
		case i < 8:
			// Edge cases for the "unpack stricter" bucket: a header-only
			// reply that counts a question (as 9.9.9.9 sends REFUSED), a
			// question cut after its name or its type, and an answer
			// counted but missing.
			c.kind = "lenient"
			c.net = []string{"udp", "tcp"}[i%2]
			m := new(dns.Msg).SetReply(q)
			m.Compress = false
			w, err := m.Pack()
			if err != nil {
				panic(err)
			}
			switch i / 2 {
			case 0:
				w = w[:12]
			case 1:
				w = w[:len(w)-4]
			case 2:
				w = w[:len(w)-2]
			default:
				w[7] = 1
			}
			c.reply = w
		case i < 16:
			// Edges of the UDP buffer and the header: replies of exactly
			// 512, 1232 and 513 octets, and 11 octets.
			c.kind = "edge"
			c.net = []string{"udp", "tcp"}[i%2]
			switch i {
			case 8, 9:
				c.reply = make([]byte, 11)
				binary.BigEndian.PutUint16(c.reply, id)
			case 10:
				c.net, c.udpSize, c.reply = "udp", 0, connExact(q, 512)
			case 11:
				c.net, c.udpSize, c.reply = "udp", 1232, connExact(q, 1232)
			case 12:
				c.net, c.udpSize, c.reply = "udp", 511, connExact(q, 512)
			case 13:
				c.net, c.udpSize, c.reply = "udp", 512, connExact(q, 513)
			case 14:
				// Cut to the buffer, a whole message.
				c.net, c.udpSize, c.reply = "udp", 0, append(connExact(q, 512), make([]byte, 88)...)
			default:
				// A frame in three parts, split inside the length and
				// inside the message.
				c.kind = "parts"
				c.net, c.addr = "tcp", s.rawAddr
				w := connReply(r, q, 100+r.Intn(400))
				c.raw = binary.BigEndian.AppendUint16(nil, uint16(len(w)))
				c.raw = append(c.raw, w...)
				c.split = []int{1, 2 + len(w)/2}
			}
		case k < 20:
			c.kind = "reply"
			c.reply = connReply(r, q, size)
		case k < 25:
			// A reply cut short, mostly inside a record.
			c.kind = "cut"
			w := connReply(r, q, size)
			c.reply = w[:12+r.Intn(len(w)-11)]
		case k < 27:
			c.kind = "short"
			c.reply = make([]byte, r.Intn(12))
			r.Read(c.reply)
		case k < 29:
			c.kind = "random"
			c.reply = make([]byte, 12+r.Intn(40))
			r.Read(c.reply)
			binary.BigEndian.PutUint16(c.reply, id)
		case k < 31:
			c.kind = "tsig reply"
			m := new(dns.Msg).SetReply(q)
			m.SetTsig("testkey.", dns.HmacSHA256, 300, time.Now().Unix())
			w, _, err := dns.TsigGenerate(m, connSecret, "", false)
			if err != nil {
				panic(err)
			}
			c.reply = w
		case k < 32:
			c.kind = "tsig query"
			q.SetTsig("testkey.", dns.HmacSHA256, 300, time.Now().Unix())
			c.reply = connReply(r, q, size)
		case k < 33:
			c.kind = "silent"
			c.silent = true
			c.deadline = time.Duration(50+r.Intn(150)) * time.Millisecond
		case k < 38:
			c.kind = "framing"
			c.net, c.addr = "tcp", s.rawAddr
			w := connReply(r, q, r.Intn(600))
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(w)))
			frame = append(frame, w...)
			switch r.Intn(6) {
			case 0:
				c.raw = frame[:r.Intn(2)] // inside the length prefix
			case 1:
				c.raw = frame[:2+r.Intn(len(w))] // inside the message
			case 2:
				c.raw = append(frame, byte(r.Intn(256))) // octets after it
			case 3:
				c.raw = []byte{0, byte(r.Intn(12))} // a short length, no body
				c.raw = append(c.raw, w[:int(c.raw[1])]...)
			case 4:
				c.raw = binary.BigEndian.AppendUint16(nil, uint16(len(w)-1)) // one short
				c.raw = append(c.raw, w...)
			default:
				c.raw = frame
			}
		default:
			c.kind = "refused"
			c.addr = s.closed
		}
		cases = append(cases, c)
	}
	return cases
}

// connWant is miekg's outcome for c, in the oracle's terms: "ok" and the
// reply's uncompressed repack, an error text, or "unpack" for a reply
// miekg fails to unpack, or "refused" for a refused connection.
func connWant(c *connCase) string {
	co, err := dns.DialTimeout(c.net, c.addr, time.Second)
	if err != nil {
		return "dial " + connErr(nil, err)
	}
	defer co.Close()
	co.UDPSize = c.udpSize
	co.SetDeadline(time.Now().Add(c.deadline))
	if err := co.WriteMsg(c.query); err != nil {
		return connErr(nil, err)
	}
	m, err := co.ReadMsg()
	if err != nil {
		return connErr(m, err)
	}
	m.Compress = false
	w, err := m.Pack()
	if err != nil {
		return "repack " + err.Error()
	}
	return "ok " + hex.EncodeToString(w)
}

func connErr(m *dns.Msg, err error) string {
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "i/o timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case err == io.EOF, err == io.ErrUnexpectedEOF, err == dns.ErrShortRead, err == dns.ErrSecret:
		return err.Error()
	case m != nil:
		return "unpack"
	}
	return "other " + err.Error()
}

// received is the message c's client reads: the reply cut to the UDP
// buffer, or the TCP frame's message.
func (c *connCase) received() []byte {
	if c.raw != nil {
		if len(c.raw) < 2 {
			return nil
		}
		n := int(binary.BigEndian.Uint16(c.raw))
		return c.raw[2:min(2+n, len(c.raw))]
	}
	if c.net == "udp" {
		return c.reply[:min(len(c.reply), max(int(c.udpSize), dns.MinMsgSize))]
	}
	return c.reply
}

// miekgLenient reports whether miekg's Unpack takes p only by reading less
// than its header says: a message of only a header with nonzero counts, a
// question cut after its name or type, or fewer records than counted, the
// rest cut (miekg then drops the section, or ends where a record makes no
// progress).
func miekgLenient(p []byte) bool {
	m := new(dns.Msg)
	if len(p) < 12 || m.Unpack(p) != nil {
		return false
	}
	var counts [4]uint16
	for i := range counts {
		counts[i] = binary.BigEndian.Uint16(p[4+2*i:])
	}
	if counts != [4]uint16{uint16(len(m.Question)), uint16(len(m.Answer)), uint16(len(m.Ns)), uint16(len(m.Extra))} {
		return true
	}
	off := 12
	for range m.Question {
		_, next, err := dns.UnpackDomainName(p, off)
		if err != nil || next+4 > len(p) {
			return true
		}
		off = next + 4
	}
	return false
}

func TestConn(t *testing.T) { testConn(t, 82) }

func testConn(t *testing.T, seed int64) {
	s := startConnServers(t)
	r := rand.New(rand.NewSource(seed))
	cases := connCorpus(r, s, 400)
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
		fmt.Fprintf(&in, "%s\t%s\t%d\t%d\t%x\t%t\n", c.net, c.addr, c.udpSize, c.deadline.Milliseconds(), q, c.query.Compress)
		wants[i] = connWant(c)
	}
	cmd := oracle(t, "conn")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(cases) {
		t.Fatalf("%d rows for %d cases", len(rows), len(cases))
	}
	// Blood's unpack of each message as the client got it, for the
	// "unpack stricter" bucket.
	var frames bytes.Buffer
	for _, c := range cases {
		p := c.received()
		frames.Write(binary.BigEndian.AppendUint16(nil, uint16(len(p))))
		frames.Write(p)
	}
	cmd = oracle(t, "names-wire")
	cmd.Stdin = &frames
	out, err = cmd.Output()
	if err != nil {
		t.Fatalf("oracle names-wire: %v", err)
	}
	unpacked := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(unpacked) != len(cases) {
		t.Fatalf("%d names-wire rows for %d cases", len(unpacked), len(cases))
	}
	counts := map[string]int{}
	for i, c := range cases {
		got, want := rows[i], wants[i]
		ok := got == want
		switch {
		case want == "unpack":
			// Unpack errors differ in kind and text (README).
			ok = strings.HasPrefix(got, "unpack ")
		case want == "refused" || want == "dial refused":
			// std's text for ECONNREFUSED.
			ok = got == strings.Replace(want, "refused", "io Connection refused", 1)
		case strings.HasPrefix(want, "ok ") && strings.HasPrefix(got, "unpack ") && unpacked[i] == "err "+strings.TrimPrefix(got, "unpack ") && miekgLenient(c.received()):
			// Blood's unpack fails a message miekg's takes in part
			// (README): the same octets fail the same way outside a Conn.
			ok, want = true, "unpack stricter"
		}
		if qs := s.queries[c.query.Id]; c.raw != nil && strings.HasPrefix(want, "ok ") && (len(qs) != 2 || !bytes.Equal(qs[0], qs[1])) {
			// The raw listener read miekg's query, then Blood's.
			t.Errorf("%s compress %t: queries %x", c.kind, c.query.Compress, qs)
		}
		if !ok {
			t.Errorf("%s %s udp_size %d: want %.200s\n got %.200s\n received %x", c.kind, c.net, c.udpSize, want, got, c.received())
		}
		label := want
		if strings.HasPrefix(want, "ok ") {
			label = "ok"
		}
		counts[c.kind+" "+c.net+": "+label]++
	}
	t.Logf("%d cases: %v", len(cases), counts)
}
