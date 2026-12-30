package interop

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Transfer.In: the same AXFR and IXFR queries read by miekg's
// Transfer.In and by Blood's (the oracle's xfr), from a miekg server
// that answers with Transfer.Out or, for the faults, frame by frame, and
// from Blood's own server (serve-tsig).

const xfrOtherSecret = "c2VjcmV0IG9mIHRoZSBvdGhlciBrZXk="

var xfrServerSecrets = map[string]string{"key.": connSecret, "other.": xfrOtherSecret}

// An xfrCase is a transfer query and what the server sends for its ID.
type xfrCase struct {
	kind   string
	query  *dns.Msg
	alg    string
	msgs   [][]dns.RR
	raw    bool   // frame by frame rather than Transfer.Out
	fault  string // at message `at`: id, rcode, unsigned, tamper, otherkey, close, stall
	at     int
	rcode  int
	readMs int
	// Blood's bounds (0: its defaults, which these never reach).
	maxMsgs, maxRecs int
}

type xfrServer struct {
	mu      sync.Mutex
	scripts map[uint16]*xfrCase
	addr    string
}

func (s *xfrServer) script(id uint16) *xfrCase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scripts[id]
}

func (s *xfrServer) serve(w dns.ResponseWriter, q *dns.Msg) {
	c := s.script(q.Id)
	if c == nil {
		return
	}
	ts := q.IsTsig()
	if !c.raw {
		ch := make(chan *dns.Envelope)
		go func() {
			for _, rrs := range c.msgs {
				ch <- &dns.Envelope{RR: rrs}
			}
			close(ch)
		}()
		tr := new(dns.Transfer)
		_ = tr.Out(w, q, ch)
		return
	}
	mac := ""
	if ts != nil {
		mac = ts.MAC
	}
	for i, rrs := range c.msgs {
		fault := ""
		if i == c.at {
			fault = c.fault
		}
		if fault == "close" {
			w.Close()
			return
		}
		if fault == "stall" {
			time.Sleep(ms(2 * c.readMs))
			w.Close()
			return
		}
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		m.Answer = rrs
		switch fault {
		case "id":
			m.Id ^= 0x100
		case "rcode":
			m.Rcode = c.rcode
		}
		if ts == nil || fault == "unsigned" {
			b, err := m.Pack()
			if err != nil {
				panic(err)
			}
			w.Write(b)
			continue
		}
		key, alg := ts.Hdr.Name, ts.Algorithm
		if fault == "otherkey" {
			key, alg = "other.", dns.HmacSHA256
		}
		m.SetTsig(key, alg, 300, time.Now().Unix())
		b, next, err := dns.TsigGenerate(m, xfrServerSecrets[key], mac, i > 0)
		if err != nil {
			panic(err)
		}
		if fault == "tamper" {
			b[len(b)-7] ^= 1
		}
		mac = next
		w.Write(b)
	}
}

func startXfrServer(t *testing.T) *xfrServer {
	s := &xfrServer{scripts: map[uint16]*xfrCase{}}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(s.serve), TsigSecret: xfrServerSecrets}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { srv.Shutdown() })
	s.addr = l.Addr().String()
	return s
}

func xfrSoa(serial uint32) dns.RR {
	return &dns.SOA{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300}, Ns: "ns.example.", Mbox: "admin.example.", Serial: serial, Refresh: 1, Retry: 2, Expire: 3, Minttl: 4}
}

func xfrRecord(r *rand.Rand) dns.RR {
	name := fmt.Sprintf("h%d.example.", r.Intn(50))
	var s string
	switch r.Intn(5) {
	case 0:
		s = fmt.Sprintf("%s 60 IN A 192.0.2.%d", name, r.Intn(256))
	case 1:
		s = fmt.Sprintf("%s 60 IN AAAA 2001:db8::%x", name, r.Intn(65536))
	case 2:
		s = fmt.Sprintf("%s 60 IN TXT \"t%d\"", name, r.Intn(1000))
	case 3:
		s = fmt.Sprintf("%s 60 IN MX %d mx%d.example.", name, r.Intn(20), r.Intn(9))
	default:
		s = fmt.Sprintf("%s 60 IN NS ns%d.example.", name, r.Intn(9))
	}
	rr, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return rr
}

func xfrRecords(r *rand.Rand, n int) []dns.RR {
	var out []dns.RR
	for i := 0; i < n; i++ {
		out = append(out, xfrRecord(r))
	}
	return out
}

// xfrSplit cuts rrs into 1 to 6 nonempty messages, sometimes with an
// empty one between.
func xfrSplit(r *rand.Rand, rrs []dns.RR) [][]dns.RR {
	n := 1 + r.Intn(min(6, len(rrs)))
	cuts := map[int]bool{}
	for len(cuts) < n-1 {
		cuts[1+r.Intn(len(rrs)-1)] = true
	}
	var out [][]dns.RR
	var cur []dns.RR
	for i, rr := range rrs {
		if cuts[i] {
			out = append(out, cur)
			cur = nil
			if r.Intn(8) == 0 {
				out = append(out, []dns.RR{})
			}
		}
		cur = append(cur, rr)
	}
	return append(out, cur)
}

// xfrIncremental is an IXFR answer from qser to serial: the server's
// SOA, then 1 to 3 differences (old SOA, deletions, new SOA, additions),
// the last to serial, then the server's SOA.
func xfrIncremental(r *rand.Rand, qser, serial uint32) []dns.RR {
	out := []dns.RR{xfrSoa(serial)}
	n := 1 + r.Intn(3)
	old := qser
	for i := 0; i < n; i++ {
		next := serial
		if i < n-1 {
			next = old + 1
		}
		out = append(out, xfrSoa(old))
		out = append(out, xfrRecords(r, r.Intn(3))...)
		out = append(out, xfrSoa(next))
		out = append(out, xfrRecords(r, r.Intn(3))...)
		old = next
	}
	return append(out, xfrSoa(serial))
}

func xfrCorpus(r *rand.Rand, n int) []*xfrCase {
	var cases []*xfrCase
	for i := 0; i < n; i++ {
		c := &xfrCase{kind: "axfr", at: -1, readMs: 2000}
		q := new(dns.Msg)
		serial := uint32(100 + r.Intn(1000))
		var rrs []dns.RR
		switch k := r.Intn(10); {
		case k < 4:
			q.SetAxfr("example.")
			rrs = append(append([]dns.RR{xfrSoa(serial)}, xfrRecords(r, 1+r.Intn(30))...), xfrSoa(serial))
		case k < 6:
			c.kind = "ixfr incremental"
			qser := serial - 1 - uint32(r.Intn(5))
			q.SetIxfr("example.", qser, "ns.example.", "admin.example.")
			rrs = xfrIncremental(r, qser, serial)
		case k < 8:
			c.kind = "ixfr axfr-form"
			q.SetIxfr("example.", serial-1-uint32(r.Intn(5)), "ns.example.", "admin.example.")
			rrs = append(append([]dns.RR{xfrSoa(serial)}, xfrRecords(r, 1+r.Intn(30))...), xfrSoa(serial))
		default:
			c.kind = "ixfr up to date"
			q.SetIxfr("example.", serial+uint32(r.Intn(3)), "ns.example.", "admin.example.")
			rrs = []dns.RR{xfrSoa(serial)}
			if r.Intn(2) == 0 {
				rrs = append(rrs, xfrRecords(r, 2)...)
			}
		}
		q.Id = uint16(i + 1)
		c.msgs = xfrSplit(r, rrs)
		if r.Intn(4) == 0 {
			// Messages after the end, which neither reads.
			c.msgs = append(c.msgs, xfrRecords(r, 2))
		}
		if r.Intn(2) == 0 {
			c.alg = connTsigAlgorithms[r.Intn(len(connTsigAlgorithms))]
			q.SetTsig("key.", c.alg, 300, 0)
		}
		c.query = q
		switch k := r.Intn(20); {
		case k < 8:
		case k < 10:
			c.raw = true
		case k < 11:
			c.raw, c.fault, c.at = true, "id", r.Intn(len(c.msgs))
		case k < 12:
			c.raw, c.fault, c.at, c.rcode = true, "rcode", r.Intn(len(c.msgs)), 1+r.Intn(10)
		case k < 13:
			c.raw, c.fault, c.at, c.readMs = true, "close", r.Intn(len(c.msgs)), 300
		case k < 14:
			c.raw, c.fault, c.at, c.readMs = true, "stall", r.Intn(len(c.msgs)), 150
		case k < 15:
			// The first message without its SOA.
			c.raw, c.kind = true, c.kind+" no soa"
			c.msgs[0] = c.msgs[0][1:]
		case k < 16 && c.alg != "":
			c.raw, c.fault, c.at = true, "tamper", r.Intn(len(c.msgs))
		case k < 17 && c.alg != "":
			c.raw, c.fault, c.at = true, "unsigned", r.Intn(len(c.msgs))
		case k < 18 && c.alg != "":
			c.raw, c.fault, c.at = true, "otherkey", r.Intn(len(c.msgs))
		case k < 19:
			c.maxMsgs = 1 + r.Intn(3)
		case k < 20:
			c.maxRecs = 1 + r.Intn(20)
		}
		cases = append(cases, c)
	}
	return cases
}

func xfrErr(err error) string {
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "i/o timeout"
	case err == io.EOF:
		return "EOF"
	}
	return err.Error()
}

type xfrEnv struct {
	rrs []string
	err string
}

func (e xfrEnv) String() string {
	s := strings.Join(e.rrs, ";")
	if e.err != "" {
		s += "!" + e.err
	}
	return s
}

func xfrJoin(envs []xfrEnv) string {
	var s []string
	for _, e := range envs {
		s = append(s, e.String())
	}
	return strings.Join(s, "|")
}

// miekgIn reads the transfer of q from addr with miekg's Transfer.In.
func miekgIn(q *dns.Msg, addr string, alg string, readMs int) []xfrEnv {
	q = q.Copy()
	if ts := q.IsTsig(); ts != nil {
		ts.TimeSigned = uint64(time.Now().Unix())
	}
	tr := &dns.Transfer{TsigSecret: map[string]string{"key.": connSecret, "other.": xfrOtherSecret}, ReadTimeout: ms(readMs)}
	ch, err := tr.In(q, addr)
	if err != nil {
		return []xfrEnv{{err: err.Error()}}
	}
	var out []xfrEnv
	for env := range ch {
		e := xfrEnv{}
		for _, rr := range env.RR {
			e.rrs = append(e.rrs, rr.String())
		}
		if env.Error != nil {
			e.err = xfrErr(env.Error)
		}
		out = append(out, e)
	}
	return out
}

// xfrWant is Blood's expected outcome: miekg's, but in the narrow
// buckets: an unsigned message after a signed query ends the transfer
// (dns: no signature found) where miekg takes it (the cost of requiring
// every message signed, stricter than RFC 8945 section 5.3.1's up to 99
// unsigned between signed ones); a message under another key than the
// query's (held) ends it with dns: bad key where miekg verifies it; an
// error rcode in an AXFR message after the first ends it (RFC 5936
// section 2.2), with that message's records, where miekg checks the
// first only; and Blood's bounds end it where miekg has none.
func xfrWant(c *xfrCase, got []xfrEnv) (string, string) {
	bucket := ""
	cut := func(at int, err, b string) {
		if at < len(got) && got[at].err == "" {
			got = append(got[:at:at], xfrEnv{err: err})
			bucket = b
		}
	}
	switch c.fault {
	case "rcode":
		if at := c.at; at > 0 && c.query.Question[0].Qtype == dns.TypeAXFR && at < len(got) && got[at].err == "" {
			got = append(got[:at:at], xfrEnv{rrs: got[at].rrs, err: fmt.Sprintf("dns: bad xfr rcode: %d", c.rcode)})
			bucket = "axfr rcode"
		}
	case "unsigned":
		cut(c.at, "dns: no signature found", "unsigned")
	case "otherkey":
		cut(c.at, "dns: bad key", "otherkey")
	}
	if c.maxMsgs > 0 && len(got) > c.maxMsgs {
		bucket = "max messages"
		got = append(got[:c.maxMsgs:c.maxMsgs], xfrEnv{err: "dns: too many messages in transfer"})
	}
	if c.maxRecs > 0 {
		total := 0
		for i, e := range got {
			total += len(e.rrs)
			if total > c.maxRecs {
				bucket = "max records"
				got = append(got[:i:i], xfrEnv{err: "dns: too many records in transfer"})
				break
			}
		}
	}
	return xfrJoin(got), bucket
}

func (c *xfrCase) line(addr string) string {
	q := c.query.Copy()
	b, err := q.Pack()
	if err != nil {
		panic(err)
	}
	keys := "-"
	if c.alg != "" {
		keys = "key.:" + c.alg + ":" + connSecret + ",other.:" + dns.HmacSHA256 + ":" + xfrOtherSecret
	}
	return strings.Join([]string{addr, hex.EncodeToString(b), keys, fmt.Sprint(c.readMs), "0", fmt.Sprint(c.maxMsgs), fmt.Sprint(c.maxRecs)}, "\t")
}

// bloodIn runs the oracle's xfr on lines, after stamping each signed
// query's time signed now.
func bloodIn(t *testing.T, lines []string) []string {
	// Well within the package's 120 s, so a hang fails here, clearly.
	cmd := oracleWithin(t, 60*time.Second, "xfr")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("oracle: %v: %s", err, out)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(lines) {
		t.Fatalf("got %d results, want %d: %s", len(got), len(lines), out)
	}
	return got
}

// The time signed of a signed query is set when it is read: the Blood
// query's to now when the oracle starts (fudge 300 covers the run).
func stampNow(q *dns.Msg) {
	if ts := q.IsTsig(); ts != nil {
		ts.TimeSigned = uint64(time.Now().Unix())
	}
}

func TestTransferIn(t *testing.T) { testTransferIn(t, 1995, 300) }

func testTransferIn(t *testing.T, seed int64, n int) {
	s := startXfrServer(t)
	r := rand.New(rand.NewSource(seed))
	cases := xfrCorpus(r, n)
	var lines []string
	for _, c := range cases {
		s.scripts[c.query.Id] = c
		stampNow(c.query)
		lines = append(lines, c.line(s.addr))
	}
	got := bloodIn(t, lines)
	kinds := map[string]int{}
	buckets := map[string]int{}
	for i, c := range cases {
		want, bucket := xfrWant(c, miekgIn(c.query, s.addr, c.alg, c.readMs))
		kinds[c.kind+"/"+c.fault]++
		if bucket != "" {
			buckets[bucket]++
		}
		if got[i] != want {
			t.Errorf("case %d (%s, fault %q at %d, raw %v, alg %q):\n got %s\nwant %s", i, c.kind, c.fault, c.at, c.raw, c.alg, got[i], want)
		}
	}
	// axfr rcode: 2 here at seed 1995, and fixed in TestTransferInEdges.
	for _, b := range []string{"unsigned", "otherkey", "axfr rcode", "max messages", "max records"} {
		if buckets[b] < 3 && !(b == "axfr rcode" && buckets[b] >= 2) {
			t.Errorf("bucket %q hit %d times", b, buckets[b])
		}
	}
	t.Logf("kinds %v, buckets %v", kinds, buckets)
}

// TestTransferInEdges are the fixed cases: queries that are not AXFR or
// IXFR (A, MX, SOA), an AXFR whose SOA comes alone first, the IXFR
// serials compared as numbers, and an AXFR whose records are exactly
// max_records (which Blood takes; one fewer ends it).
func TestTransferInEdges(t *testing.T) {
	s := startXfrServer(t)
	a := new(dns.Msg).SetQuestion("example.", dns.TypeA)
	a.Id = 1
	alone := new(dns.Msg).SetAxfr("example.")
	alone.Id = 2
	wrap := new(dns.Msg).SetIxfr("example.", 4294967295, "ns.example.", "admin.example.")
	wrap.Id = 3
	mx := new(dns.Msg).SetQuestion("example.", dns.TypeMX)
	mx.Id = 4
	soa := new(dns.Msg).SetQuestion("example.", dns.TypeSOA)
	soa.Id = 5
	exact := new(dns.Msg).SetAxfr("example.")
	exact.Id = 6
	over := new(dns.Msg).SetAxfr("example.")
	over.Id = 7
	rr := xfrRecords(rand.New(rand.NewSource(1)), 3)
	// 2+2+1 = 5 records.
	five := [][]dns.RR{{xfrSoa(9), rr[0]}, rr[1:], {xfrSoa(9)}}
	rc := func(id uint16, at, rcode int) *xfrCase {
		q := new(dns.Msg).SetAxfr("example.")
		q.Id = id
		return &xfrCase{kind: "axfr rcode", query: q, readMs: 500, msgs: five, raw: true, fault: "rcode", at: at, rcode: rcode}
	}
	cases := []*xfrCase{
		{kind: "type A", query: a, readMs: 500},
		{kind: "soa alone", query: alone, readMs: 500, msgs: [][]dns.RR{{xfrSoa(9)}, {xfrSoa(9)}, rr}},
		{kind: "serial wrap", query: wrap, readMs: 500, msgs: [][]dns.RR{{xfrSoa(1)}, rr}},
		{kind: "type MX", query: mx, readMs: 500},
		{kind: "type SOA", query: soa, readMs: 500},
		{kind: "max records exact", query: exact, readMs: 500, msgs: five, maxRecs: 5},
		{kind: "max records over", query: over, readMs: 500, msgs: five, maxRecs: 4},
		// The axfr rcode bucket: a later message's error rcode.
		rc(8, 1, 2), rc(9, 2, 5), rc(10, 0, 9),
	}
	unsupported := "!dns: unsupported question type"
	wants := []string{unsupported, "", "", unsupported, unsupported, "", "", "!dns: bad xfr rcode: 2", "!dns: bad xfr rcode: 5", "!dns: bad xfr rcode: 9"}
	var lines []string
	for _, c := range cases {
		s.scripts[c.query.Id] = c
		lines = append(lines, c.line(s.addr))
	}
	got := bloodIn(t, lines)
	for i, c := range cases {
		want, bucket := xfrWant(c, miekgIn(c.query, s.addr, "", c.readMs))
		if wants[i] != "" && !strings.HasSuffix(want, wants[i]) {
			t.Errorf("%s: want %q", c.kind, want)
		}
		// Blood's only: miekg takes a later rcode, so the bucket.
		if (bucket == "axfr rcode") != (c.fault == "rcode" && c.at > 0) {
			t.Errorf("%s at %d: bucket %q", c.kind, c.at, bucket)
		}
		if got[i] != want {
			t.Errorf("%s:\n got %s\nwant %s", c.kind, got[i], want)
		}
	}
	if !strings.HasSuffix(got[6], "|!dns: too many records in transfer") || strings.Contains(got[5], "!") {
		t.Errorf("max records: exact %s, over %s", got[5], got[6])
	}
}

// TestXfrBuilders applies SetAxfr, SetIxfr and SetNotify (the ID kept,
// as Blood's set_axfr, set_ixfr and set_notify) to random messages
// with miekg and with the oracle's update mode, and compares the
// uncompressed packs byte for byte.
func TestXfrBuilders(t *testing.T) {
	r := rand.New(rand.NewSource(5936))
	zones := []string{"example.org.", ".", "Sub.Example.ORG.", "x\\.y.example."}
	var in []byte
	var want []string
	used := map[byte]int{}
	for c := 0; c < 300; c++ {
		m := new(dns.Msg)
		m.Id = uint16(r.Intn(65536))
		m.Response = r.Intn(2) == 0
		m.RecursionDesired = r.Intn(2) == 0
		m.Authoritative = r.Intn(2) == 0
		m.Opcode = r.Intn(16)
		m.Rcode = r.Intn(16)
		for q := r.Intn(3); q > 0; q-- {
			m.Question = append(m.Question, dns.Question{Name: zones[r.Intn(len(zones))], Qtype: uint16(r.Intn(300)), Qclass: uint16(1 + r.Intn(4))})
		}
		m.Answer = xfrRecords(r, r.Intn(3))
		m.Ns = xfrRecords(r, r.Intn(3))
		m.Extra = xfrRecords(r, r.Intn(2))
		base, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		ops := [][]byte{updateFrame('m', base)}
		for k := 1 + r.Intn(3); k > 0; k-- {
			z := zones[r.Intn(len(zones))]
			id := m.Id
			switch r.Intn(3) {
			case 0:
				m.SetAxfr(z)
				ops = append(ops, updateFrame('a', []byte(z)))
				used['a']++
			case 1:
				m.SetNotify(z)
				ops = append(ops, updateFrame('o', []byte(z)))
				used['o']++
			default:
				serial := r.Uint32()
				ns, mbox := zones[r.Intn(len(zones))], zones[r.Intn(len(zones))]
				m.SetIxfr(z, serial, ns, mbox)
				ops = append(ops, updateFrame('f', []byte(fmt.Sprintf("%d\t%s\t%s\t%s", serial, ns, mbox, z))))
				used['f']++
			}
			m.Id = id
		}
		m.Compress = false
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, hex.EncodeToString(b))
		in = append(in, byte(len(ops)>>8), byte(len(ops)))
		for _, o := range ops {
			in = append(in, o...)
		}
	}
	if used['a'] < 100 || used['f'] < 100 || used['o'] < 100 {
		t.Fatalf("ops %v", used)
	}
	cmd := oracle(t, "update")
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("oracle: %v: %s", err, out)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(want) {
		t.Fatalf("got %d results, want %d: %s", len(got), len(want), out)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("case %d:\n got %s\nwant %s", i, got[i], want[i])
		}
	}
}

// TestTransferInBloodServer reads signed and unsigned AXFRs from Blood's
// server (serve-tsig, axfr<n>.) and from miekg's running the same
// handler, with both clients. Bucket: under a wrong secret the server
// answers unsigned, which miekg's Transfer.In takes and Blood's ends
// (dns: no signature found).
func TestTransferInBloodServer(t *testing.T) {
	sides := map[string]*tsigSide{"miekg": miekgTsigServer(t, "tcp"), "blood": bloodTsigServer(t, "tcp")}
	for _, side := range []string{"miekg", "blood"} {
		addr := sides[side].addr
		var lines, wants []string
		for i, c := range []struct {
			n      int
			secret string // "": unsigned
		}{{1, serveTsigSecret}, {5, serveTsigSecret}, {40, serveTsigSecret}, {3, ""}, {3, connSecret}} {
			q := new(dns.Msg).SetAxfr(fmt.Sprintf("axfr%d.example.", c.n))
			q.Id = uint16(100 + i)
			keys := "-"
			if c.secret != "" {
				q.SetTsig("key.", dns.HmacSHA256, 300, time.Now().Unix())
				keys = "key.:" + dns.HmacSHA256 + ":" + c.secret
			}
			tr := &dns.Transfer{ReadTimeout: 3 * time.Second}
			if c.secret != "" {
				tr.TsigSecret = map[string]string{"key.": c.secret}
			}
			mq := q.Copy()
			stampNow(mq)
			ch, err := tr.In(mq, addr)
			if err != nil {
				t.Fatal(err)
			}
			var envs []xfrEnv
			for env := range ch {
				e := xfrEnv{}
				for _, rr := range env.RR {
					e.rrs = append(e.rrs, rr.String())
				}
				if env.Error != nil {
					e.err = xfrErr(env.Error)
				}
				envs = append(envs, e)
			}
			want := xfrJoin(envs)
			if len(envs) != c.n || strings.Contains(want, "!") {
				t.Errorf("%s axfr%d: miekg %s", side, c.n, want)
			}
			if c.secret == connSecret {
				want = "!dns: no signature found"
			}
			wants = append(wants, want)
			b, err := q.Pack()
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, strings.Join([]string{addr, hex.EncodeToString(b), keys, "3000", "0", "0", "0"}, "\t"))
		}
		got := bloodIn(t, lines)
		for i := range wants {
			if got[i] != wants[i] {
				t.Errorf("%s case %d:\n got %s\nwant %s", side, i, got[i], wants[i])
			}
		}
	}
	if got := sides["blood"].stop(); got != "served ok 0" {
		t.Errorf("blood server: %q", got)
	}
	sides["miekg"].stop()
}
