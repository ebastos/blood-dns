package interop

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TSIG on miekg's Client, Conn and Transfer against a miekg server with
// TsigSecret, and the Blood Client and Conn under a TsigProvider.Keyring
// holding the same keys.

var (
	tsigK1    = "k1.example."
	tsigK2    = "k2.example."
	tsigMixed = "K1.Example." // k1's key, under a name miekg's map holds as is
	tsigOut   = "outside."    // held by the server, not the client
	// The server's TsigSecret.
	tsigServerSecrets = map[string]string{
		tsigK1:    connSecret,
		tsigK2:    "NoTCJU+DMqFWywaPyxSijrDEA/eC3nK0xi3AMEZuPVk=",
		tsigMixed: connSecret,
		tsigOut:   "c2VjcmV0IG9mIHRoZSBvdXRzaWRlIGtleQ==",
	}
	// The client's TsigSecret (miekg) and keyring (Blood).
	tsigClientSecrets  = map[string]string{tsigK1: tsigServerSecrets[tsigK1], tsigK2: tsigServerSecrets[tsigK2]}
	connTsigAlgorithms = []string{dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512}
)

// A tsigCase is an exchange whose query is signed, and how the server
// signs the replies.
type tsigCase struct {
	kind     string
	net      string // "udp" or "tcp"
	via      string // "once", "conn", "reuse" (two exchanges on one Conn) or "stream"
	read     int    // milliseconds
	compress bool   // the query's, but for "once"
	alg1     string // the keyring's algorithm for k1 (k2's is hmac-sha256)
	query    *dns.Msg
	second   *dns.Msg // for "reuse"
	count    int      // stream messages
	// How the server signs reply i: the key name and algorithm (the
	// query's if ""), "tamper" (the MAC), "late" (an hour off), "unchained"
	// (no request MAC), "unsigned" or "forged" (forged datagrams first, see
	// replies), at message `at`.
	key, alg, fault string
	at              int
}

type tsigServers struct {
	mu      sync.Mutex
	scripts map[uint16]*tsigCase
	addr    string
}

func (s *tsigServers) script(id uint16) *tsigCase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scripts[id]
}

func (c *tsigCase) replies(q *dns.Msg) [][]byte {
	ts := q.IsTsig()
	mac := ts.MAC
	n := max(c.count, 1)
	var out [][]byte
	for i := 0; i < n; i++ {
		m := new(dns.Msg).SetReply(q)
		name := q.Question[0].Name
		a := func(j int) dns.RR {
			rr, _ := dns.NewRR(fmt.Sprintf("%s 300 IN A 192.0.2.%d", name, i*10+j))
			return rr
		}
		soa, _ := dns.NewRR(name + " 300 IN SOA ns." + name + " admin." + name + " 42 10 20 30 40")
		if c.via == "stream" {
			if i == 0 {
				m.Answer = append(m.Answer, soa)
			}
			m.Answer = append(m.Answer, a(1), a(2))
			if i == n-1 {
				m.Answer = append(m.Answer, soa)
			}
		} else {
			m.Answer = tsigAnswer(q)
		}
		m.Compress = q.Id%2 == 0
		fault := ""
		if i == c.at {
			fault = c.fault
		}
		if fault == "forged" {
			// Before the reply, unsigned with another ID, unsigned, and
			// with a bad MAC.
			other := m.Copy()
			other.Id ^= 0x8000
			for _, f := range []*dns.Msg{other, m.Copy()} {
				w, err := f.Pack()
				if err != nil {
					panic(err)
				}
				out = append(out, w)
			}
			bad := m.Copy()
			bad.SetTsig(ts.Hdr.Name, ts.Algorithm, 300, time.Now().Unix())
			w, _, err := dns.TsigGenerate(bad, tsigServerSecrets[ts.Hdr.Name], mac, false)
			if err != nil {
				panic(err)
			}
			w[len(w)-7] ^= 1
			out = append(out, w)
		}
		if fault == "unsigned" {
			w, err := m.Pack()
			if err != nil {
				panic(err)
			}
			out = append(out, w)
			continue
		}
		key, alg := ts.Hdr.Name, ts.Algorithm
		if i == c.at && c.key != "" {
			key = c.key
		}
		if i == c.at && c.alg != "" {
			alg = c.alg
		}
		signed := time.Now().Unix()
		if fault == "late" {
			signed -= 3600
		}
		m.SetTsig(key, alg, 300, signed)
		request := mac
		if fault == "unchained" {
			request = ""
		}
		w, next, err := dns.TsigGenerate(m, tsigServerSecrets[key], request, i > 0)
		if err != nil {
			panic(err)
		}
		if fault == "tamper" {
			// The MAC's last octet: original ID, error and other length follow.
			w[len(w)-7] ^= 1
		}
		mac = next
		out = append(out, w)
	}
	return out
}

// tsigAnswer is the answer the server gives q, but for a stream.
func tsigAnswer(q *dns.Msg) []dns.RR {
	var out []dns.RR
	for j := 0; j < 1+int(q.Id)%4; j++ {
		rr, err := dns.NewRR(fmt.Sprintf("%s 300 IN A 192.0.2.%d", q.Question[0].Name, j))
		if err != nil {
			panic(err)
		}
		out = append(out, rr)
	}
	return out
}

func startTsigServers(t *testing.T) *tsigServers {
	s := &tsigServers{scripts: map[uint16]*tsigCase{}}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		c := s.script(q.Id)
		// A query that fails the server's TSIG check is not answered.
		if c == nil || q.IsTsig() == nil || w.TsigStatus() != nil {
			return
		}
		for _, r := range c.replies(q) {
			w.Write(r)
		}
	})
	for _, srv := range []*dns.Server{{Listener: tcp, Handler: handler}, {PacketConn: udp, Handler: handler}} {
		srv.TsigSecret = tsigServerSecrets
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go srv.ActivateAndServe()
		<-started
		t.Cleanup(func() { srv.Shutdown() })
	}
	s.addr = tcp.Addr().String()
	return s
}

func tsigQuery(r *rand.Rand, id uint16, stream bool) *dns.Msg {
	name := fmt.Sprintf("q%d.example.", r.Intn(1000))
	q := new(dns.Msg)
	if stream {
		q.SetQuestion(name, dns.TypeAXFR)
	} else {
		q.SetQuestion(name, []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT}[r.Intn(3)])
	}
	q.Id = id
	// Compressible: the NS record repeats the question's name.
	ns, _ := dns.NewRR(name + " 300 IN NS ns." + name)
	q.Ns = []dns.RR{ns}
	return q
}

func tsigCorpus(r *rand.Rand, n int) []*tsigCase {
	var cases []*tsigCase
	for i := 0; i < n; i++ {
		id := uint16(i + 1)
		c := &tsigCase{kind: "valid", net: []string{"udp", "tcp"}[r.Intn(2)], via: []string{"once", "conn"}[r.Intn(2)], read: 1000, at: -1}
		c.alg1 = connTsigAlgorithms[r.Intn(len(connTsigAlgorithms))]
		c.compress = r.Intn(2) == 0
		key, alg := tsigK1, c.alg1
		if r.Intn(3) == 0 {
			key, alg = tsigK2, dns.HmacSHA256
		}
		switch k := r.Intn(42); {
		case k < 10:
		case k < 13:
			// Signed with the other key the client holds.
			c.kind, c.at = "other key", 0
			c.key, c.alg = tsigK2, dns.HmacSHA256
			if key == tsigK2 {
				c.key, c.alg = tsigK1, c.alg1
			}
		case k < 16:
			c.kind, c.at = "other algorithm", 0
			c.alg = connTsigAlgorithms[(indexOf(connTsigAlgorithms, alg)+1+r.Intn(4))%5]
		case k < 18:
			c.kind, c.at, c.key, c.alg = "unheld key", 0, tsigOut, dns.HmacSHA256
		case k < 20:
			c.kind, c.at, c.fault = "unsigned", 0, "unsigned"
		case k < 22:
			c.kind, c.at, c.fault = "tampered", 0, "tamper"
		case k < 24:
			c.kind, c.at, c.fault = "late", 0, "late"
		case k < 26:
			c.kind, c.at, c.fault = "unchained", 0, "unchained"
		case k < 27:
			c.kind, key = "query key not held", "missing.example."
		case k < 28:
			// The client holds k1 for alg1.
			c.kind, key = "query algorithm", tsigK1
			alg = connTsigAlgorithms[(indexOf(connTsigAlgorithms, c.alg1)+1+r.Intn(4))%5]
		case k < 29:
			c.kind, key, alg = "mixed-case owner", tsigMixed, c.alg1
		case k < 30:
			c.kind, c.via, c.read = "reuse", "reuse", 300
		case k < 32:
			c.kind, c.net, c.at, c.fault = "forged first", "udp", 0, "forged"
		case k < 36:
			c.kind, c.net, c.via, c.count = "stream", "tcp", "stream", 1+r.Intn(4)
		case k < 39:
			c.kind, c.net, c.via, c.count = "stream tampered", "tcp", "stream", 2+r.Intn(3)
			c.at = r.Intn(c.count)
			c.fault = []string{"tamper", "late", "unchained"}[r.Intn(3)]
		default:
			c.kind, c.net, c.via, c.count = "stream other key", "tcp", "stream", 2+r.Intn(3)
			c.at = 1 + r.Intn(c.count-1)
			c.key, c.alg = tsigK2, dns.HmacSHA256
			if key == tsigK2 {
				c.key, c.alg = tsigK1, c.alg1
			}
		}
		if c.via == "once" {
			c.compress = false
		}
		if c.net == "udp" {
			// Blood reads until the deadline when a signed UDP reply fails.
			c.read = 200
		}
		c.query = tsigQuery(r, id, c.via == "stream")
		c.query.SetTsig(key, alg, 300, time.Now().Unix())
		if c.via == "reuse" {
			c.second = tsigQuery(r, id|0x4000, false)
			c.second.SetTsig(key, alg, 300, time.Now().Unix())
		}
		cases = append(cases, c)
	}
	return cases
}

func indexOf(v []string, s string) int {
	for i, x := range v {
		if x == s {
			return i
		}
	}
	return -1
}

// tsigErr is err in the oracle's terms: miekg's TSIG error texts, then
// as connErr.
func tsigErr(err error) string {
	for _, e := range []error{dns.ErrSig, dns.ErrTime, dns.ErrSecret, dns.ErrKey, dns.ErrKeyAlg, dns.ErrNoSig, dns.ErrAuth} {
		if err == e {
			return err.Error()
		}
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "i/o timeout"
	}
	return connErr(nil, err)
}

func repack(m *dns.Msg) string {
	m.Compress = false
	w, err := m.Pack()
	if err != nil {
		return "repack " + err.Error()
	}
	return hex.EncodeToString(w)
}

// answers is a stream message as the oracle gives it: its answer's
// records, ";"-separated.
func answers(rrs []dns.RR) string {
	var s []string
	for _, rr := range rrs {
		s = append(s, rr.String())
	}
	return strings.Join(s, ";")
}

// connTsigOutcome is "ok" and the messages read, comma-separated, or those
// read, "|" and the error.
func connTsigOutcome(done []string, err error) string {
	if err == nil {
		return "ok " + strings.Join(done, ",")
	}
	if len(done) == 0 {
		return tsigErr(err)
	}
	return strings.Join(done, ",") + "|" + tsigErr(err)
}

// tsigWant is miekg's outcome for c.
func tsigWant(c *tsigCase, addr string) string {
	cl := &dns.Client{Net: c.net, ReadTimeout: ms(c.read), TsigSecret: tsigClientSecrets}
	q := c.query.Copy()
	q.Compress = c.compress
	var done []string
	if c.via == "once" {
		m, _, err := cl.Exchange(q, addr)
		if err == nil {
			done = append(done, repack(m))
		}
		return connTsigOutcome(done, err)
	}
	co, err := cl.Dial(addr)
	if err != nil {
		return "dial " + tsigErr(err)
	}
	defer co.Close()
	if c.via == "stream" {
		tr := &dns.Transfer{Conn: co, TsigSecret: tsigClientSecrets, ReadTimeout: ms(c.read)}
		env, err := tr.In(q, addr)
		if err != nil {
			return connTsigOutcome(nil, err)
		}
		for e := range env {
			if e.Error != nil {
				return connTsigOutcome(done, e.Error)
			}
			done = append(done, answers(e.RR))
		}
		return connTsigOutcome(done, nil)
	}
	m, _, err := cl.ExchangeWithConn(q, co)
	if err != nil {
		return connTsigOutcome(nil, err)
	}
	done = append(done, repack(m))
	if c.via == "reuse" {
		s := c.second.Copy()
		s.Compress = c.compress
		m, _, err := cl.ExchangeWithConn(s, co)
		if err != nil {
			return connTsigOutcome(done, err)
		}
		done = append(done, repack(m))
	}
	return connTsigOutcome(done, nil)
}

// tsigReplies is whether got is "ok" and len(qs) replies, each with its
// query's ID, the answer tsigAnswer gives it, and a TSIG record with its
// owner and algorithm.
func tsigReplies(got string, qs ...*dns.Msg) bool {
	head, ok := strings.CutPrefix(got, "ok ")
	done := strings.Split(head, ",")
	if !ok || strings.Contains(got, "|") || len(done) != len(qs) {
		return false
	}
	for i, q := range qs {
		w, err := hex.DecodeString(done[i])
		m := new(dns.Msg)
		if err != nil || m.Unpack(w) != nil {
			return false
		}
		ts, qt := m.IsTsig(), q.IsTsig()
		if m.Id != q.Id || ts == nil || ts.Hdr.Name != qt.Hdr.Name || ts.Algorithm != qt.Algorithm || ts.OrigId != q.Id || ts.Error != 0 {
			return false
		}
		if answers(m.Answer) != answers(tsigAnswer(q)) {
			return false
		}
	}
	return true
}

// tsigBucket is the Blood outcome where it differs from miekg's (API.md):
// the reply must be signed with the request's key name and algorithm,
// and signed; over UDP, a reply that fails is dropped; the keyring holds
// each key for one algorithm and finds it by canonical name; and each
// request on a Conn is signed alone. An "ok" bucket is checked by
// decoding the replies (tsigReplies), for "ok" and b's prefix.
func tsigBucket(c *tsigCase, want string) (string, bool) {
	prefix := func() string {
		done := strings.Split(strings.TrimPrefix(want, "ok "), ",")
		return strings.Join(done[:c.at], ",") + "|"
	}
	switch c.kind {
	case "other key", "other algorithm", "unheld key", "query algorithm":
		return dns.ErrKey.Error(), true
	case "unsigned":
		return dns.ErrNoSig.Error(), true
	case "stream other key":
		return prefix() + dns.ErrKey.Error(), true
	case "mixed-case owner", "forged first":
		// miekg: ErrSecret, as its map holds the name as is; or the
		// first unsigned reply with the query's ID.
		return "ok ", true
	case "reuse":
		// miekg chains the first request's MAC into the second, which
		// the server then fails (and does not answer).
		return "ok " + strings.Split(want, "|")[0] + ",", true
	}
	return "", false
}

// tsigTimeless is an outcome with the time signed and MAC of each
// reply's TSIG record zeroed: the server signs each exchange anew.
func tsigTimeless(row string) string {
	head, tail, _ := strings.Cut(row, "|")
	ok := strings.HasPrefix(head, "ok ")
	done := strings.Split(strings.TrimPrefix(head, "ok "), ",")
	for i, d := range done {
		w, err := hex.DecodeString(d)
		m := new(dns.Msg)
		if err != nil || len(w) == 0 || m.Unpack(w) != nil {
			continue
		}
		if ts := m.IsTsig(); ts != nil {
			ts.TimeSigned, ts.MAC, ts.MACSize = 0, "", 0
		}
		done[i] = repack(m)
	}
	out := strings.Join(done, ",")
	if ok {
		out = "ok " + out
	}
	if strings.Contains(row, "|") {
		out += "|" + tail
	}
	return out
}

func TestTsigConn(t *testing.T) { testTsigConn(t, 57) }

func testTsigConn(t *testing.T, seed int64) {
	s := startTsigServers(t)
	r := rand.New(rand.NewSource(seed))
	cases := tsigCorpus(r, 200)
	s.mu.Lock()
	for _, c := range cases {
		s.scripts[c.query.Id] = c
		if c.second != nil {
			s.scripts[c.second.Id] = c
		}
	}
	s.mu.Unlock()
	ring := fmt.Sprintf("%s:%s:%s,%s:%s:%s", tsigK1, "", tsigClientSecrets[tsigK1], tsigK2, dns.HmacSHA256, tsigClientSecrets[tsigK2])
	var in bytes.Buffer
	wants := make([]string, len(cases))
	for i, c := range cases {
		// Pack first: miekg's failed WriteMsg drops a TSIG record from it.
		c.query.Compress = false
		q, err := c.query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		last := fmt.Sprint(c.count)
		if c.second != nil {
			w, err := c.second.Pack()
			if err != nil {
				t.Fatal(err)
			}
			last = hex.EncodeToString(w)
		}
		spec := strings.Replace(ring, tsigK1+"::", tsigK1+":"+c.alg1+":", 1)
		fmt.Fprintf(&in, "%s\t%s\t%s\t%x\t%s\t%d\t%t\t%s\n", c.net, s.addr, spec, q, c.via, c.read, c.compress, last)
		wants[i] = tsigWant(c, s.addr)
	}
	cmd := oracleWithin(t, time.Minute, "tsig-conn")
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
		got, want := tsigTimeless(rows[i]), tsigTimeless(wants[i])
		ok := got == want
		label := want
		if strings.HasPrefix(label, "ok ") {
			label = "ok"
		}
		if i := strings.Index(label, "|"); i >= 0 {
			label = "partial" + label[i:]
		}
		if b, in := tsigBucket(c, want); in {
			label = "bucket " + label
			if strings.HasPrefix(b, "ok ") {
				qs := []*dns.Msg{c.query}
				if c.second != nil {
					qs = append(qs, c.second)
				}
				ok = strings.HasPrefix(got, b) && tsigReplies(got, qs...)
			} else {
				ok = got == b
			}
		}
		if !ok {
			t.Errorf("%s via %s over %s at %d: want %.300s\n got %.300s", c.kind, c.via, c.net, c.at, want, got)
		}
		counts[c.kind+": "+label]++
	}
	t.Logf("%d cases: %v", len(cases), counts)
}
