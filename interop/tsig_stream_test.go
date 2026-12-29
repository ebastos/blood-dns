package interop

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A TSIG key of a stream test: name, algorithm and base64 secret.
type streamKey struct{ name, alg, secret string }

// streamKeys is a key per HMAC, with random secrets (never empty).
func streamKeys(r *rand.Rand) []streamKey {
	var keys []streamKey
	for i, alg := range []string{dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512} {
		keys = append(keys, streamKey{fmt.Sprintf("k%d.example.", i), alg, base64.StdEncoding.EncodeToString(tsigBytes(r, 1+r.Intn(130)))})
	}
	return keys
}

func streamSecrets(keys []streamKey) map[string]string {
	m := map[string]string{}
	for _, k := range keys {
		m[k.name] = k.secret
	}
	return m
}

// streamEnvelopes is an AXFR answer for zone: 1 to 6 messages of A and
// TXT records, the SOA first and last.
func streamEnvelopes(r *rand.Rand, zone string) [][]dns.RR {
	soa, err := dns.NewRR(zone + " 3600 IN SOA ns." + zone + " host." + zone + " 1 7200 3600 1209600 300")
	if err != nil {
		panic(err)
	}
	n := 1 + r.Intn(6)
	envs := make([][]dns.RR, n)
	envs[0] = append(envs[0], soa)
	for i := range envs {
		for j := r.Intn(5); j > 0; j-- {
			name := fmt.Sprintf("h%d.%s", r.Intn(100), zone)
			if r.Intn(2) == 0 {
				envs[i] = append(envs[i], &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP(tsigBytes(r, 4))})
			} else {
				envs[i] = append(envs[i], &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat("x", r.Intn(200))}})
			}
		}
	}
	envs[n-1] = append(envs[n-1], dns.Copy(soa))
	return envs
}

// refVerifyStream is miekg's Transfer.ReadMsg over the stream, in order:
// each message's outcome ("ok", "unsigned", the error) up to the first
// failure, then the unsigned run. Unpack, then verify if IsTsig, take
// the record's MAC for the next one, timers-only after the first.
func refVerifyStream(wires [][]byte, secret, requestMAC string) []string {
	mac, timersOnly, run := requestMAC, false, 0
	var out []string
	for _, w := range wires {
		m := new(dns.Msg)
		if err := m.Unpack(w); err != nil {
			return append(out, "unpack")
		}
		if ts := m.IsTsig(); ts != nil {
			if err := dns.TsigVerify(append([]byte(nil), w...), secret, mac, timersOnly); err != nil {
				return append(out, tsigOutcome(err))
			}
			mac, run = ts.MAC, 0
			out = append(out, "ok")
		} else {
			run++
			out = append(out, "unsigned")
		}
		timersOnly = true
	}
	return append(out, fmt.Sprintf("run %d", run))
}

// refSignStream is miekg's server WriteMsg in Transfer.Out: TsigGenerate
// chained over the last MAC if the message has a TSIG last, Pack
// otherwise; timers-only after the first.
func refSignStream(msgs []*dns.Msg, secret, requestMAC string) ([][]byte, string, error) {
	mac, timersOnly := requestMAC, false
	var wires [][]byte
	for _, m := range msgs {
		var w []byte
		var err error
		if m.IsTsig() != nil {
			w, mac, err = dns.TsigGenerate(m.Copy(), secret, mac, timersOnly)
		} else {
			w, err = m.Pack()
		}
		if err != nil {
			return nil, "", err
		}
		wires = append(wires, w)
		timersOnly = true
	}
	return wires, mac, nil
}

func hexList(wires [][]byte) string {
	var s []string
	for _, w := range wires {
		s = append(s, hex.EncodeToString(w))
	}
	return strings.Join(s, ",")
}

// A stream to verify, tampered or not: the key, request MAC, messages,
// and what the tamper did.
type streamCase struct {
	key        streamKey
	requestMAC string
	wires      [][]byte
	tamper     string
	// index is the (first) tampered message, or -1; hi the last one.
	index, hi int
	now       uint64
	want      []string
}

func (c streamCase) line() string {
	mac, _ := hex.DecodeString(c.requestMAC)
	return fmt.Sprintf("verify\t%x\t%x\t%d\t%s", c.key.secret, mac, c.now, hexList(c.wires))
}

func cloneWires(w [][]byte) [][]byte {
	var out [][]byte
	for _, b := range w {
		out = append(out, append([]byte(nil), b...))
	}
	return out
}

// unsignedWire is w without its TSIG record, packed as miekg packs it.
func unsignedWire(w []byte) []byte {
	m := new(dns.Msg)
	if err := m.Unpack(w); err != nil {
		panic(err)
	}
	if m.IsTsig() != nil {
		m.Extra = m.Extra[:len(m.Extra)-1]
	}
	out, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return out
}

// tamperStream drops, swaps, replaces (with a message of another stream
// under the same key), strips the TSIG of, flips a header or MAC bit of,
// or inserts an unsigned copy of a message; or leaves the stream be.
func tamperStream(r *rand.Rand, c streamCase, others [][][]byte) streamCase {
	w := cloneWires(c.wires)
	n := len(w)
	i := r.Intn(n)
	c.index, c.hi = i, i
	switch r.Intn(13) {
	case 0, 1:
		c.tamper, c.index = "none", -1
	case 2:
		c.tamper = "drop"
		w = append(w[:i], w[i+1:]...)
		if len(w) == 0 {
			c.tamper, c.index, w = "none", -1, cloneWires(c.wires)
		}
	case 3:
		if n < 2 {
			c.tamper, c.index = "none", -1
			break
		}
		j := (i + 1 + r.Intn(n-1)) % n
		c.tamper = "swap"
		w[i], w[j] = w[j], w[i]
		c.index, c.hi = min(i, j), max(i, j)
	case 4:
		if len(others) == 0 {
			c.tamper, c.index = "none", -1
			break
		}
		o := others[r.Intn(len(others))]
		c.tamper = "replace"
		w[i] = append([]byte(nil), o[r.Intn(len(o))]...)
	case 5:
		c.tamper = "strip"
		w[i] = unsignedWire(w[i])
	case 6:
		c.tamper = "flip header"
		w[i][2] ^= 1 << uint(r.Intn(8))
	case 7:
		m := new(dns.Msg)
		if err := m.Unpack(w[i]); err != nil || m.IsTsig() == nil || len(m.IsTsig().MAC) == 0 {
			c.tamper, c.index = "none", -1
			break
		}
		size := len(m.IsTsig().MAC) / 2
		c.tamper = "flip MAC"
		w[i][len(w[i])-6-1-r.Intn(size)] ^= 1 << uint(r.Intn(8))
	case 8:
		c.tamper = "insert unsigned"
		u := unsignedWire(w[i])
		w = append(w[:i], append([][]byte{u}, w[i:]...)...)
	case 12:
		// Octets after the last record: ignored by miekg, which
		// verifies the message; .NotLast in Blood if signed.
		c.tamper = "trailing bytes"
		w[i] = append(w[i], tsigBytes(r, 1+r.Intn(4))...)
	case 10, 11:
		// Forged records after a signed message's TSIG, then a copy of
		// it ("append forged": .NotLast in Blood, and miekg's MAC
		// fails on the raised ARCOUNT), or the records alone ("tsig
		// not last": unsigned in both).
		start, _, _, _, ok := tsigLayout(w[i])
		if !ok {
			c.tamper, c.index = "none", -1
			break
		}
		var copied []byte
		c.tamper = "tsig not last"
		if r.Intn(2) == 0 {
			c.tamper, copied = "append forged", w[i][start:]
		}
		w[i] = appendForged(w[i], copied)
	case 9:
		c.tamper = "drop last"
		c.index, c.hi = n-1, n-1
		w = w[:n-1]
		if len(w) == 0 {
			c.tamper, c.index, w = "none", -1, cloneWires(c.wires)
		}
	}
	c.wires = w
	return c
}

// runStreamOracle verifies (or signs) streams with the oracle, a row
// each.
func runStreamOracle(t *testing.T, lines []string) []string {
	t.Helper()
	cmd := oracle(t, "tsig-stream")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(rows) != len(lines) {
		t.Fatalf("%d rows for %d streams", len(rows), len(lines))
	}
	return rows
}

// checkStreams verifies the cases with miekg's ReadMsg chaining and the
// oracle's TsigStream, outcome by outcome.
func checkStreams(t *testing.T, cases []streamCase, what string) {
	t.Helper()
	var lines []string
	for i := range cases {
		c := &cases[i]
		c.now = stableNow(func(uint64) { c.want = refVerifyStream(c.wires, c.key.secret, c.requestMAC) })
		lines = append(lines, c.line())
	}
	rows := runStreamOracle(t, lines)
	counts := map[string]int{}
	for i, c := range cases {
		got := strings.Split(rows[i], "\t")
		for j := range got {
			got[j] = bloodClass(got[j])
		}
		if (c.tamper == "append forged" || c.tamper == "trailing bytes") && !notLastBucket(c, got) && len(c.want) > c.index && (c.want[c.index] == "ok" || c.tamper == "append forged") {
			// The tampered message is reached and signed: Blood
			// must refuse it.
			t.Errorf("%s stream %d (%s at %d): want %s there, got %v", what, i, c.tamper, c.index, notLastText, got)
			continue
		}
		if strings.Join(got, " | ") != strings.Join(c.want, " | ") {
			if notLastBucket(c, got) {
				counts[c.tamper+": TSIG not last, miekg "+c.want[c.index]]++
				continue
			}
			t.Errorf("%s stream %d (%s at %d):\n want %v\n  got %v", what, i, c.tamper, c.index, c.want, got)
			continue
		}
		counts[c.tamper+": "+c.want[len(c.want)-1]]++
	}
	t.Logf("%s, %d streams: %v", what, len(cases), counts)
}

func readFrames(conn net.Conn) ([][]byte, error) {
	var out [][]byte
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			if err == io.EOF {
				return out, nil
			}
			return out, err
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return out, err
		}
		out = append(out, b)
	}
}

func writeFrame(conn net.Conn, b []byte) error {
	_, err := conn.Write(append([]byte{byte(len(b) >> 8), byte(len(b))}, b...))
	return err
}

// transferIn runs miekg's Transfer.In for q against addr: each
// envelope's outcome, "ok" or the error.
func transferIn(t *testing.T, q *dns.Msg, addr string, secrets map[string]string) []string {
	t.Helper()
	tr := &dns.Transfer{TsigSecret: secrets}
	ch, err := tr.In(q, addr)
	if err != nil {
		t.Fatalf("transfer: %v", err)
	}
	var out []string
	for env := range ch {
		if env.Error != nil {
			out = append(out, tsigOutcome(env.Error))
		} else {
			out = append(out, "ok")
		}
	}
	return out
}

func axfrQuery(zone string, id uint16, k streamKey, now int64) *dns.Msg {
	q := new(dns.Msg).SetAxfr(zone)
	q.Id = id
	q.SetTsig(k.name, k.alg, 300, now)
	return q
}

// TestTsigStreamMiekg verifies AXFR streams that miekg's server signs
// (Transfer.Out with TsigSecret), tampered or not, with miekg's ReadMsg
// chaining and Blood's TsigStream.
func TestTsigStreamMiekg(t *testing.T) { testTsigStreamMiekg(t, 71, 150) }

func testTsigStreamMiekg(t *testing.T, seed int64, n int) {
	r := rand.New(rand.NewSource(seed))
	keys := streamKeys(r)
	secrets := streamSecrets(keys)
	var zones sync.Map
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Net: "tcp", TsigSecret: secrets, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		v, _ := zones.Load(q.Question[0].Name)
		ch := make(chan *dns.Envelope)
		go func() {
			for _, e := range v.([][]dns.RR) {
				ch <- &dns.Envelope{RR: e}
			}
			close(ch)
		}()
		if err := new(dns.Transfer).Out(w, q, ch); err != nil {
			for range ch {
			}
		}
		w.Close()
	})}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	addr := ln.Addr().String()
	var cases []streamCase
	var others [][][]byte
	tamperedIn := 0
	for i := 0; i < n; i++ {
		zone := fmt.Sprintf("s%d.example.", i)
		envs := streamEnvelopes(r, zone)
		zones.Store(zone, envs)
		k := keys[r.Intn(len(keys))]
		id := uint16(r.Intn(65536))
		now := time.Now().Unix()
		qwire, qmac, err := dns.TsigGenerate(axfrQuery(zone, id, k, now), k.secret, "", false)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(conn, qwire); err != nil {
			t.Fatal(err)
		}
		wires, err := readFrames(conn)
		conn.Close()
		if err != nil || len(wires) != len(envs) {
			t.Fatalf("stream %d: %d of %d messages: %v", i, len(wires), len(envs), err)
		}
		// miekg's own client takes it.
		if got := transferIn(t, axfrQuery(zone, id, k, now), addr, secrets); strings.Join(got, ",") != strings.TrimSuffix(strings.Repeat("ok,", len(envs)), ",") {
			t.Fatalf("stream %d: Transfer.In: %v", i, got)
		}
		c := tamperStream(r, streamCase{key: k, requestMAC: qmac, wires: wires}, others)
		if checkIn(t, c, len(wires), axfrQuery(zone, id, k, now), secrets) {
			tamperedIn++
		}
		cases = append(cases, c)
		if k == keys[0] || r.Intn(2) == 0 {
			others = append(others, wires)
		}
	}
	t.Logf("%d tampered streams through Transfer.In", tamperedIn)
	checkStreams(t, cases, "miekg-signed")
}

// TestTsigStreamBlood signs AXFR streams with Blood's TsigStream, some
// messages unsigned, compares them with miekg's chained TsigGenerate,
// passes them through miekg's Transfer.In, and verifies them tampered or
// not.
func TestTsigStreamBlood(t *testing.T) { testTsigStreamBlood(t, 73, 150) }

func testTsigStreamBlood(t *testing.T, seed int64, n int) {
	r := rand.New(rand.NewSource(seed))
	keys := streamKeys(r)
	secrets := streamSecrets(keys)
	type stream struct {
		zone    string
		id      uint16
		key     streamKey
		now     int64
		msgs    []*dns.Msg
		qmac    string
		wires   [][]byte
		lastMAC string
	}
	var streams []stream
	var lines []string
	for i := 0; i < n; i++ {
		s := stream{zone: fmt.Sprintf("b%d.example.", i), id: uint16(r.Intn(65536)), key: keys[r.Intn(len(keys))], now: time.Now().Unix()}
		envs := streamEnvelopes(r, s.zone)
		var stubs []string
		for j, e := range envs {
			m := new(dns.Msg)
			m.Id, m.Response, m.Authoritative = s.id, true, true
			m.Question = []dns.Question{{Name: s.zone, Qtype: dns.TypeAXFR, Qclass: dns.ClassINET}}
			m.Answer = e
			// Now and then an unsigned message, the first more rarely.
			if (j == 0 && r.Intn(20) != 0) || (j > 0 && r.Intn(6) != 0) {
				m.SetTsig(s.key.name, s.key.alg, 300, s.now)
			}
			w, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			s.msgs = append(s.msgs, m)
			stubs = append(stubs, hex.EncodeToString(w))
		}
		_, qmac, err := dns.TsigGenerate(axfrQuery(s.zone, s.id, s.key, s.now), s.key.secret, "", false)
		if err != nil {
			t.Fatal(err)
		}
		s.qmac = qmac
		mac, _ := hex.DecodeString(qmac)
		lines = append(lines, fmt.Sprintf("sign\t%x\t%x\t%d\t%s", s.key.secret, mac, s.now, strings.Join(stubs, ",")))
		streams = append(streams, s)
	}
	rows := runStreamOracle(t, lines)
	unsigned := 0
	for i := range streams {
		s := &streams[i]
		f := strings.Split(rows[i], "\t")
		if len(f) != 3 || f[0] != "ok" {
			t.Fatalf("stream %d: %s", i, rows[i])
		}
		for _, h := range strings.Split(f[1], ",") {
			w, _ := hex.DecodeString(h)
			s.wires = append(s.wires, w)
		}
		s.lastMAC = f[2]
		want, wantMAC, err := refSignStream(s.msgs, s.key.secret, s.qmac)
		if err != nil {
			t.Fatal(err)
		}
		if hexList(want) != hexList(s.wires) || wantMAC != s.lastMAC {
			t.Errorf("stream %d:\n want %s %s\n  got %s %s", i, hexList(want), wantMAC, f[1], f[2])
		}
		for _, m := range s.msgs {
			if m.IsTsig() == nil {
				unsigned++
			}
		}
	}
	t.Logf("%d streams signed, %d unsigned messages", len(streams), unsigned)
	// miekg's Transfer.In takes each, from a server that replays it.
	var cases []streamCase
	var others [][][]byte
	tamperedIn := 0
	for i, s := range streams {
		got := serveIn(t, s.wires, axfrQuery(s.zone, s.id, s.key, s.now), secrets)
		if want := strings.TrimSuffix(strings.Repeat("ok,", len(s.wires)), ","); strings.Join(got, ",") != want {
			t.Errorf("stream %d: Transfer.In: %v", i, got)
		}
		c := tamperStream(r, streamCase{key: s.key, requestMAC: s.qmac, wires: s.wires}, others)
		if checkIn(t, c, len(s.wires), axfrQuery(s.zone, s.id, s.key, s.now), secrets) {
			tamperedIn++
		}
		cases = append(cases, c)
		if s.key == keys[0] || r.Intn(2) == 0 {
			others = append(others, s.wires)
		}
	}
	t.Logf("%d tampered streams through Transfer.In", tamperedIn)
	checkStreams(t, cases, "blood-signed")
}

// notLastBucket is whether got is Blood refusing the tampered message of
// an "append forged" or "trailing bytes" stream with .NotLast (README),
// the outcomes before it the same: miekg's chaining fails it with a bad
// signature (ARCOUNT is under the MAC), or takes trailing octets.
func notLastBucket(c streamCase, got []string) bool {
	i := c.index
	if len(got) != i+1 || len(c.want) <= i || got[i] != notLastText || strings.Join(got[:i], ",") != strings.Join(c.want[:i], ",") {
		return false
	}
	return (c.tamper == "append forged" && c.want[i] == dns.ErrSig.Error()) || (c.tamper == "trailing bytes" && c.want[i] == "ok")
}

// inside is whether the tamper keeps the first and last messages where
// they are, so that Transfer.In's SOA checks do not come first: a drop,
// swap, strip, flip or insert in between. (A replacing message may be
// unsigned, with another ID: In's ErrId.)
func inside(c streamCase, n int) bool {
	switch c.tamper {
	case "drop", "swap", "strip", "flip header", "flip MAC", "insert unsigned":
		return c.index >= 1 && c.hi < n-1
	}
	return false
}

// checkIn replays a stream tampered inside (see inside) that ReadMsg's
// chaining fails to miekg's Transfer.In, which must fail the same way
// at the same message: that is, refVerifyStream is what In does. It
// reports whether it checked.
func checkIn(t *testing.T, c streamCase, n int, q *dns.Msg, secrets map[string]string) bool {
	t.Helper()
	ref := refVerifyStream(c.wires, c.key.secret, c.requestMAC)
	// miekg's own client fails a forged message as its ReadMsg chaining
	// does: a bad signature, from ARCOUNT.
	forged := c.tamper == "append forged" && ref[len(ref)-1] == dns.ErrSig.Error()
	if !forged && (!inside(c, n) || strings.HasPrefix(ref[len(ref)-1], "run")) {
		return false
	}
	got := serveIn(t, c.wires, q, secrets)
	want := append([]string(nil), ref...)
	for j := range want {
		if want[j] == "unsigned" {
			want[j] = "ok"
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") || (c.tamper == "append forged" && !forged) {
		t.Errorf("%s at %d: Transfer.In %v, ReadMsg chaining %v", c.tamper, c.index, got, ref)
	}
	return true
}

// serveIn replays wires to Transfer.In for q from a one-shot server.
func serveIn(t *testing.T, wires [][]byte, q *dns.Msg, secrets map[string]string) []string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		if _, err := io.ReadFull(conn, make([]byte, binary.BigEndian.Uint16(l[:]))); err != nil {
			return
		}
		for _, w := range wires {
			if writeFrame(conn, w) != nil {
				return
			}
		}
	}()
	got := transferIn(t, q, ln.Addr().String(), secrets)
	<-done
	return got
}
