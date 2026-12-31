package interop

// Comparative loopback baseline for the DoT server adapter. This is
// opt-in (DNS_BASELINE=1) and reports sequential single-client numbers,
// not production throughput:
//
//   - handshake: fresh loopback TCP connection, then the TLS 1.3
//     handshake; startup and TCP connect are outside the timer.
//   - established queries: one persistent TLS connection, with warmup
//     queries before measurement; each timing covers writing one
//     pre-packed length-prefixed query and reading one reply frame.
//     Latencies are microseconds. Reply validation and representative
//     wire comparisons are outside the timer.
//
// The normal one-A-record replies are compared with compression on for
// both servers, matching Blood's response.pack() default. For the short
// name ("example.org.") the compressed reply is 45 octets; for the
// 241-octet wire QNAME (257-octet query wire) it is 273 octets on both
// sides. The benchmark-only payload rows use controlled TXT replies
// whose compressed wire length is exactly 512, 4096 or 32768 octets on
// both sides.
//
// Concurrency is intentionally not compared: the Blood oracle's
// accept_dot_connection loop serves one accepted connection to
// completion before accepting the next, while miekg serves accepted
// connections concurrently in goroutines. A concurrent benchmark
// would mostly measure that structural difference.
//
// Both sides use the same pinned certificate/key, TLS 1.3 only, exact
// ALPN "dot", authoritative responses, and the same measured reply
// lengths and bytes.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	benchDotWarmupHandshakes = 25
	benchDotHandshakeSamples = 200
	benchDotWarmupQueries    = 100
	benchDotQuerySamples     = 1000
)

// benchDotTLSConfig matches dotSrvDial's client verification while
// pinning both ends to TLS 1.3; both servers are configured for exact
// ALPN "dot".
func benchDotTLSConfig(roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		ServerName: "dot.example",
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"dot"},
	}
}

func benchDotCheckState(conn *tls.Conn) error {
	state := conn.ConnectionState()
	if !state.HandshakeComplete {
		return fmt.Errorf("handshake not complete")
	}
	if state.Version != tls.VersionTLS13 {
		return fmt.Errorf("TLS version %x, want TLS 1.3", state.Version)
	}
	if state.NegotiatedProtocol != "dot" {
		return fmt.Errorf("ALPN %q, want %q", state.NegotiatedProtocol, "dot")
	}
	return nil
}

// benchDotHandshakeOnce returns the connection and the duration of the
// TLS handshake alone (after the loopback TCP connect).
func benchDotHandshakeOnce(addr string, roots *x509.CertPool) (*tls.Conn, time.Duration, error) {
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, 0, fmt.Errorf("tcp dial %s: %w", addr, err)
	}
	if err := raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		_ = raw.Close()
		return nil, 0, fmt.Errorf("tcp deadline: %w", err)
	}
	conn := tls.Client(raw, benchDotTLSConfig(roots))
	start := time.Now()
	if err := conn.Handshake(); err != nil {
		elapsed := time.Since(start)
		_ = conn.Close()
		return nil, elapsed, fmt.Errorf("TLS handshake %s: %w", addr, err)
	}
	elapsed := time.Since(start)
	if err := benchDotCheckState(conn); err != nil {
		_ = conn.Close()
		return nil, elapsed, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, elapsed, fmt.Errorf("clear deadline: %w", err)
	}
	return conn, elapsed, nil
}

func benchDotHandshakes(t *testing.T, addr string, roots *x509.CertPool, warmup, samples int) ([]float64, time.Duration) {
	t.Helper()
	for i := 0; i < warmup; i++ {
		conn, _, err := benchDotHandshakeOnce(addr, roots)
		if err != nil {
			t.Fatalf("handshake warmup %d: %v", i, err)
		}
		_ = conn.Close()
	}
	values := make([]float64, samples)
	var total time.Duration
	for i := 0; i < samples; i++ {
		conn, elapsed, err := benchDotHandshakeOnce(addr, roots)
		if err != nil {
			t.Fatalf("handshake sample %d: %v", i, err)
		}
		values[i] = float64(elapsed) / float64(time.Microsecond)
		total += elapsed
		_ = conn.Close()
	}
	return values, total
}

// startDotBenchMiekg is the equivalent benchmark-only miekg handler.
// It mirrors startDotSrvMiekg's TLS setup and answer semantics, but
// sets Compress=true so the reply wire matches Blood's response.pack()
// compression. A positive payloadSize selects the same controlled TXT
// reply as the Blood oracle's benchmark-only modes.
func startDotBenchMiekg(t *testing.T, maxQueries, payloadSize int) string {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(dotLeafPem+"\n"+dotCAPem), []byte(dotKeyPem))
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		NextProtos:   []string{"dot"},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &dns.Server{
		Listener: ln,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			_ = w.WriteMsg(benchDotMiekgReply(r, payloadSize))
		}),
		MaxTCPQueries: maxQueries,
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

func benchDotMiekgReply(r *dns.Msg, payloadSize int) *dns.Msg {
	m := new(dns.Msg)
	m.Id = r.Id
	m.Response = true
	m.Opcode = r.Opcode
	m.RecursionDesired = r.RecursionDesired
	m.CheckingDisabled = r.CheckingDisabled
	m.Authoritative = true
	m.Question = r.Question
	m.Compress = true
	if len(r.Question) != 1 {
		return m
	}
	if payloadSize > 0 {
		rdata := payloadSize - 41
		full := rdata / 256
		rem := rdata % 256
		txt := make([]string, 0, full+1)
		for i := 0; i < full; i++ {
			txt = append(txt, strings.Repeat("a", 255))
		}
		if rem > 0 {
			txt = append(txt, strings.Repeat("b", rem-1))
		}
		m.Answer = []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 42},
			Txt: txt,
		}}
		return m
	}
	m.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 42},
		A:   net.IPv4(127, 0, 0, 1),
	}}
	return m
}

func benchDotPackFrame(t *testing.T, q *dns.Msg) []byte {
	t.Helper()
	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	frame := make([]byte, 2+len(wire))
	frame[0] = byte(len(wire) >> 8)
	frame[1] = byte(len(wire))
	copy(frame[2:], wire)
	return frame
}

func benchDotWriteFrame(conn net.Conn, frame []byte) error {
	for len(frame) > 0 {
		n, err := conn.Write(frame)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

func benchDotValidateReply(t *testing.T, q *dns.Msg, wire []byte, wantLen int) {
	t.Helper()
	if len(wire) != wantLen {
		t.Fatalf("reply wire length %d, want %d", len(wire), wantLen)
	}
	m := new(dns.Msg)
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	if m.Id != q.Id || !m.Response || !m.Authoritative || m.Rcode != dns.RcodeSuccess || m.Opcode != dns.OpcodeQuery {
		t.Fatalf("reply header id=%d response=%v aa=%v rcode=%d opcode=%d", m.Id, m.Response, m.Authoritative, m.Rcode, m.Opcode)
	}
	if len(m.Question) != 1 || m.Question[0].Name != q.Question[0].Name || m.Question[0].Qtype != q.Question[0].Qtype || m.Question[0].Qclass != dns.ClassINET {
		t.Fatalf("reply question %v, want %v", m.Question, q.Question)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("reply answers %d, want 1", len(m.Answer))
	}
	if q.Question[0].Qtype == dns.TypeTXT {
		txt, ok := m.Answer[0].(*dns.TXT)
		if !ok {
			t.Fatalf("reply answer %T, want *dns.TXT", m.Answer[0])
		}
		if txt.Hdr.Name != q.Question[0].Name || txt.Hdr.Class != dns.ClassINET || txt.Hdr.Ttl != 42 {
			t.Fatalf("reply TXT header %v, want %s IN 42", txt.Hdr, q.Question[0].Name)
		}
		rdata := wantLen - 41
		full := rdata / 256
		rem := rdata % 256
		wantChunks := full
		if rem > 0 {
			wantChunks++
		}
		if len(txt.Txt) != wantChunks {
			t.Fatalf("reply TXT chunks %d, want %d", len(txt.Txt), wantChunks)
		}
		for i, chunk := range txt.Txt {
			wantChunkLen := 255
			if i == len(txt.Txt)-1 && rem > 0 {
				wantChunkLen = rem - 1
			}
			if len(chunk) != wantChunkLen {
				t.Fatalf("reply TXT chunk %d length %d, want %d", i, len(chunk), wantChunkLen)
			}
		}
		return
	}
	a, ok := m.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("reply answer %T, want *dns.A", m.Answer[0])
	}
	if a.Hdr.Name != q.Question[0].Name || a.Hdr.Class != dns.ClassINET || a.Hdr.Ttl != 42 || !a.A.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("reply A %v, want %s IN A 127.0.0.1 TTL 42", a, q.Question[0].Name)
	}
}

func benchDotQueries(
	t *testing.T,
	addr string,
	roots *x509.CertPool,
	qname string,
	qtype uint16,
	warmup, samples, wantReplyLen int,
) ([]float64, time.Duration, []byte) {
	t.Helper()
	conn, _, err := benchDotHandshakeOnce(addr, roots)
	if err != nil {
		t.Fatalf("query connection: %v", err)
	}
	defer func() { _ = conn.Close() }()

	q := new(dns.Msg).SetQuestion(qname, qtype)
	q.Id = 0x4242
	frame := benchDotPackFrame(t, q)
	exchange := func() (time.Duration, []byte) {
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("query deadline: %v", err)
		}
		start := time.Now()
		if err := benchDotWriteFrame(conn, frame); err != nil {
			t.Fatalf("write query: %v", err)
		}
		wire, err := dotSrvReadFrame(conn)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
		return elapsed, wire
	}

	var sampleWire []byte
	for i := 0; i < warmup; i++ {
		_, wire := exchange()
		benchDotValidateReply(t, q, wire, wantReplyLen)
		if i == 0 {
			sampleWire = append([]byte(nil), wire...)
		}
	}
	values := make([]float64, samples)
	var total time.Duration
	for i := 0; i < samples; i++ {
		elapsed, wire := exchange()
		benchDotValidateReply(t, q, wire, wantReplyLen)
		values[i] = float64(elapsed) / float64(time.Microsecond)
		total += elapsed
	}
	return values, total, sampleWire
}

func benchDotCompareReplies(t *testing.T, label string, blood, goWire []byte) {
	t.Helper()
	if len(blood) != len(goWire) {
		t.Fatalf("%s: reply lengths Blood %d, Go %d", label, len(blood), len(goWire))
	}
	if bytes.Equal(blood, goWire) {
		return
	}
	for i := range blood {
		if blood[i] != goWire[i] {
			t.Fatalf("%s: reply wire differs at octet %d: Blood %02x, Go %02x", label, i, blood[i], goWire[i])
		}
	}
}

func benchDotPercentiles(samples []float64) (float64, float64, float64) {
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	rank := func(p float64) float64 {
		if len(sorted) == 0 {
			return 0
		}
		idx := int(math.Ceil(p*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return sorted[idx]
	}
	return rank(0.50), rank(0.95), rank(0.99)
}

func benchDotRate(samples int, total time.Duration) float64 {
	if total <= 0 {
		return 0
	}
	return float64(samples) / total.Seconds()
}

// benchDotLongName has a 241-octet wire QNAME: three 63-octet labels
// plus a 47-octet label (236 label octets, four label lengths and the
// root). Its query wire is 257 octets and its compressed one-A reply is
// 273 octets on both servers.
func benchDotLongName() string {
	a := strings.Repeat("a", 63)
	return a + "." + a + "." + a + "." + strings.Repeat("d", 47) + "."
}

func benchDotEmit(slug, unit string, blood, goValue float64) {
	for _, r := range slug {
		if !(r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			panic("invalid baseline slug: " + slug)
		}
	}
	if strings.ContainsAny(unit, " \t\r\n") {
		panic("invalid baseline unit: " + unit)
	}
	fmt.Printf("BASELINE\tdot\t%s\t%s\t%.3f\t%.3f\n", slug, unit, blood, goValue)
}

func benchDotEmitSeries(prefix string, blood, goValues []float64, bloodTotal, goTotal time.Duration, rateUnit string) {
	b50, b95, b99 := benchDotPercentiles(blood)
	g50, g95, g99 := benchDotPercentiles(goValues)
	benchDotEmit(prefix+"_p50", "us", b50, g50)
	benchDotEmit(prefix+"_p95", "us", b95, g95)
	benchDotEmit(prefix+"_p99", "us", b99, g99)
	benchDotEmit(prefix+"_rate", rateUnit,
		benchDotRate(len(blood), bloodTotal),
		benchDotRate(len(goValues), goTotal))
}

// TestBaselineDot is opt-in because it measures wall-clock timings over
// loopback. Run with DNS_BASELINE=1 go test -run '^TestBaselineDot$' -v.
func TestBaselineDot(t *testing.T) {
	if os.Getenv("DNS_BASELINE") != "1" {
		t.Skip("set DNS_BASELINE=1 to run the loopback DoT server baseline")
	}
	roots := dotSrvRoots(t)

	// Handshake baseline: fresh connections that complete TLS 1.3 and
	// ALPN "dot", then close without sending a query.
	handshakeConns := benchDotWarmupHandshakes + benchDotHandshakeSamples
	bloodHandshake := startDotSrvBlood(t, handshakeConns, 5000, 0)
	goHandshake := startDotSrvMiekg(t, 0)
	bloodHand, bloodHandTotal := benchDotHandshakes(t, bloodHandshake.addr, roots, benchDotWarmupHandshakes, benchDotHandshakeSamples)
	for i := 0; i < handshakeConns; i++ {
		if got := bloodHandshake.outcome(t); got != "ok 0" {
			t.Fatalf("Blood handshake connection %d outcome %q, want ok 0", i, got)
		}
	}
	bloodHandshake.wait(t)
	goHand, goHandTotal := benchDotHandshakes(t, goHandshake, roots, benchDotWarmupHandshakes, benchDotHandshakeSamples)
	benchDotEmitSeries("handshake", bloodHand, goHand, bloodHandTotal, goHandTotal, "conn/s")

	// Established-query baseline with the normal authoritative A reply.
	// Leave one query of headroom so the server closes only after the
	// client closes.
	queriesPerConn := benchDotWarmupQueries + benchDotQuerySamples
	maxQueries := queriesPerConn + 1
	shortName := "example.org."
	bloodQueries := startDotSrvBlood(t, 2, 5000, maxQueries)
	goQueries := startDotBenchMiekg(t, maxQueries, 0)

	bloodShort, bloodShortTotal, bloodShortWire := benchDotQueries(t, bloodQueries.addr, roots, shortName, dns.TypeA, benchDotWarmupQueries, benchDotQuerySamples, 45)
	bloodLong, bloodLongTotal, bloodLongWire := benchDotQueries(t, bloodQueries.addr, roots, benchDotLongName(), dns.TypeA, benchDotWarmupQueries, benchDotQuerySamples, 273)
	for i := 0; i < 2; i++ {
		want := fmt.Sprintf("ok %d", queriesPerConn)
		if got := bloodQueries.outcome(t); got != want {
			t.Fatalf("Blood query connection %d outcome %q, want %q", i, got, want)
		}
	}
	bloodQueries.wait(t)

	goShort, goShortTotal, goShortWire := benchDotQueries(t, goQueries, roots, shortName, dns.TypeA, benchDotWarmupQueries, benchDotQuerySamples, 45)
	goLong, goLongTotal, goLongWire := benchDotQueries(t, goQueries, roots, benchDotLongName(), dns.TypeA, benchDotWarmupQueries, benchDotQuerySamples, 273)
	benchDotCompareReplies(t, "established_short", bloodShortWire, goShortWire)
	benchDotCompareReplies(t, "established_long", bloodLongWire, goLongWire)
	benchDotEmitSeries("established_short", bloodShort, goShort, bloodShortTotal, goShortTotal, "queries/s")
	benchDotEmitSeries("established_long", bloodLong, goLong, bloodLongTotal, goLongTotal, "queries/s")

	// Controlled response sizes: Blood's benchmark-only TXT handler and
	// the equivalent Go handler both emit exact compressed wire lengths.
	payloads := []struct {
		slug string
		mode string
		size int
	}{
		{"established_payload_512", "bench512", 512},
		{"established_payload_4096", "bench4096", 4096},
		{"established_payload_32768", "bench32768", 32768},
	}
	for _, payload := range payloads {
		bloodPayload := startDotSrvBloodMode(t, 1, 5000, maxQueries, payload.mode)
		goPayload := startDotBenchMiekg(t, maxQueries, payload.size)
		bloodValues, bloodTotal, bloodWire := benchDotQueries(t, bloodPayload.addr, roots, shortName, dns.TypeTXT, benchDotWarmupQueries, benchDotQuerySamples, payload.size)
		want := fmt.Sprintf("ok %d", queriesPerConn)
		if got := bloodPayload.outcome(t); got != want {
			t.Fatalf("Blood %s outcome %q, want %q", payload.slug, got, want)
		}
		bloodPayload.wait(t)
		goValues, goTotal, goWire := benchDotQueries(t, goPayload, roots, shortName, dns.TypeTXT, benchDotWarmupQueries, benchDotQuerySamples, payload.size)
		benchDotCompareReplies(t, payload.slug, bloodWire, goWire)
		benchDotEmitSeries(payload.slug, bloodValues, goValues, bloodTotal, goTotal, "queries/s")
	}
}
