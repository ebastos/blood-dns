package interop

// Comparative signed DoT AXFR server baseline. Opt-in helper called by
// TestBaselineXfr: it drives the Blood dot-out oracle (startDotOutBlood)
// and a matching miekg/dns TLS 1.3 server with the same Go miekg
// Transfer client over loopback, measuring fresh-handshake AXFR walls
// and transfer rates. The queued workload drains a small batch of
// simultaneous clients; Blood's oracle accepts serially, so it is a
// queue-drain baseline, not a concurrency-scaling claim.

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	benchXfrWarmup             = 10
	benchXfrSamples            = 200
	benchXfrQueuedClients      = 4
	benchXfrQueuedWarmupRounds = 3
	benchXfrQueuedRounds       = 50
)

func benchXfrSOA() dns.RR {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:      "ns.example.",
		Mbox:    "admin.example.",
		Serial:  5,
		Refresh: 0,
		Retry:   0,
		Expire:  0,
		Minttl:  0,
	}
}

func benchXfrA(name string) dns.RR {
	return &dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("127.0.0.1"),
	}
}

// benchXfrVerify checks the same three signed envelopes as the Blood
// dot-out normal handler: [SOA, A a], [A b], [SOA].
func benchXfrVerify(envs []*dns.Envelope) error {
	want := [][]string{
		{benchXfrSOA().String(), benchXfrA("a.example.").String()},
		{benchXfrA("b.example.").String()},
		{benchXfrSOA().String()},
	}
	if len(envs) != len(want) {
		return fmt.Errorf("envelopes = %d, want %d", len(envs), len(want))
	}
	for i, env := range envs {
		if env == nil {
			return fmt.Errorf("envelope %d is nil", i)
		}
		if env.Error != nil {
			return fmt.Errorf("envelope %d error: %v", i, env.Error)
		}
		if len(env.RR) != len(want[i]) {
			return fmt.Errorf("envelope %d records = %d, want %d", i, len(env.RR), len(want[i]))
		}
		for j, rr := range env.RR {
			if got := rr.String(); got != want[i][j] {
				return fmt.Errorf("envelope %d record %d = %q, want %q", i, j, got, want[i][j])
			}
		}
	}
	return nil
}

// benchXfrClient performs one fresh verified TLS 1.3 + ALPN "dot"
// handshake and signed AXFR, returning the handshake+transfer wall.
func benchXfrClient(addr string, roots *x509.CertPool, id uint16) (time.Duration, error) {
	q := signedTransferQuery(id, "key.", false, 0)
	cfg := &tls.Config{
		ServerName: dotOutServerName,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"dot"},
	}
	start := time.Now()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return time.Since(start), err
	}
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != "dot" {
		_ = conn.Close()
		return time.Since(start), fmt.Errorf("alpn %q, want dot", proto)
	}
	envs, err := dotOutTransfer(conn, q, dotOutOKSecrets())
	if err != nil {
		return time.Since(start), err
	}
	if err := benchXfrVerify(envs); err != nil {
		return time.Since(start), err
	}
	return time.Since(start), nil
}

func benchXfrMiekgServe(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) != 1 || r.Question[0].Name != "example." || r.Question[0].Qtype != dns.TypeAXFR {
		return
	}
	ts := r.IsTsig()
	if ts == nil || ts.Hdr.Name != "key." || w.TsigStatus() != nil {
		return
	}
	ch := make(chan *dns.Envelope, 3)
	ch <- &dns.Envelope{RR: []dns.RR{benchXfrSOA(), benchXfrA("a.example.")}}
	ch <- &dns.Envelope{RR: []dns.RR{benchXfrA("b.example.")}}
	ch <- &dns.Envelope{RR: []dns.RR{benchXfrSOA()}}
	close(ch)
	_ = new(dns.Transfer).Out(w, r, ch)
}

// startBenchXfrMiekg starts the matching miekg/dns TLS 1.3 server over
// loopback with the pinned dot PKI, ALPN "dot" and the same TSIG key.
func startBenchXfrMiekg(t *testing.T) string {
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
		Listener:   ln,
		Handler:    dns.HandlerFunc(benchXfrMiekgServe),
		TsigSecret: map[string]string{"key.": dotOutSecret},
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

func benchXfrRunSingle(t *testing.T, addr string, roots *x509.CertPool, warmup, samples int, consume func()) (float64, float64) {
	t.Helper()
	for i := 0; i < warmup; i++ {
		if _, err := benchXfrClient(addr, roots, uint16(i+1)); err != nil {
			t.Fatalf("warmup %d: %v", i, err)
		}
		if consume != nil {
			consume()
		}
	}
	var total time.Duration
	for i := 0; i < samples; i++ {
		d, err := benchXfrClient(addr, roots, uint16(warmup+i+1))
		if err != nil {
			t.Fatalf("sample %d: %v", i, err)
		}
		if consume != nil {
			consume()
		}
		total += d
	}
	seconds := total.Seconds()
	return seconds * 1000 / float64(samples), float64(samples) / seconds
}

func benchXfrQueuedRound(addr string, roots *x509.CertPool, clients, idBase int) (time.Duration, error) {
	results := make(chan error, clients)
	start := time.Now()
	for i := 0; i < clients; i++ {
		go func(id int) {
			_, err := benchXfrClient(addr, roots, uint16(id))
			results <- err
		}(idBase + i)
	}
	var firstErr error
	for i := 0; i < clients; i++ {
		if err := <-results; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return time.Since(start), firstErr
}

func benchXfrRunQueued(t *testing.T, addr string, roots *x509.CertPool, warmupRounds, rounds, clients int, consume func()) (float64, float64) {
	t.Helper()
	id := 1
	for r := 0; r < warmupRounds; r++ {
		if _, err := benchXfrQueuedRound(addr, roots, clients, id); err != nil {
			t.Fatalf("queued warmup %d: %v", r, err)
		}
		id += clients
		for i := 0; i < clients; i++ {
			if consume != nil {
				consume()
			}
		}
	}
	var total time.Duration
	for r := 0; r < rounds; r++ {
		d, err := benchXfrQueuedRound(addr, roots, clients, id)
		if err != nil {
			t.Fatalf("queued sample %d: %v", r, err)
		}
		id += clients
		for i := 0; i < clients; i++ {
			if consume != nil {
				consume()
			}
		}
		total += d
	}
	seconds := total.Seconds()
	return seconds * 1000 / float64(rounds), float64(rounds*clients) / seconds
}

func baselineXfrServer(t *testing.T) {
	t.Helper()
	roots := dotSrvRoots(t)
	singleTotal := benchXfrWarmup + benchXfrSamples

	bloodSingle := startDotOutBlood(t, singleTotal, 5000, 0, 0, 0, "normal")
	consumeBloodSingle := func() {
		if got := bloodSingle.outcome(t); got != "ok 3" {
			t.Fatalf("Blood AXFR outcome = %q, want %q", got, "ok 3")
		}
	}
	bloodSingleMs, bloodSingleTPS := benchXfrRunSingle(t, bloodSingle.addr, roots, benchXfrWarmup, benchXfrSamples, consumeBloodSingle)
	bloodSingle.wait(t)

	goSingleAddr := startBenchXfrMiekg(t)
	goSingleMs, goSingleTPS := benchXfrRunSingle(t, goSingleAddr, roots, benchXfrWarmup, benchXfrSamples, nil)

	fmt.Printf("BASELINE\txfr\tserver_dot_axfr_wall\tms\t%.3f\t%.3f\n", bloodSingleMs, goSingleMs)
	fmt.Printf("BASELINE\txfr\tserver_dot_axfr_tps\ttransfers/s\t%.3f\t%.3f\n", bloodSingleTPS, goSingleTPS)

	queuedTotal := (benchXfrQueuedWarmupRounds + benchXfrQueuedRounds) * benchXfrQueuedClients
	bloodQueued := startDotOutBlood(t, queuedTotal, 5000, 0, 0, 0, "normal")
	consumeBloodQueued := func() {
		if got := bloodQueued.outcome(t); got != "ok 3" {
			t.Fatalf("Blood queued AXFR outcome = %q, want %q", got, "ok 3")
		}
	}
	bloodQueuedMs, bloodQueuedTPS := benchXfrRunQueued(t, bloodQueued.addr, roots, benchXfrQueuedWarmupRounds, benchXfrQueuedRounds, benchXfrQueuedClients, consumeBloodQueued)
	bloodQueued.wait(t)

	goQueuedAddr := startBenchXfrMiekg(t)
	goQueuedMs, goQueuedTPS := benchXfrRunQueued(t, goQueuedAddr, roots, benchXfrQueuedWarmupRounds, benchXfrQueuedRounds, benchXfrQueuedClients, nil)

	fmt.Printf("BASELINE\txfr\tserver_queued4_dot_axfr_batch_wall\tms\t%.3f\t%.3f\n", bloodQueuedMs, goQueuedMs)
	fmt.Printf("BASELINE\txfr\tserver_queued4_dot_axfr_tps\ttransfers/s\t%.3f\t%.3f\n", bloodQueuedTPS, goQueuedTPS)
}
