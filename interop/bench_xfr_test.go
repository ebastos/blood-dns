package interop

// TestBaselineXfr compares Blood's transfer clients (the oracle's
// bench-xfr command) with miekg/dns's Transfer.In over the same Go
// servers and payloads. It is opt-in with DNS_BASELINE=1.
//
// Both clients run one untimed warmup and the same number of timed
// transfers for every workload. Each timed transfer measures:
//   - elapsed_ms: dial, TLS handshake and query write through the last
//     envelope (process startup and setup are outside the timer);
//   - records_per_second: answer records divided by the median elapsed
//     time;
//   - first_record_ms: elapsed time until the first non-empty envelope;
//   - payload_mib_per_s: packed DNS reply bytes (message header, question
//     and answer section, without TSIG or transport framing) divided by
//     the median elapsed time.
//
// The servers are created once and serve all workloads by query ID.
// The reported values are medians over the timed runs.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	xfrClientChunkRecords = 500
	xfrClientWarmup       = 1
)

type xfrClientSample struct {
	records   int
	messages  int
	firstNs   int64
	elapsedNs int64
}

type xfrClientWorkload struct {
	slug         string
	transport    string // "tcp" or "tls"
	signed       bool
	kind         string // "axfr" or "ixfr"
	repeats      int
	query        *dns.Msg
	msgs         [][]dns.RR
	wantRecords  int
	wantMessages int
	payloadBytes int64
}

func xfrClientChunk(rrs []dns.RR) [][]dns.RR {
	var out [][]dns.RR
	for len(rrs) > 0 {
		n := len(rrs)
		if n > xfrClientChunkRecords {
			n = xfrClientChunkRecords
		}
		out = append(out, rrs[:n:n])
		rrs = rrs[n:]
	}
	return out
}

func xfrClientA(prefix string, i int) dns.RR {
	return &dns.A{
		Hdr: dns.RR_Header{
			Name:   fmt.Sprintf("%s%06d.example.", prefix, i),
			Rrtype: dns.TypeA,
			Class:  dns.ClassINET,
			Ttl:    60,
		},
		A: net.IPv4(192, 0, 2, byte(i%254+1)),
	}
}

func xfrClientAXFRMsgs(serial uint32, n int) [][]dns.RR {
	rrs := make([]dns.RR, 0, n+2)
	rrs = append(rrs, xfrSoa(serial))
	for i := 0; i < n; i++ {
		rrs = append(rrs, xfrClientA("h", i))
	}
	rrs = append(rrs, xfrSoa(serial))
	return xfrClientChunk(rrs)
}

func xfrClientIXFRIncrementalMsgs(oldSerial, serial uint32, n int) [][]dns.RR {
	deletes := n / 2
	adds := n - deletes
	rrs := make([]dns.RR, 0, n+4)
	rrs = append(rrs, xfrSoa(serial), xfrSoa(oldSerial))
	for i := 0; i < deletes; i++ {
		rrs = append(rrs, xfrClientA("d", i))
	}
	rrs = append(rrs, xfrSoa(serial))
	for i := 0; i < adds; i++ {
		rrs = append(rrs, xfrClientA("a", i))
	}
	rrs = append(rrs, xfrSoa(serial))
	return xfrClientChunk(rrs)
}

func xfrClientQuery(kind string, qser uint32, signed bool, id uint16) *dns.Msg {
	var q *dns.Msg
	if kind == "axfr" {
		q = new(dns.Msg).SetAxfr("example.")
	} else {
		q = new(dns.Msg).SetIxfr("example.", qser, "ns.example.", "admin.example.")
	}
	q.Id = id
	if signed {
		q.SetTsig("key.", dns.HmacSHA256, 300, 0)
		q.IsTsig().OrigId = id
	}
	return q
}

func xfrClientPayloadBytes(q *dns.Msg, msgs [][]dns.RR) int64 {
	var total int64
	for _, rrs := range msgs {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		m.Answer = rrs
		b, err := m.Pack()
		if err != nil {
			panic(err)
		}
		total += int64(len(b))
	}
	return total
}

func xfrClientNewWorkload(slug, transport string, signed bool, kind string, qser uint32, msgs [][]dns.RR, repeats int, id uint16) *xfrClientWorkload {
	q := xfrClientQuery(kind, qser, signed, id)
	wantRecords := 0
	for _, rrs := range msgs {
		wantRecords += len(rrs)
	}
	return &xfrClientWorkload{
		slug:         slug,
		transport:    transport,
		signed:       signed,
		kind:         kind,
		repeats:      repeats,
		query:        q,
		msgs:         msgs,
		wantRecords:  wantRecords,
		wantMessages: len(msgs),
		payloadBytes: xfrClientPayloadBytes(q, msgs),
	}
}

func xfrClientWorkloads() []*xfrClientWorkload {
	axfr := map[int][][]dns.RR{
		100:    xfrClientAXFRMsgs(101, 100),
		1000:   xfrClientAXFRMsgs(101, 1000),
		10000:  xfrClientAXFRMsgs(101, 10000),
		100000: xfrClientAXFRMsgs(101, 100000),
	}
	inc := map[int][][]dns.RR{
		10:   xfrClientIXFRIncrementalMsgs(100, 101, 10),
		100:  xfrClientIXFRIncrementalMsgs(100, 101, 100),
		1000: xfrClientIXFRIncrementalMsgs(100, 101, 1000),
	}
	current := [][]dns.RR{{xfrSoa(100)}}

	transports := []struct {
		tag       string
		transport string
		signed    bool
	}{
		{"tcp", "tcp", false},
		{"tls", "tls", false},
		{"tls_signed", "tls", true},
	}
	axfrSizes := []struct {
		tag     string
		n       int
		repeats int
	}{
		{"100", 100, 11},
		{"1k", 1000, 11},
		{"10k", 10000, 11},
		{"100k", 100000, 11},
	}
	incSizes := []struct {
		tag     string
		n       int
		repeats int
	}{
		{"10", 10, 11},
		{"100", 100, 11},
		{"1k", 1000, 11},
	}

	var out []*xfrClientWorkload
	id := uint16(1)
	for _, tr := range transports {
		for _, sz := range axfrSizes {
			slug := "client_axfr_" + tr.tag + "_" + sz.tag
			out = append(out, xfrClientNewWorkload(slug, tr.transport, tr.signed, "axfr", 0, axfr[sz.n], sz.repeats, id))
			id++
		}
		for _, sz := range incSizes {
			slug := "client_ixfr_incremental_" + tr.tag + "_" + sz.tag
			out = append(out, xfrClientNewWorkload(slug, tr.transport, tr.signed, "ixfr", 100, inc[sz.n], sz.repeats, id))
			id++
		}
		slug := "client_ixfr_full_" + tr.tag + "_1k"
		out = append(out, xfrClientNewWorkload(slug, tr.transport, tr.signed, "ixfr", 100, axfr[1000], 11, id))
		id++
		slug = "client_ixfr_current_" + tr.tag
		out = append(out, xfrClientNewWorkload(slug, tr.transport, tr.signed, "ixfr", 100, current, 11, id))
		id++
	}
	return out
}

func xfrClientValidate(s xfrClientSample, w *xfrClientWorkload) error {
	if s.records != w.wantRecords {
		return fmt.Errorf("records = %d, want %d", s.records, w.wantRecords)
	}
	if s.messages != w.wantMessages {
		return fmt.Errorf("messages = %d, want %d", s.messages, w.wantMessages)
	}
	if s.firstNs <= 0 || s.elapsedNs <= 0 || s.firstNs > s.elapsedNs {
		return fmt.Errorf("timing first = %d ns, elapsed = %d ns", s.firstNs, s.elapsedNs)
	}
	return nil
}

// xfrClientGoOnce runs one miekg/dns Transfer.In against addr. For TLS it
// dials with the same pinned roots, SNI and ALPN "dot" as Blood's client.
func xfrClientGoOnce(w *xfrClientWorkload, addr string, roots *x509.CertPool) (xfrClientSample, error) {
	q := w.query.Copy()
	stampNow(q)
	var s xfrClientSample
	var tr *dns.Transfer
	var start time.Time
	if w.transport == "tcp" {
		tr = &dns.Transfer{
			DialTimeout:  5 * time.Second,
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 30 * time.Second,
			TsigSecret:   xfrServerSecrets,
		}
		start = time.Now()
	} else {
		cfg := &tls.Config{
			ServerName: "dot.example",
			RootCAs:    roots,
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"dot"},
		}
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		start = time.Now()
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
		if err != nil {
			return s, err
		}
		if proto := conn.ConnectionState().NegotiatedProtocol; proto != "dot" {
			_ = conn.Close()
			return s, fmt.Errorf("alpn %q, want dot", proto)
		}
		tr = &dns.Transfer{
			Conn:         &dns.Conn{Conn: conn},
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 30 * time.Second,
			TsigSecret:   xfrServerSecrets,
		}
	}
	ch, err := tr.In(q, addr)
	if err != nil {
		if tr.Conn != nil {
			_ = tr.Close()
		}
		return s, err
	}
	first := int64(-1)
	elapsed := int64(0)
	var envErr error
	for env := range ch {
		now := int64(time.Since(start))
		if env == nil {
			if envErr == nil {
				envErr = fmt.Errorf("nil envelope")
			}
			continue
		}
		s.messages++
		n := len(env.RR)
		s.records += n
		if first < 0 && n > 0 {
			first = now
		}
		elapsed = now
		if env.Error != nil && envErr == nil {
			envErr = env.Error
		}
	}
	if envErr != nil {
		return s, envErr
	}
	if first < 0 {
		first = 0
	}
	s.firstNs = first
	s.elapsedNs = elapsed
	return s, nil
}

func xfrClientGoSamples(t *testing.T, w *xfrClientWorkload, addr string, roots *x509.CertPool) []xfrClientSample {
	t.Helper()
	for i := 0; i < xfrClientWarmup; i++ {
		s, err := xfrClientGoOnce(w, addr, roots)
		if err != nil {
			t.Fatalf("miekg %s warmup: %v", w.slug, err)
		}
		if err := xfrClientValidate(s, w); err != nil {
			t.Fatalf("miekg %s warmup: %v", w.slug, err)
		}
	}
	samples := make([]xfrClientSample, 0, w.repeats)
	for i := 0; i < w.repeats; i++ {
		s, err := xfrClientGoOnce(w, addr, roots)
		if err != nil {
			t.Fatalf("miekg %s run %d: %v", w.slug, i, err)
		}
		if err := xfrClientValidate(s, w); err != nil {
			t.Fatalf("miekg %s run %d: %v", w.slug, i, err)
		}
		samples = append(samples, s)
	}
	return samples
}

func xfrClientBloodSamples(t *testing.T, w *xfrClientWorkload, addr, caPath string) []xfrClientSample {
	t.Helper()
	q := w.query.Copy()
	stampNow(q)
	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("pack %s query: %v", w.slug, err)
	}
	keys, certPath, name := "-", "-", "-"
	if w.signed {
		keys = "key.:" + dns.HmacSHA256 + ":" + connSecret
	}
	if w.transport == "tls" {
		certPath = caPath
		name = "dot.example"
	}
	cmd := oracleWithin(t, 120*time.Second, "bench-xfr", w.transport, addr, hex.EncodeToString(wire), keys, certPath, name, strconv.Itoa(w.repeats))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("oracle bench-xfr %s: %v: %s", w.slug, err, out)
	}
	text := strings.TrimSuffix(string(out), "\n")
	var lines []string
	if text != "" {
		lines = strings.Split(text, "\n")
	}
	if len(lines) != w.repeats {
		t.Fatalf("oracle bench-xfr %s: got %d result lines, want %d: %s", w.slug, len(lines), w.repeats, out)
	}
	samples := make([]xfrClientSample, 0, w.repeats)
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 4 {
			t.Fatalf("oracle bench-xfr %s run %d: unexpected output %q (all: %s)", w.slug, i, line, out)
		}
		records, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			t.Fatalf("oracle bench-xfr %s run %d: records %q: %v", w.slug, i, fields[0], err)
		}
		messages, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("oracle bench-xfr %s run %d: messages %q: %v", w.slug, i, fields[1], err)
		}
		firstNs, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			t.Fatalf("oracle bench-xfr %s run %d: first ns %q: %v", w.slug, i, fields[2], err)
		}
		elapsedNs, err := strconv.ParseInt(fields[3], 10, 64)
		if err != nil {
			t.Fatalf("oracle bench-xfr %s run %d: elapsed ns %q: %v", w.slug, i, fields[3], err)
		}
		s := xfrClientSample{records: int(records), messages: int(messages), firstNs: firstNs, elapsedNs: elapsedNs}
		if err := xfrClientValidate(s, w); err != nil {
			t.Fatalf("oracle bench-xfr %s run %d: %v (line %q)", w.slug, i, err, line)
		}
		samples = append(samples, s)
	}
	return samples
}

func xfrClientMedian(vals []float64) float64 {
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	n := len(cp)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

func xfrClientMetrics(samples []xfrClientSample, records int, payloadBytes int64) (elapsedMs, recordsPerS, firstMs, payloadMiBPerS float64) {
	elapsed := make([]float64, 0, len(samples))
	first := make([]float64, 0, len(samples))
	for _, s := range samples {
		elapsed = append(elapsed, float64(s.elapsedNs))
		first = append(first, float64(s.firstNs))
	}
	medElapsedNs := xfrClientMedian(elapsed)
	medFirstNs := xfrClientMedian(first)
	elapsedMs = medElapsedNs / 1e6
	firstMs = medFirstNs / 1e6
	if medElapsedNs > 0 {
		recordsPerS = float64(records) * 1e9 / medElapsedNs
		payloadMiBPerS = float64(payloadBytes) * 1e9 / medElapsedNs / 1048576
	}
	return elapsedMs, recordsPerS, firstMs, payloadMiBPerS
}

func xfrClientReport(w *xfrClientWorkload, blood, goSamples []xfrClientSample) {
	bElapsed, bRecords, bFirst, bMiB := xfrClientMetrics(blood, w.wantRecords, w.payloadBytes)
	gElapsed, gRecords, gFirst, gMiB := xfrClientMetrics(goSamples, w.wantRecords, w.payloadBytes)
	fmt.Printf("BASELINE\txfr\t%s\t%s\t%.3f\t%.3f\n", w.slug+"_elapsed_ms", "ms", bElapsed, gElapsed)
	fmt.Printf("BASELINE\txfr\t%s\t%s\t%.3f\t%.3f\n", w.slug+"_records_per_second", "records/s", bRecords, gRecords)
	fmt.Printf("BASELINE\txfr\t%s\t%s\t%.3f\t%.3f\n", w.slug+"_first_record_ms", "ms", bFirst, gFirst)
	fmt.Printf("BASELINE\txfr\t%s\t%s\t%.3f\t%.3f\n", w.slug+"_payload_mib_per_s", "MiB/s", bMiB, gMiB)
}

func TestBaselineXfr(t *testing.T) {
	if os.Getenv("DNS_BASELINE") != "1" {
		t.Skip("set DNS_BASELINE=1 to run the XFR client baseline")
	}
	tcpSrv := startXfrServer(t)
	tlsSrv := startXfrDotServer(t, true)
	caPath := xfrDotCA(t)
	roots := xfrDotRoots()

	workloads := xfrClientWorkloads()
	for _, w := range workloads {
		srv := tcpSrv
		if w.transport == "tls" {
			srv = tlsSrv
		}
		alg := ""
		if w.signed {
			alg = dns.HmacSHA256
		}
		srv.mu.Lock()
		srv.scripts[w.query.Id] = &xfrCase{
			kind:  w.kind,
			query: w.query.Copy(),
			alg:   alg,
			msgs:  w.msgs,
		}
		srv.mu.Unlock()
	}

	for _, w := range workloads {
		w := w
		t.Run(w.slug, func(t *testing.T) {
			addr := tcpSrv.addr
			if w.transport == "tls" {
				addr = tlsSrv.addr
			}
			blood := xfrClientBloodSamples(t, w, addr, caPath)
			goSamples := xfrClientGoSamples(t, w, addr, roots)
			xfrClientReport(w, blood, goSamples)
		})
	}
	baselineXfrServer(t)
}
