package interop

// AXFR and IXFR over TLS (RFC 9103): Blood's transfer_dot (the oracle's xfr-dot)
// and miekg's Transfer.In driven over a Go crypto/tls connection against
// the same miekg scripted server, with the pinned dot test PKI.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startXfrDotServer is startXfrServer over TLS 1.3 with the dot test
// certificate; alpn controls whether the server offers ALPN "dot".
func startXfrDotServer(t *testing.T, alpn bool) *xfrServer {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(dotLeafPem+"\n"+dotCAPem), []byte(dotKeyPem))
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	if alpn {
		cfg.NextProtos = []string{"dot"}
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &xfrServer{scripts: map[uint16]*xfrCase{}}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(s.serve), TsigSecret: xfrServerSecrets}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { srv.Shutdown() })
	s.addr = ln.Addr().String()
	return s
}

func xfrDotCA(t *testing.T) string {
	t.Helper()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, []byte(dotCAPem), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	return caPath
}

func xfrDotRoots() *x509.CertPool {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(dotCAPem)) {
		panic("parse dot ca")
	}
	return roots
}

// dotLine is one oracle xfr-dot input line: the query, keyring, read
// timeout, transfer timeout, bounds and dial timeout, tab-separated.
func (c *xfrCase) dotLine(dialMs int) string {
	q := c.query.Copy()
	b, err := q.Pack()
	if err != nil {
		panic(err)
	}
	keys := "-"
	if c.alg != "" {
		keys = "key.:" + c.alg + ":" + connSecret + ",other.:" + dns.HmacSHA256 + ":" + xfrOtherSecret
	}
	return strings.Join([]string{
		hex.EncodeToString(b), keys, fmt.Sprint(c.readMs), "0",
		fmt.Sprint(c.maxMsgs), fmt.Sprint(c.maxRecs), fmt.Sprint(dialMs),
	}, "\t")
}

func plainDotLine(q *dns.Msg, readMs, maxMsgs, maxRecs, dialMs int) string {
	c := &xfrCase{query: q, readMs: readMs, maxMsgs: maxMsgs, maxRecs: maxRecs}
	return c.dotLine(dialMs)
}

// bloodDotIn runs the oracle's xfr-dot on lines against a TLS DoT server.
func bloodDotIn(t *testing.T, addr, name, caPath string, lines []string) []string {
	t.Helper()
	cmd := oracleWithin(t, 60*time.Second, "xfr-dot", addr, name, caPath)
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("oracle xfr-dot: %v: %s", err, out)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(lines) {
		t.Fatalf("got %d results, want %d: %s", len(got), len(lines), out)
	}
	return got
}

// miekgDotIn reads the transfer of q from addr with miekg's Transfer.In
// over a TLS 1.3 connection authenticated like Blood's transfer_dot:
// roots dotCAPem, SNI dot.example, ALPN "dot".
func miekgDotIn(q *dns.Msg, addr, alg string, readMs int) []xfrEnv {
	q = q.Copy()
	if ts := q.IsTsig(); ts != nil {
		ts.TimeSigned = uint64(time.Now().Unix())
	}
	cfg := &tls.Config{
		ServerName: "dot.example",
		RootCAs:    xfrDotRoots(),
		NextProtos: []string{"dot"},
		MinVersion: tls.VersionTLS13,
	}
	d := net.Dialer{Timeout: ms(readMs + 2000)}
	conn, err := tls.DialWithDialer(&d, "tcp", addr, cfg)
	if err != nil {
		return []xfrEnv{{err: xfrErr(err)}}
	}
	dc := &dns.Conn{Conn: conn}
	tr := &dns.Transfer{
		Conn:        dc,
		ReadTimeout: ms(readMs),
		TsigSecret:  map[string]string{"key.": connSecret, "other.": xfrOtherSecret},
	}
	ch, err := tr.In(q, addr)
	if err != nil {
		conn.Close()
		return []xfrEnv{{err: xfrErr(err)}}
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

// TestTransferDotAXFR compares Blood's transfer_dot with miekg's
// Transfer.In over TLS on random AXFRs (split, faulted, signed or not),
// the same cases and narrow buckets as TestTransferIn.
func TestTransferDotAXFR(t *testing.T) {
	s := startXfrDotServer(t, true)
	r := rand.New(rand.NewSource(9103))
	var cases []*xfrCase
	for len(cases) < 200 {
		for _, c := range xfrCorpus(r, 50) {
			if len(cases) >= 200 {
				break
			}
			if c.query.Question[0].Qtype == dns.TypeAXFR {
				cases = append(cases, c)
			}
		}
	}
	caPath := xfrDotCA(t)
	var lines []string
	signed := 0
	for i, c := range cases {
		c.query.Id = uint16(i + 1)
		if ts := c.query.IsTsig(); ts != nil {
			ts.OrigId = c.query.Id
		}
		s.scripts[c.query.Id] = c
		stampNow(c.query)
		if c.alg != "" {
			signed++
		}
		lines = append(lines, c.dotLine(0))
	}
	got := bloodDotIn(t, s.addr, "dot.example", caPath, lines)
	buckets := map[string]int{}
	for i, c := range cases {
		want, bucket := xfrWant(c, miekgDotIn(c.query, s.addr, c.alg, c.readMs))
		if bucket != "" {
			buckets[bucket]++
		}
		if got[i] != want {
			t.Errorf("case %d id %d (%s, fault %q at %d, raw %v, alg %q):\n got %s\nwant %s", i, c.query.Id, c.kind, c.fault, c.at, c.raw, c.alg, got[i], want)
		}
	}
	for _, b := range []string{"unsigned", "otherkey", "axfr rcode", "max messages", "max records"} {
		if buckets[b] == 0 {
			t.Errorf("bucket %q not hit", b)
		}
	}
	if signed == 0 {
		t.Error("no signed case")
	}
	t.Logf("signed %d, buckets %v", signed, buckets)
}

// TestTransferDotIXFR compares Blood's transfer_dot with miekg's
// Transfer.In over TLS on random IXFRs (incremental, AXFR-form and
// up-to-date answers, split, faulted, signed or not), with the same
// narrow buckets as TestTransferDotAXFR.
func TestTransferDotIXFR(t *testing.T) {
	s := startXfrDotServer(t, true)
	r := rand.New(rand.NewSource(9104))
	var cases []*xfrCase
	for len(cases) < 120 {
		for _, c := range xfrCorpus(r, 50) {
			if len(cases) >= 120 {
				break
			}
			if c.query.Question[0].Qtype == dns.TypeIXFR {
				cases = append(cases, c)
			}
		}
	}
	caPath := xfrDotCA(t)
	var lines []string
	signed := 0
	kinds := map[string]int{}
	for i, c := range cases {
		c.query.Id = uint16(i + 1)
		if ts := c.query.IsTsig(); ts != nil {
			ts.OrigId = c.query.Id
		}
		s.scripts[c.query.Id] = c
		stampNow(c.query)
		if c.alg != "" {
			signed++
		}
		base := strings.TrimSuffix(c.kind, " no soa")
		kinds[base]++
		lines = append(lines, c.dotLine(0))
	}
	got := bloodDotIn(t, s.addr, "dot.example", caPath, lines)
	buckets := map[string]int{}
	for i, c := range cases {
		want, bucket := xfrWant(c, miekgDotIn(c.query, s.addr, c.alg, c.readMs))
		if bucket != "" {
			buckets[bucket]++
		}
		if got[i] != want {
			t.Errorf("case %d id %d (%s, fault %q at %d, raw %v, alg %q):\n got %s\nwant %s", i, c.query.Id, c.kind, c.fault, c.at, c.raw, c.alg, got[i], want)
		}
	}
	for _, k := range []string{"ixfr incremental", "ixfr axfr-form", "ixfr up to date"} {
		if kinds[k] == 0 {
			t.Errorf("kind %q not hit", k)
		}
	}
	for _, b := range []string{"unsigned", "otherkey", "max messages", "max records"} {
		if buckets[b] == 0 {
			t.Errorf("bucket %q not hit", b)
		}
	}
	if signed == 0 {
		t.Error("no signed case")
	}
	t.Logf("signed %d, kinds %v, buckets %v", signed, kinds, buckets)
}

// TestTransferDotFailures pins the setup checks: a query that is not a
// transfer fails before dialing (dns: unsupported question type, as
// miekg's Transfer.In), a missing or non-DNS server name fails
// BadServerName before dialing (Blood stricter than miekg, which would
// use an IP as an SNI-less certificate check), a certificate for another
// name fails TLS, a server omitting ALPN "dot" fails Protocol (RFC 9103
// section 7.1; Go accepts it), and a silent listener times out within
// dial_timeout_ms.
func TestTransferDotFailures(t *testing.T) {
	s := startXfrDotServer(t, true)
	caPath := xfrDotCA(t)

	// A non-transfer query: both fail with miekg's error text.
	q := new(dns.Msg).SetQuestion("example.", dns.TypeA)
	q.Id = 1
	line := plainDotLine(q, 500, 0, 0, 0)
	got := bloodDotIn(t, s.addr, "dot.example", caPath, []string{line})[0]
	goGot := miekgDotIn(q, s.addr, "", 500)
	if got != "!dns: unsupported question type" || xfrJoin(goGot) != "!dns: unsupported question type" {
		t.Fatalf("non-transfer query: blood %q, miekg %q", got, xfrJoin(goGot))
	}

	// Server names that are not DNS names: Blood refuses before dialing.
	axfr := new(dns.Msg).SetAxfr("example.")
	axfr.Id = 2
	axfrLine := plainDotLine(axfr, 500, 0, 0, 0)
	for _, name := range []string{"127.0.0.1", "::1", "not a name!"} {
		got := bloodDotIn(t, s.addr, name, caPath, []string{axfrLine})[0]
		if got != "!bad server name" {
			t.Errorf("server_name %q: got %q, want !bad server name", name, got)
		}
	}

	// A certificate that does not cover the name fails both.
	got = bloodDotIn(t, s.addr, "other.example", caPath, []string{axfrLine})[0]
	if got != "!tls" {
		t.Errorf("wrong server name: got %q, want !tls", got)
	}
	cfg := &tls.Config{ServerName: "other.example", RootCAs: xfrDotRoots(), NextProtos: []string{"dot"}, MinVersion: tls.VersionTLS13}
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	if conn, err := tls.DialWithDialer(&d, "tcp", s.addr, cfg); err == nil {
		conn.Close()
		t.Error("miekg TLS config accepted certificate for other.example")
	}

	// The server omits ALPN "dot": Blood refuses; Go's miekg transfer
	// does not require negotiation, so it reads the scripted answer.
	noAlpn := startXfrDotServer(t, false)
	c := &xfrCase{
		kind: "axfr", query: axfr, readMs: 500, msgs: [][]dns.RR{{xfrSoa(7)}, {xfrSoa(7)}},
	}
	noAlpn.scripts[axfr.Id] = c
	got = bloodDotIn(t, noAlpn.addr, "dot.example", caPath, []string{axfrLine})[0]
	if got != "!protocol DoT server did not select ALPN dot" {
		t.Errorf("missing ALPN: got %q", got)
	}
	wantLine := xfrSoa(7).String() + "|" + xfrSoa(7).String()
	if goGot := miekgDotIn(axfr, noAlpn.addr, "", 500); xfrJoin(goGot) != wantLine {
		t.Errorf("miekg over missing ALPN: %q, want %q", xfrJoin(goGot), wantLine)
	}

	// A listener that accepts but never speaks TLS: the dial deadline
	// (handshake included) ends it.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		time.Sleep(time.Second)
		conn.Close()
	}()
	silentLine := plainDotLine(axfr, 500, 0, 0, 100)
	got = bloodDotIn(t, ln.Addr().String(), "dot.example", caPath, []string{silentLine})[0]
	if got != "!i/o timeout" {
		t.Errorf("silent listener: got %q, want !i/o timeout", got)
	}
	sd := net.Dialer{Timeout: 100 * time.Millisecond}
	if conn, err := tls.DialWithDialer(&sd, "tcp", ln.Addr().String(), &tls.Config{
		ServerName: "dot.example", RootCAs: xfrDotRoots(), NextProtos: []string{"dot"}, MinVersion: tls.VersionTLS13,
	}); err == nil {
		conn.Close()
		t.Error("miekg TLS dial accepted a silent listener")
	} else {
		var ne net.Error
		if !errors.Is(err, os.ErrDeadlineExceeded) && (!errors.As(err, &ne) || !ne.Timeout()) {
			t.Errorf("miekg TLS dial to silent listener: %v, want timeout", err)
		}
	}
}
