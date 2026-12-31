package interop

// Server-side XFR-over-TLS interop: the Blood epilogue behind the
// oracle's "dot-out" mode is driven by miekg/dns's Transfer client over
// a Go crypto/tls 1.3 connection whose certificate is verified against
// the pinned test CA and whose ALPN is exactly "dot". TSIG admission,
// signed REFUSED, no downgrade, ALPN rejection and bounded streaming
// limits are pinned.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	dotOutSecret      = "pRZgBrBvI4NAHZYhxmhs/Q=="
	dotOutKey2Secret  = "NoTCJU+DMqFWywaPyxSijrDEA/eC3nK0xi3AMEZuPVk="
	dotOutServerName  = "dot.example"
	dotOutTransferTTL = 300
)

type dotOutBlood struct {
	t      *testing.T
	cmd    *exec.Cmd
	out    *bufio.Reader
	addr   string
	logs   bytes.Buffer
	waited bool
}

// startDotOutBlood writes the pinned PKI to temp PEM files and starts
// the Blood oracle's dot-out mode for `count` connections. Limits are
// zero when the defaults apply.
func startDotOutBlood(t *testing.T, count, timeoutMs, maxMessages, maxRecords, transferTimeoutMs int, mode string) *dotOutBlood {
	t.Helper()
	if mode == "" {
		mode = "normal"
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte(dotLeafPem+"\n"+dotCAPem+"\n"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte(dotKeyPem+"\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	args := []string{"dot-out", certPath, keyPath,
		strconv.Itoa(count), strconv.Itoa(timeoutMs),
		strconv.Itoa(maxMessages), strconv.Itoa(maxRecords), strconv.Itoa(transferTimeoutMs),
		mode, dotOutServerName}
	cmd := oracleWithin(t, 2*time.Minute, args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	s := &dotOutBlood{t: t, cmd: cmd, out: bufio.NewReader(pipe)}
	cmd.Stderr = &s.logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start oracle: %v", err)
	}
	t.Cleanup(func() {
		if !s.waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			s.waited = true
		}
	})
	line, err := s.out.ReadString('\n')
	if err != nil {
		t.Fatalf("oracle port line: %v\n%s", err, s.logs.String())
	}
	if !strings.HasPrefix(strings.TrimSpace(line), "!") {
		port, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil {
			t.Fatalf("oracle port %q: %v", line, err)
		}
		s.addr = "127.0.0.1:" + strconv.Itoa(port)
		return s
	}
	rest, _ := io.ReadAll(s.out)
	_ = cmd.Wait()
	s.waited = true
	t.Fatalf("oracle setup: %s%s", strings.TrimSpace(line), string(rest))
	return nil
}

// outcome reads the next connection's outcome line.
func (s *dotOutBlood) outcome(t *testing.T) string {
	t.Helper()
	line, err := s.out.ReadString('\n')
	if err != nil {
		t.Fatalf("oracle outcome: %v\n%s", err, s.logs.String())
	}
	return strings.TrimSpace(line)
}

// wait requires the server to have exited cleanly with no extra output.
func (s *dotOutBlood) wait(t *testing.T) {
	t.Helper()
	if s.waited {
		return
	}
	rest, readErr := io.ReadAll(s.out)
	waitErr := s.cmd.Wait()
	s.waited = true
	if readErr != nil {
		t.Fatalf("oracle trailing output: %v\n%s", readErr, s.logs.String())
	}
	if strings.TrimSpace(string(rest)) != "" {
		t.Fatalf("oracle extra output: %q", string(rest))
	}
	if waitErr != nil {
		t.Fatalf("oracle exited: %v\n%s", waitErr, s.logs.String())
	}
}

// signedTransferQuery builds an AXFR or IXFR query signed under `key`.
func signedTransferQuery(id uint16, key string, ixfr bool, serial uint32) *dns.Msg {
	q := new(dns.Msg)
	if ixfr {
		q.SetIxfr("example.", serial, "ns.example.", "admin.example.")
	} else {
		q.SetAxfr("example.")
	}
	q.Id = id
	q.SetTsig(key, dns.HmacSHA256, dotOutTransferTTL, time.Now().Unix())
	return q
}

// dotOutTransfer runs miekg's Transfer client over an already-connected
// verified TLS connection and drains every envelope. When In cannot
// write the query it returns initErr.
func dotOutTransfer(conn net.Conn, q *dns.Msg, secrets map[string]string) (envs []*dns.Envelope, initErr error) {
	defer conn.Close()
	tr := &dns.Transfer{
		Conn:        &dns.Conn{Conn: conn},
		TsigSecret:  secrets,
		ReadTimeout: 3 * time.Second,
	}
	ch, err := tr.In(q, "")
	if err != nil {
		return nil, err
	}
	for env := range ch {
		envs = append(envs, env)
	}
	return envs, nil
}

func dotOutOKSecrets() map[string]string {
	return map[string]string{"key.": dotOutSecret}
}

func dotOutMustTransfer(t *testing.T, conn net.Conn, q *dns.Msg, secrets map[string]string) []*dns.Envelope {
	t.Helper()
	envs, err := dotOutTransfer(conn, q, secrets)
	if err != nil {
		t.Fatalf("transfer: %v", err)
	}
	return envs
}

// TestDotOutAXFRAndIXFR verifies signed multi-envelope AXFR and IXFR over
// a verified TLS 1.3 connection with ALPN "dot"; miekg verifies each
// chained TSIG as it reads.
func TestDotOutAXFRAndIXFR(t *testing.T) {
	s := startDotOutBlood(t, 2, 5000, 0, 0, 0, "normal")
	roots := dotSrvRoots(t)

	conn := dotSrvDial(t, s.addr, roots)
	q := signedTransferQuery(401, "key.", false, 0)
	envs := dotOutMustTransfer(t, conn, q, dotOutOKSecrets())
	if len(envs) != 3 {
		t.Fatalf("AXFR envelopes = %d, want 3", len(envs))
	}
	var total int
	var counts []int
	for _, e := range envs {
		if e.Error != nil {
			t.Fatalf("AXFR envelope error: %v", e.Error)
		}
		counts = append(counts, len(e.RR))
		total += len(e.RR)
	}
	if total != 4 || counts[0] != 2 || counts[1] != 1 || counts[2] != 1 {
		t.Fatalf("AXFR records = %v (total %d), want [2 1 1] total 4", counts, total)
	}
	if envs[0].RR[0].Header().Rrtype != dns.TypeSOA || envs[2].RR[0].Header().Rrtype != dns.TypeSOA {
		t.Fatalf("AXFR must open and close with SOA")
	}
	if got := s.outcome(t); got != "ok 3" {
		t.Fatalf("AXFR outcome = %q, want ok 3", got)
	}

	conn2 := dotSrvDial(t, s.addr, roots)
	q2 := signedTransferQuery(402, "key.", true, 3)
	envs2 := dotOutMustTransfer(t, conn2, q2, dotOutOKSecrets())
	if len(envs2) != 2 {
		t.Fatalf("IXFR envelopes = %d, want 2", len(envs2))
	}
	var total2 int
	var counts2 []int
	for _, e := range envs2 {
		if e.Error != nil {
			t.Fatalf("IXFR envelope error: %v", e.Error)
		}
		counts2 = append(counts2, len(e.RR))
		total2 += len(e.RR)
	}
	if total2 != 6 || counts2[0] != 5 || counts2[1] != 1 {
		t.Fatalf("IXFR records = %v (total %d), want [5 1] total 6", counts2, total2)
	}
	if got := s.outcome(t); got != "ok 2" {
		t.Fatalf("IXFR outcome = %q, want ok 2", got)
	}
	s.wait(t)
}

// TestDotOutDenialAndAdmission pins unsigned denial, signed REFUSED for
// an unauthorized key or zone, invalid and nonzero-error TSIG rejection,
// and ALPN "dot" admission.
func TestDotOutDenialAndAdmission(t *testing.T) {
	s := startDotOutBlood(t, 6, 5000, 0, 0, 0, "normal")
	roots := dotSrvRoots(t)

	// Unsigned AXFR: unsigned REFUSED, handler never sends records.
	conn := dotSrvDial(t, s.addr, roots)
	q := new(dns.Msg)
	q.SetAxfr("example.")
	q.Id = 501
	envs, err := dotOutTransfer(conn, q, nil)
	if err != nil {
		t.Fatalf("unsigned transfer init: %v", err)
	}
	if len(envs) != 1 || envs[0].Error == nil || !strings.Contains(envs[0].Error.Error(), "bad xfr rcode: 5") || len(envs[0].RR) != 0 {
		t.Fatalf("unsigned AXFR envs = %+v, want one unsigned REFUSED envelope", envs)
	}
	if got := s.outcome(t); got != "ok 1" {
		t.Fatalf("unsigned outcome = %q, want ok 1", got)
	}

	// Valid TSIG under key2., but the handler authorizes only key.
	conn2 := dotSrvDial(t, s.addr, roots)
	q2 := signedTransferQuery(502, "key2.", false, 0)
	envs2, err := dotOutTransfer(conn2, q2, map[string]string{"key2.": dotOutKey2Secret})
	if err != nil {
		t.Fatalf("key2 transfer init: %v", err)
	}
	if len(envs2) != 1 || envs2[0].Error == nil || !strings.Contains(envs2[0].Error.Error(), "bad xfr rcode: 5") {
		t.Fatalf("key2 AXFR envs = %+v, want signed REFUSED", envs2)
	}
	if got := s.outcome(t); got != "ok 1" {
		t.Fatalf("key2 outcome = %q, want ok 1", got)
	}

	// Valid key. but an unauthorized zone: signed REFUSED.
	conn3 := dotSrvDial(t, s.addr, roots)
	q3 := new(dns.Msg)
	q3.SetAxfr("other.example.")
	q3.Id = 503
	q3.SetTsig("key.", dns.HmacSHA256, dotOutTransferTTL, time.Now().Unix())
	envs3, err := dotOutTransfer(conn3, q3, dotOutOKSecrets())
	if err != nil {
		t.Fatalf("zone transfer init: %v", err)
	}
	if len(envs3) != 1 || envs3[0].Error == nil || !strings.Contains(envs3[0].Error.Error(), "bad xfr rcode: 5") {
		t.Fatalf("other zone envs = %+v, want signed REFUSED", envs3)
	}
	if got := s.outcome(t); got != "ok 1" {
		t.Fatalf("other zone outcome = %q, want ok 1", got)
	}

	// Invalid TSIG (wrong secret for key.): connection closes, no reply.
	conn4 := dotSrvDial(t, s.addr, roots)
	q4 := signedTransferQuery(504, "key.", false, 0)
	envs4, err4 := dotOutTransfer(conn4, q4, map[string]string{"key.": dotOutKey2Secret})
	if err4 == nil && (len(envs4) == 0 || envs4[0].Error == nil) {
		t.Fatalf("bad-signature query got replies %+v, want rejection", envs4)
	}
	if got := s.outcome(t); got != "err tsig" {
		t.Fatalf("bad signature outcome = %q, want err tsig", got)
	}

	// A correctly signed request whose TSIG error field is nonzero
	// (BADTIME) must still be rejected before the handler.
	conn5 := dotSrvDial(t, s.addr, roots)
	q5 := signedTransferQuery(505, "key.", false, 0)
	if ts := q5.IsTsig(); ts == nil {
		t.Fatal("query has no TSIG record")
	} else {
		ts.Error = dns.RcodeBadTime
	}
	envs5, err5 := dotOutTransfer(conn5, q5, dotOutOKSecrets())
	if err5 == nil && (len(envs5) == 0 || envs5[0].Error == nil) {
		t.Fatalf("nonzero TSIG error query got replies %+v, want rejection", envs5)
	}
	if got := s.outcome(t); got != "err tsig" {
		t.Fatalf("nonzero TSIG error outcome = %q, want err tsig", got)
	}

	// No ALPN: handshake completes (server fallback), entrypoint rejects
	// before reading any query and closes.
	conn6 := dotSrvDialNoALPN(t, s.addr, roots)
	_ = conn6.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if _, err := conn6.Read(one[:]); err == nil {
		t.Fatalf("no-ALPN connection was not closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("no-ALPN connection timed out instead of being rejected")
	}
	_ = conn6.Close()
	if got := s.outcome(t); got != "err protocol" {
		t.Fatalf("no-ALPN outcome = %q, want err protocol", got)
	}
	s.wait(t)
}

// TestDotOutRejectsWrongALPN checks a client offering only another ALPN
// is rejected before the query read.
func TestDotOutRejectsWrongALPN(t *testing.T) {
	s := startDotOutBlood(t, 1, 5000, 0, 0, 0, "normal")
	roots := dotSrvRoots(t)
	cfg := &tls.Config{
		ServerName: dotOutServerName,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2"},
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", s.addr, cfg)
	if err == nil {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var one [1]byte
		if _, err := conn.Read(one[:]); err == nil {
			t.Fatalf("wrong-ALPN connection was not closed")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("wrong-ALPN connection timed out instead of being rejected")
		}
		_ = conn.Close()
	}
	got := s.outcome(t)
	// The Blood TLS server's own ALPN list refuses the handshake (no
	// application protocol) before any query is read. A server that
	// completed the handshake with another protocol would instead fail
	// the entrypoint's exact-"dot" check as Protocol.
	if got != "err tls" {
		t.Fatalf("wrong ALPN outcome = %q, want err tls (dial err %v)", got, err)
	}
	s.wait(t)
}

// TestDotOutLimits pins max_messages, max_records and the per-envelope
// record/packing bound; the connection closes after any limit failure.
func TestDotOutLimits(t *testing.T) {
	roots := dotSrvRoots(t)
	cases := []struct {
		name       string
		maxMsgs    int
		maxRecs    int
		mode       string
		wantOut    string
		wantFirst  int // expected records in the first successful envelope, -1 if none
		wantEnvs   int // expected total envelopes (successful + final error)
		wantErrSub string
	}{
		{"max messages", 1, 0, "normal", "err TooManyMessages", 2, 2, "EOF"},
		{"max records after first", 0, 2, "normal", "err TooManyRecords", 2, 2, "EOF"},
		{"max records before first", 0, 1, "normal", "err TooManyRecords", -1, 1, "EOF"},
		{"envelope too many records", 0, 0, "huge", "err TooLarge", -1, 1, "EOF"},
		{"envelope too large to pack", 0, 0, "big", "err TooLarge", -1, 1, "EOF"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := startDotOutBlood(t, 1, 5000, tc.maxMsgs, tc.maxRecs, 0, tc.mode)
			conn := dotSrvDial(t, s.addr, roots)
			q := signedTransferQuery(601, "key.", false, 0)
			envs, err := dotOutTransfer(conn, q, dotOutOKSecrets())
			if err != nil {
				t.Fatalf("transfer init: %v", err)
			}
			if got := s.outcome(t); got != tc.wantOut {
				t.Errorf("outcome = %q, want %q", got, tc.wantOut)
			}
			s.wait(t)
			if len(envs) != tc.wantEnvs {
				t.Fatalf("envelopes = %d, want %d (%+v)", len(envs), tc.wantEnvs, envs)
			}
			if tc.wantFirst < 0 {
				if envs[0].Error == nil {
					t.Fatalf("first envelope has no error: %+v", envs[0].RR)
				}
				if len(envs[0].RR) != 0 {
					t.Fatalf("first envelope carried %d records, want none", len(envs[0].RR))
				}
				return
			}
			if envs[0].Error != nil || len(envs[0].RR) != tc.wantFirst {
				t.Fatalf("first envelope error=%v records=%d, want %d", envs[0].Error, len(envs[0].RR), tc.wantFirst)
			}
			if envs[1].Error == nil || !strings.Contains(envs[1].Error.Error(), tc.wantErrSub) {
				t.Fatalf("second envelope error = %v, want %q", envs[1].Error, tc.wantErrSub)
			}
		})
	}
}

// TestDotOutIdleTimeout checks timeout_ms bounds the query read after
// the TLS handshake.
func TestDotOutIdleTimeout(t *testing.T) {
	s := startDotOutBlood(t, 1, 120, 0, 0, 0, "normal")
	roots := dotSrvRoots(t)
	conn := dotSrvDial(t, s.addr, roots)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var one [1]byte
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatalf("idle connection was not closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("idle connection was not closed before client timeout")
	}
	_ = conn.Close()
	if got := s.outcome(t); got != "err timeout" {
		t.Fatalf("idle outcome = %q, want err timeout", got)
	}
	s.wait(t)
}

func dotOutWriteWireFrame(conn net.Conn, wire []byte) error {
	frame := make([]byte, 2+len(wire))
	frame[0] = byte(len(wire) >> 8)
	frame[1] = byte(len(wire))
	copy(frame[2:], wire)
	_, err := conn.Write(frame)
	return err
}

func dotOutReadWireFrame(conn net.Conn) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	wire := make([]byte, int(hdr[0])<<8|int(hdr[1]))
	if _, err := io.ReadFull(conn, wire); err != nil {
		return nil, err
	}
	return wire, nil
}

func dotOutNotifyQuery(id uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetAxfr("example.")
	q.Id = id
	q.Opcode = dns.OpcodeNotify
	q.SetTsig("key.", dns.HmacSHA256, dotOutTransferTTL, time.Now().Unix())
	return q
}

// dotOutMiekgNotifyServer is the comparison side: miekg's default
// server accepts NOTIFY (defaultMsgAcceptFunc permits Query and
// Notify), and Transfer.Out answers without checking RFC 5936's request
// opcode shape.
func dotOutMiekgNotifyServer(t *testing.T) (string, <-chan bool) {
	t.Helper()
	soa, err := dns.NewRR("example. 300 IN SOA ns.example. admin.example. 5 0 0 0 0")
	if err != nil {
		t.Fatalf("build SOA: %v", err)
	}
	handled := make(chan bool, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &dns.Server{
		Listener: ln,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			select {
			case handled <- (w.TsigStatus() == nil):
			default:
			}
			ch := make(chan *dns.Envelope, 1)
			ch <- &dns.Envelope{RR: []dns.RR{soa}}
			close(ch)
			_ = new(dns.Transfer).Out(w, r, ch)
		}),
		TsigSecret: map[string]string{"key.": dotOutSecret},
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String(), handled
}

// TestDotOutSignedNotifyRejectedBeforeHandler pins the narrow
// cause-checked divergence: RFC 5936 section 2.1.1 requires the QUERY
// opcode (0) for AXFR/IXFR, so Blood closes a signed NOTIFY request
// with TransportError.Protocol before the handler. miekg's default
// accept function allows NOTIFY and Transfer.Out does not check the
// request shape, so the same signed request reaches the handler and is
// answered; other non-QUERY opcodes are rejected NOTIMP by miekg's
// accept function.
func TestDotOutSignedNotifyRejectedBeforeHandler(t *testing.T) {
	s := startDotOutBlood(t, 1, 5000, 0, 0, 0, "normal")
	roots := dotSrvRoots(t)
	wire, _, err := dns.TsigGenerate(dotOutNotifyQuery(701), dotOutSecret, "", false)
	if err != nil {
		t.Fatalf("sign NOTIFY: %v", err)
	}
	conn := dotSrvDial(t, s.addr, roots)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := dotOutWriteWireFrame(conn, wire); err != nil {
		t.Fatalf("write NOTIFY: %v", err)
	}
	var hdr [2]byte
	n, readErr := io.ReadFull(conn, hdr[:])
	if readErr == nil {
		t.Fatalf("Blood answered signed NOTIFY with frame length %d, want Protocol close", int(hdr[0])<<8|int(hdr[1]))
	}
	if n != 0 {
		t.Fatalf("Blood closed after partial frame (%d bytes): %v", n, readErr)
	}
	if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("Blood timed out instead of rejecting signed NOTIFY: %v", readErr)
	}
	_ = conn.Close()
	if got := s.outcome(t); got != "err protocol" {
		t.Fatalf("Blood signed NOTIFY outcome = %q, want err protocol", got)
	}
	s.wait(t)

	addr, handled := dotOutMiekgNotifyServer(t)
	conn2, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial miekg: %v", err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
	if err := dotOutWriteWireFrame(conn2, wire); err != nil {
		t.Fatalf("write miekg NOTIFY: %v", err)
	}
	resp, err := dotOutReadWireFrame(conn2)
	if err != nil {
		t.Fatalf("miekg Transfer.Out did not answer signed NOTIFY: %v", err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(resp); err != nil {
		t.Fatalf("unpack miekg NOTIFY reply: %v", err)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("miekg NOTIFY reply answers = %d, want 1", len(m.Answer))
	}
	select {
	case tsigOK := <-handled:
		if !tsigOK {
			t.Fatal("miekg handler saw non-nil TsigStatus for signed NOTIFY")
		}
	default:
		t.Fatal("miekg handler was not reached for signed NOTIFY")
	}
	if got := dns.DefaultMsgAcceptFunc(dns.Header{Id: 701, Bits: dns.OpcodeNotify << 11, Qdcount: 1, Arcount: 1}); got != dns.MsgAccept {
		t.Fatalf("miekg DefaultMsgAcceptFunc(NOTIFY) = %v, want MsgAccept", got)
	}
}
