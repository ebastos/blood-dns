package interop

// DoT server interop: the Blood server adapter behind the oracle's
// "dot-server" mode (interop/dot_server.blood, namespace oracle) is
// driven by Go's crypto/tls and miekg/dns clients and compared with
// miekg's own TCP-TLS server for pipelined queries and max_queries.
// Handshake failures, idle timeouts and recovery are pinned as well.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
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

type dotSrvBlood struct {
	t      *testing.T
	cmd    *exec.Cmd
	out    *bufio.Reader
	addr   string
	logs   bytes.Buffer
	waited bool
}

// startDotSrvBlood writes the pinned PKI to temp PEM files and starts
// the Blood oracle's dot-server mode for `count` connections.
func startDotSrvBlood(t *testing.T, count, timeoutMs, maxQueries int) *dotSrvBlood {
	t.Helper()
	return startDotSrvBloodMode(t, count, timeoutMs, maxQueries, "")
}

// startDotSrvBloodMeta starts dot-server with the metadata-aware handler.
func startDotSrvBloodMeta(t *testing.T, count, timeoutMs, maxQueries int) *dotSrvBlood {
	t.Helper()
	return startDotSrvBloodMode(t, count, timeoutMs, maxQueries, "meta")
}

func startDotSrvBloodMode(t *testing.T, count, timeoutMs, maxQueries int, mode string) *dotSrvBlood {
	t.Helper()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte(dotLeafPem+"\n"+dotCAPem+"\n"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte(dotKeyPem+"\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	args := []string{"dot-server", certPath, keyPath,
		strconv.Itoa(count), strconv.Itoa(timeoutMs), strconv.Itoa(maxQueries)}
	if mode != "" {
		args = append(args, "dot.example", mode)
	}
	cmd := oracleWithin(t, 2*time.Minute, args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	s := &dotSrvBlood{t: t, cmd: cmd, out: bufio.NewReader(pipe)}
	cmd.Stderr = &s.logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start oracle: %v", err)
	}
	t.Cleanup(func() {
		if !s.waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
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
	s.waited = true
	_ = cmd.Wait()
	t.Fatalf("oracle setup: %s%s", strings.TrimSpace(line), string(rest))
	return nil
}

// outcome reads the next connection's outcome line.
func (s *dotSrvBlood) outcome(t *testing.T) string {
	t.Helper()
	line, err := s.out.ReadString('\n')
	if err != nil {
		t.Fatalf("oracle outcome: %v\n%s", err, s.logs.String())
	}
	return strings.TrimSpace(line)
}

// wait requires the server to have exited cleanly with no extra output.
func (s *dotSrvBlood) wait(t *testing.T) {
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

// startDotSrvMiekg is the Go reference: miekg's TCP server over a
// crypto/tls 1.3 listener with the same authoritative handler.
func startDotSrvMiekg(t *testing.T, maxQueries int) string {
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
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(acceptAnswer), MaxTCPQueries: maxQueries}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

func dotSrvRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(dotCAPem)) {
		t.Fatal("parse ca")
	}
	return roots
}

func dotSrvDial(t *testing.T, addr string, roots *x509.CertPool) *tls.Conn {
	t.Helper()
	return dotSrvDialALPN(t, addr, roots, []string{"dot"}, "dot")
}

// dotSrvDialNoALPN connects without offering ALPN and checks that none
// was negotiated.
func dotSrvDialNoALPN(t *testing.T, addr string, roots *x509.CertPool) *tls.Conn {
	t.Helper()
	return dotSrvDialALPN(t, addr, roots, nil, "")
}

func dotSrvDialALPN(t *testing.T, addr string, roots *x509.CertPool, nextProtos []string, want string) *tls.Conn {
	t.Helper()
	cfg := &tls.Config{
		ServerName: "dot.example",
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
		NextProtos: nextProtos,
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != want {
		_ = conn.Close()
		t.Fatalf("dial %s: alpn %q, want %q", addr, proto, want)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	return conn
}

func dotSrvQuery(id uint16, name string) *dns.Msg {
	m := new(dns.Msg).SetQuestion(name, dns.TypeA)
	m.Id = id
	return m
}

// dotSrvWriteFrames writes all messages as pipelined length-prefixed
// frames in one write.
func dotSrvWriteFrames(t *testing.T, conn net.Conn, msgs []*dns.Msg) {
	t.Helper()
	var buf []byte
	for _, m := range msgs {
		wire, err := m.Pack()
		if err != nil {
			t.Fatalf("pack query: %v", err)
		}
		buf = append(buf, byte(len(wire)>>8), byte(len(wire)))
		buf = append(buf, wire...)
	}
	if _, err := conn.Write(buf); err != nil {
		t.Fatalf("write frames: %v", err)
	}
}

func dotSrvReadFrame(conn net.Conn) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[0])<<8 | int(hdr[1])
	if n == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	wire := make([]byte, n)
	if _, err := io.ReadFull(conn, wire); err != nil {
		return nil, err
	}
	return wire, nil
}

func dotSrvMustReply(t *testing.T, conn net.Conn) *dns.Msg {
	t.Helper()
	wire, err := dotSrvReadFrame(conn)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	return m
}

// TestDotServerMetadataALPN checks the metadata-aware handler sees the
// negotiated ALPN ("dot") and .None when the client omits ALPN.
func TestDotServerMetadataALPN(t *testing.T) {
	blood := startDotSrvBloodMeta(t, 2, 5000, 0)
	roots := dotSrvRoots(t)

	withALPN := dotSrvDial(t, blood.addr, roots)
	dotSrvWriteFrames(t, withALPN, []*dns.Msg{dotSrvQuery(601, "example.org.")})
	reply := dotSrvMustReply(t, withALPN)
	if reply.Id != 601 || len(reply.Answer) != 1 {
		t.Fatalf("dot alpn reply id=%d answers=%d", reply.Id, len(reply.Answer))
	}
	if a, ok := reply.Answer[0].(*dns.A); !ok || a.A.String() != "127.0.0.1" || a.Hdr.Ttl != 42 {
		t.Fatalf("dot alpn answer %v, want TTL 42", reply.Answer[0])
	}
	_ = withALPN.Close()
	if line := blood.outcome(t); line != "ok 1" {
		t.Fatalf("dot alpn outcome %q, want ok 1", line)
	}

	noALPN := dotSrvDialNoALPN(t, blood.addr, roots)
	dotSrvWriteFrames(t, noALPN, []*dns.Msg{dotSrvQuery(602, "example.org.")})
	reply = dotSrvMustReply(t, noALPN)
	if reply.Id != 602 || len(reply.Answer) != 1 {
		t.Fatalf("no alpn reply id=%d answers=%d", reply.Id, len(reply.Answer))
	}
	if a, ok := reply.Answer[0].(*dns.A); !ok || a.A.String() != "127.0.0.1" || a.Hdr.Ttl != 43 {
		t.Fatalf("no alpn answer %v, want TTL 43", reply.Answer[0])
	}
	_ = noALPN.Close()
	if line := blood.outcome(t); line != "ok 1" {
		t.Fatalf("no alpn outcome %q, want ok 1", line)
	}
	blood.wait(t)
}

// TestDotServerQueries compares Blood's DoT server adapter with miekg's
// TCP-TLS server on pipelined queries over one connection.
func TestDotServerQueries(t *testing.T) {
	const count = 3
	blood := startDotSrvBlood(t, 1, 5000, 0)
	ref := startDotSrvMiekg(t, 0)
	roots := dotSrvRoots(t)
	qs := []*dns.Msg{
		dotSrvQuery(101, "example.org."),
		dotSrvQuery(102, "www.example.org."),
		dotSrvQuery(103, "dot.example."),
	}

	exchange := func(addr string) [][]byte {
		conn := dotSrvDial(t, addr, roots)
		defer conn.Close()
		dotSrvWriteFrames(t, conn, qs)
		out := make([][]byte, count)
		for i := 0; i < count; i++ {
			m := dotSrvMustReply(t, conn)
			if m.Id != qs[i].Id {
				t.Fatalf("%s: reply %d id %d, want %d", addr, i, m.Id, qs[i].Id)
			}
			if !m.Response || !m.Authoritative || m.Rcode != dns.RcodeSuccess {
				t.Fatalf("%s: reply %d header Response=%v AA=%v Rcode=%d", addr, i, m.Response, m.Authoritative, m.Rcode)
			}
			if len(m.Question) != 1 || m.Question[0].Name != qs[i].Question[0].Name {
				t.Fatalf("%s: reply %d question %v", addr, i, m.Question)
			}
			if len(m.Answer) != 1 {
				t.Fatalf("%s: reply %d answers %d", addr, i, len(m.Answer))
			}
			a, ok := m.Answer[0].(*dns.A)
			if !ok || a.A.String() != "127.0.0.1" || a.Hdr.Ttl != 42 {
				t.Fatalf("%s: reply %d answer %v", addr, i, m.Answer[0])
			}
			wire, err := m.Pack()
			if err != nil {
				t.Fatalf("repack: %v", err)
			}
			out[i] = acceptNormal(t, wire)
		}
		return out
	}

	got := exchange(blood.addr)
	want := exchange(ref)
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Errorf("reply %d:\nBlood %x\nmiekg %x", i, got[i], want[i])
		}
	}
	if line := blood.outcome(t); line != "ok 3" {
		t.Fatalf("oracle outcome %q, want ok 3", line)
	}
	blood.wait(t)
}

// TestDotServerMaxQueries compares the max_queries close with miekg's
// MaxTCPQueries: the first two pipelined queries are answered and the
// third read sees a closed connection.
func TestDotServerMaxQueries(t *testing.T) {
	blood := startDotSrvBlood(t, 1, 5000, 2)
	ref := startDotSrvMiekg(t, 2)
	roots := dotSrvRoots(t)
	qs := []*dns.Msg{
		dotSrvQuery(201, "example.org."),
		dotSrvQuery(202, "www.example.org."),
		dotSrvQuery(203, "dot.example."),
	}

	run := func(addr string) [][]byte {
		conn := dotSrvDial(t, addr, roots)
		defer conn.Close()
		dotSrvWriteFrames(t, conn, qs)
		out := make([][]byte, 2)
		for i := range out {
			m := dotSrvMustReply(t, conn)
			if m.Id != qs[i].Id {
				t.Fatalf("%s: reply %d id %d, want %d", addr, i, m.Id, qs[i].Id)
			}
			wire, err := m.Pack()
			if err != nil {
				t.Fatalf("repack: %v", err)
			}
			out[i] = acceptNormal(t, wire)
		}
		extra, err := dotSrvReadFrame(conn)
		if err == nil {
			t.Fatalf("%s: got a third reply after max_queries: %x", addr, extra)
		}
		if !errors.Is(err, io.EOF) {
			t.Fatalf("%s: third read error %v, want io.EOF", addr, err)
		}
		return out
	}

	got := run(blood.addr)
	want := run(ref)
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Errorf("reply %d:\nBlood %x\nmiekg %x", i, got[i], want[i])
		}
	}
	if line := blood.outcome(t); line != "ok 2" {
		t.Fatalf("oracle outcome %q, want ok 2", line)
	}
	blood.wait(t)
}

// TestDotServerZeroLengthAndMidframe rejects a zero-length frame and a
// truncated frame, then verifies the next valid connection is served.
func TestDotServerZeroLengthAndMidframe(t *testing.T) {
	blood := startDotSrvBlood(t, 3, 5000, 0)
	roots := dotSrvRoots(t)

	zero := dotSrvDial(t, blood.addr, roots)
	if _, err := zero.Write([]byte{0, 0}); err != nil {
		t.Fatalf("write zero frame: %v", err)
	}
	var one [1]byte
	if _, err := zero.Read(one[:]); err == nil {
		t.Fatalf("got data after zero-length query: %x", one)
	}
	_ = zero.Close()
	if line := blood.outcome(t); line != "err protocol" {
		t.Fatalf("zero-length outcome %q, want err protocol", line)
	}

	partial := dotSrvDial(t, blood.addr, roots)
	truncated := dotSrvQuery(501, "example.org.")
	wire, err := truncated.Pack()
	if err != nil {
		t.Fatalf("pack partial query: %v", err)
	}
	buf := append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire[:len(wire)/2]...)
	if _, err := partial.Write(buf); err != nil {
		t.Fatalf("write partial frame: %v", err)
	}
	_ = partial.Close()
	if line := blood.outcome(t); line != "err protocol" {
		t.Fatalf("midframe outcome %q, want err protocol", line)
	}

	conn := dotSrvDial(t, blood.addr, roots)
	dotSrvWriteFrames(t, conn, []*dns.Msg{dotSrvQuery(502, "example.org.")})
	reply := dotSrvMustReply(t, conn)
	if reply.Id != 502 || !reply.Authoritative || len(reply.Answer) != 1 {
		t.Fatalf("recovery reply %v", reply)
	}
	_ = conn.Close()
	if line := blood.outcome(t); line != "ok 1" {
		t.Fatalf("recovery outcome %q, want ok 1", line)
	}
	blood.wait(t)
}

// TestDotServerHandshakeFailureRecovers closes a raw TCP connection
// before the ClientHello, then verifies the next TLS connection is
// still served.
func TestDotServerHandshakeFailureRecovers(t *testing.T) {
	blood := startDotSrvBlood(t, 2, 5000, 0)
	roots := dotSrvRoots(t)

	raw, err := net.Dial("tcp", blood.addr)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	_ = raw.Close()
	if line := blood.outcome(t); line != "err tls" {
		t.Fatalf("failed handshake outcome %q, want err tls", line)
	}

	conn := dotSrvDial(t, blood.addr, roots)
	dotSrvWriteFrames(t, conn, []*dns.Msg{dotSrvQuery(301, "example.org.")})
	reply := dotSrvMustReply(t, conn)
	if reply.Id != 301 || !reply.Authoritative || len(reply.Answer) != 1 {
		t.Fatalf("recovery reply %v", reply)
	}
	_ = conn.Close()
	if line := blood.outcome(t); line != "ok 1" {
		t.Fatalf("recovery outcome %q, want ok 1", line)
	}
	blood.wait(t)
}

// TestDotServerTimeoutsRecovers leaves the first connection silent
// during the handshake and the second idle after it, then verifies the
// third connection is served.
func TestDotServerTimeoutsRecovers(t *testing.T) {
	blood := startDotSrvBlood(t, 3, 200, 0)
	roots := dotSrvRoots(t)

	silent, err := net.Dial("tcp", blood.addr)
	if err != nil {
		t.Fatalf("silent dial: %v", err)
	}
	if line := blood.outcome(t); line != "err timeout" {
		t.Fatalf("handshake timeout outcome %q, want err timeout", line)
	}
	_ = silent.Close()

	idle := dotSrvDial(t, blood.addr, roots)
	if line := blood.outcome(t); line != "err timeout" {
		t.Fatalf("idle timeout outcome %q, want err timeout", line)
	}
	_ = idle.Close()

	conn := dotSrvDial(t, blood.addr, roots)
	dotSrvWriteFrames(t, conn, []*dns.Msg{dotSrvQuery(401, "example.org.")})
	reply := dotSrvMustReply(t, conn)
	if reply.Id != 401 || !reply.Authoritative || len(reply.Answer) != 1 {
		t.Fatalf("recovery reply %v", reply)
	}
	_ = conn.Close()
	if line := blood.outcome(t); line != "ok 1" {
		t.Fatalf("recovery outcome %q, want ok 1", line)
	}
	blood.wait(t)
}
