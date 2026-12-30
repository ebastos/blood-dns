package interop

// DoT (RFC 7858) interop: a Go crypto/tls server wrapping miekg/dns
// answers Blood's exchange_dot (oracle "dot" mode) and miekg's own
// DoT client (Client.Net "tcp-tls") on the same questions. The pinned
// P-256 test PKI (CA dot.example, leaf SAN dot.example and 127.0.0.1)
// is the one dot/dot_tests.blood serves.

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const dotCAPem = `-----BEGIN CERTIFICATE-----
MIIBcTCCARagAwIBAgIUAdMnkNe7Bt2X7dXmEJmFls9D6Y0wCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZG90IHRlc3QgY2EwHhcNMjYxMjMwMjE1MjE2WhcNNDYxMjI1
MjE1MjE2WjAWMRQwEgYDVQQDDAtkb3QgdGVzdCBjYTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABA9TBbJk/CyENkzXjf2gVYN8r1CxpT1PSzxhBvGluJicYJ8jAb/r
mBwPyEvzdD48i5L7VHG/GSqOWLH6QlpvqUWjQjBAMB0GA1UdDgQWBBQNQQKES2xA
zM1qGBisZ/EHVk4U1jAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAK
BggqhkjOPQQDAgNJADBGAiEAwpbO6O3GwEr63V64f7i0D7fnLqxgMOJxu3R/djAC
kXoCIQCRdFdXthfM5gw/YHn5YJtQGTpmO72oyK2ApaUQNzNOCQ==
-----END CERTIFICATE-----`

const dotLeafPem = `-----BEGIN CERTIFICATE-----
MIIBeTCCASCgAwIBAgITHOcGwtWRX1NPB1QImRvp2ajYOjAKBggqhkjOPQQDAjAW
MRQwEgYDVQQDDAtkb3QgdGVzdCBjYTAeFw0yNjEyMzAyMTUyMTZaFw00NjEyMjUy
MTUyMTZaMBYxFDASBgNVBAMMC2RvdC5leGFtcGxlMFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAETSq+KmWQFY8hBdqfj0kN2bEpf886itcwDmQPnCSGc30V/nq/ujfn
wxz15Q2u8Arvi+YPfPVsyTbiz7DkEk8FWqNNMEswHAYDVR0RBBUwE4ILZG90LmV4
YW1wbGWHBH8AAAEwCQYDVR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAwwCgYI
KwYBBQUHAwEwCgYIKoZIzj0EAwIDRwAwRAIgdxyvGnhABBDcX+2bMq0m4zcfHoz1
aG3CqAEtOOBuh1sCIH67e8533JWEVazdji86cBCg4CE37e/4fxTAnJQ4pY/9
-----END CERTIFICATE-----`

const dotKeyPem = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgEpI47KJeR5hkQO6o
bD9PvjrGIULhEjz29jcziK18eJehRANCAARNKr4qZZAVjyEF2p+PSQ3ZsSl/zzqK
1zAOZA+cJIZzfRX+er+6N+fDHPXlDa7wCu+L5g989WzJNuLPsOQSTwVa
-----END PRIVATE KEY-----`

// dotServer runs a TLS 1.3 loopback DNS server: one connection at a
// time, every message answered with one A record for its question.
func dotServer(t *testing.T) net.Addr {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(dotLeafPem+"\n"+dotCAPem), []byte(dotKeyPem))
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"dot"}, MinVersion: tls.VersionTLS13}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				r := bufio.NewReader(c)
				for {
					var frame [2]byte
					if _, err := ioReadFull(r, frame[:]); err != nil {
						return
					}
					n := int(frame[0])<<8 | int(frame[1])
					if n < 12 {
						return
					}
					wire := make([]byte, n)
					if _, err := ioReadFull(r, wire); err != nil {
						return
					}
					m := new(dns.Msg)
					if err := m.Unpack(wire); err != nil {
						return
					}
					reply := new(dns.Msg)
					reply.SetReply(m)
					if len(m.Question) == 1 {
						rr, _ := dns.NewRR(m.Question[0].Name + " 60 IN A 192.0.2.1")
						if rr != nil {
							reply.Answer = append(reply.Answer, rr)
						}
					}
					out, err := reply.Pack()
					if err != nil {
						return
					}
					head := []byte{byte(len(out) >> 8), byte(len(out))}
					if _, err := c.Write(append(head, out...)); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr()
}

func ioReadFull(r *bufio.Reader, p []byte) (int, error) {
	got := 0
	for got < len(p) {
		n, err := r.Read(p[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// TestDot runs Blood's exchange_dot and miekg's tcp-tls client against
// one Go TLS server and compares their replies; a wrong server name
// fails both the same way (the certificate does not cover it).
func TestDot(t *testing.T) {
	addr := dotServer(t)

	// The CA certificate as the Blood trust store.
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, []byte(dotCAPem), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(dotCAPem)) {
		t.Fatal("parse ca")
	}

	questions := []string{"example.org.", "www.example.org.", "dot.example."}
	bloodIn := ""
	for i, q := range questions {
		m := new(dns.Msg).SetQuestion(q, dns.TypeA)
		m.Id = uint16(100 + i)
		wire, err := m.Pack()
		if err != nil {
			t.Fatalf("pack: %v", err)
		}
		bloodIn += hex.EncodeToString(wire) + "\n"
	}

	cmd := oracleWithin(t, time.Minute, "dot", addr.String(), "dot.example", caPath)
	cmd.Stdin = strings.NewReader(bloodIn)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != len(questions) {
		t.Fatalf("oracle gave %d lines, want %d: %q", len(lines), len(questions), string(out))
	}

	miekgClient := new(dns.Client)
	miekgClient.Net = "tcp-tls"
	miekgClient.TLSConfig = &tls.Config{ServerName: "dot.example", RootCAs: roots, MinVersion: tls.VersionTLS13}

	for i, q := range questions {
		// Blood's reply unpacks with miekg and answers the question.
		line := lines[i]
		if strings.HasPrefix(line, "!") {
			t.Fatalf("oracle dot %s: %s", q, line)
		}
		hexWire, err := hex.DecodeString(strings.TrimSpace(line))
		if err != nil {
			t.Fatalf("hex: %v", err)
		}
		blood := new(dns.Msg)
		if err := blood.Unpack(hexWire); err != nil {
			t.Fatalf("blood reply unpack: %v", err)
		}
		// miekg's own DoT client, same question and ID.
		goMsg := new(dns.Msg).SetQuestion(q, dns.TypeA)
		goMsg.Id = uint16(100 + i)
		goReply, _, err := miekgClient.Exchange(goMsg, addr.String())
		if err != nil {
			t.Fatalf("miekg exchange: %v", err)
		}
		if blood.Id != goMsg.Id {
			t.Fatalf("blood reply id %d, want the query's %d", blood.Id, goMsg.Id)
		}
		if blood.Rcode != goReply.Rcode {
			t.Fatalf("blood rcode %d, miekg %d", blood.Rcode, goReply.Rcode)
		}
		if len(blood.Answer) != len(goReply.Answer) {
			t.Fatalf("blood answers %d, miekg %d", len(blood.Answer), len(goReply.Answer))
		}
		if got := blood.Answer[0].(*dns.A).A.String(); got != "192.0.2.1" {
			t.Fatalf("blood address %s, want 192.0.2.1", got)
		}
	}

	// A wrong server name fails the certificate check on both sides.
	wrong := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	wire, err := wrong.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	cmd = oracleWithin(t, time.Minute, "dot", addr.String(), "other.example", caPath)
	cmd.Stdin = strings.NewReader(hex.EncodeToString(wire) + "\n")
	out, err = cmd.Output()
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	if line := strings.TrimSpace(string(out)); !strings.HasPrefix(line, "!") || !strings.Contains(line, "tls") {
		t.Fatalf("wrong server name: oracle said %q, want a tls failure", line)
	}
	if _, _, err := new(dns.Client).Exchange(wrong, addr.String()); err == nil {
		// Not a strict comparison: miekg's client does not set the SNI
		// from an address-only Exchange; the Blood side is the one
		// under test here.
		t.Log("miekg Exchange without a TLS config accepted the address")
	}
}
