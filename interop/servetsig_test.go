package interop

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TSIG on the server: the same signed (and unsigned) requests sent to a
// miekg Server with TsigSecret and to the Blood Server under a
// TsigProvider.Keyring (the oracle's serve-tsig), both running the same
// handler (tsigServeHandler here, tsig_serve_ok in main.blood): the
// reply's TXT is the handler's TsigStatus, it is signed if that is nil,
// NOTAUTH with TSIG error BADTIME (signed) or BADKEY/BADSIG (no MAC) if
// not, and `axfr<n>.` streams n messages, timers-only after the first.

const serveTsigSecret = "NoTCJU+DMqFWywaPyxSijrDEA/eC3nK0xi3AMEZuPVk="

func tsigServeHandler(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) != 1 {
		return
	}
	name := r.Question[0].Name
	status := w.TsigStatus()
	t := r.IsTsig()
	if strings.HasPrefix(name, "xo") {
		xoServe(w, r, name)
		return
	}
	if r.Opcode == dns.OpcodeNotify {
		notifyServe(w, r)
		return
	}
	if strings.HasPrefix(name, "axfr") {
		n, _ := strconv.Atoi(name[4:strings.Index(name, ".")])
		for i := 0; i < n; i++ {
			m := new(dns.Msg).SetReply(r)
			if i == 0 {
				m.Answer = append(m.Answer, serveTsigSoa(name))
			}
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(i))})
			if i == n-1 {
				m.Answer = append(m.Answer, serveTsigSoa(name))
			}
			if t != nil && status == nil {
				m.SetTsig(t.Hdr.Name, t.Algorithm, 300, time.Now().Unix())
			}
			if w.WriteMsg(m) != nil {
				return
			}
			w.TsigTimersOnly(true)
		}
		return
	}
	text := "nil"
	if status != nil {
		text = status.Error()
	}
	m := new(dns.Msg).SetReply(r)
	m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{text}})
	if t != nil {
		var code uint16
		switch status {
		case nil:
		case dns.ErrTime:
			code = dns.RcodeBadTime
		case dns.ErrSecret:
			code = dns.RcodeBadKey
		default:
			code = dns.RcodeBadSig
		}
		if strings.HasPrefix(name, "forge.") {
			// Signs whatever the request: miekg chains a failed
			// request's MAC (Blood refuses).
			code = 0
		}
		if code != 0 {
			m.Rcode = dns.RcodeNotAuth
		}
		if code == dns.RcodeBadTime {
			// RFC 8945 5.2.3: the request's time and fudge, and the
			// server's time as other data (Blood's loop fills them in).
			m.SetTsig(t.Hdr.Name, t.Algorithm, t.Fudge, int64(t.TimeSigned))
			ts := m.Extra[len(m.Extra)-1].(*dns.TSIG)
			now := uint64(time.Now().Unix())
			ts.OtherData = fmt.Sprintf("%012x", now)
			ts.OtherLen = 6
		} else {
			m.SetTsig(t.Hdr.Name, t.Algorithm, 300, time.Now().Unix())
		}
		m.Extra[len(m.Extra)-1].(*dns.TSIG).Error = code
	}
	_ = w.WriteMsg(m)
}

// The zone's SOA, first and last in an AXFR (serial 1).
func serveTsigSoa(name string) dns.RR {
	return &dns.SOA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns." + name, Mbox: "h." + name, Serial: 1, Refresh: 2, Retry: 3, Expire: 4, Minttl: 5}
}

// One server under test: its address and, for Blood, a shutdown that
// returns the oracle's last line ("served ...").
type tsigSide struct {
	addr string
	stop func() string
}

func miekgTsigServer(t *testing.T, network string) *tsigSide {
	srv := &dns.Server{Net: network, Handler: dns.HandlerFunc(tsigServeHandler), TsigSecret: map[string]string{"key.": serveTsigSecret}}
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.PacketConn = pc
	} else {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.Listener = l
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	addr := ""
	if srv.PacketConn != nil {
		addr = srv.PacketConn.LocalAddr().String()
	} else {
		addr = srv.Listener.Addr().String()
	}
	return &tsigSide{addr: addr, stop: func() string { _ = srv.Shutdown(); return "" }}
}

func bloodTsigServer(t *testing.T, network string) *tsigSide {
	cmd := oracleWithin(t, time.Minute, "serve-tsig", network, serveTsigSecret)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			in.Close()
			_ = cmd.Wait()
		}
	})
	out := bufio.NewReader(pipe)
	port, err := out.ReadString('\n')
	if err != nil {
		t.Fatal(err, logs.String())
	}
	return &tsigSide{addr: "127.0.0.1:" + strings.TrimSpace(port), stop: func() string {
		fmt.Fprintf(in, "shutdown 1000\n")
		_, _ = out.ReadString('\n')
		served, _ := out.ReadString('\n')
		in.Close()
		_ = cmd.Wait()
		waited = true
		return strings.TrimSpace(served) + logs.String()
	}}
}

// A request: key name, algorithm and secret to sign under ("" key:
// unsigned), the clock skew of its time signed, and a MAC cut to `trunc`
// octets (0: whole).
type serveTsigCase struct {
	name, key, alg, secret string
	skew                   int64
	trunc                  int
	want                   string
	// The Blood server's narrow bucket, if it differs ("": want).
	blood string
}

func serveTsigRequest(t *testing.T, c serveTsigCase, id uint16) ([]byte, string) {
	m := new(dns.Msg).SetQuestion(c.name+".example.", dns.TypeA)
	m.Id = id
	if c.key == "" {
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b, ""
	}
	m.SetTsig(c.key, c.alg, 300, time.Now().Unix()+c.skew)
	var b []byte
	var mac string
	var err error
	if c.alg == dns.HmacMD5 {
		// miekg no longer signs with hmac-md5.
		b, mac, err = dns.TsigGenerateWithProvider(m, md5Provider(c.secret), "", false)
	} else {
		b, mac, err = dns.TsigGenerate(m, c.secret, "", false)
	}
	if err != nil {
		t.Fatal(err)
	}
	if c.trunc > 0 {
		u := new(dns.Msg)
		if err := u.Unpack(b); err != nil {
			t.Fatal(err)
		}
		ts := u.Extra[len(u.Extra)-1].(*dns.TSIG)
		ts.MAC = ts.MAC[:2*c.trunc]
		ts.MACSize = uint16(c.trunc)
		if b, err = u.Pack(); err != nil {
			t.Fatal(err)
		}
		mac = ts.MAC
	}
	return b, mac
}

// HMAC-MD5 (RFC 8945's HMAC-MD5.SIG-ALG.REG.INT) under a base64 secret.
type md5Provider string

func (p md5Provider) Generate(msg []byte, _ *dns.TSIG) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(string(p))
	if err != nil {
		return nil, err
	}
	h := hmac.New(md5.New, key)
	h.Write(msg)
	return h.Sum(nil), nil
}

func (p md5Provider) Verify(msg []byte, t *dns.TSIG) error { return dns.ErrSig }

// The reply as rcode, TXT, its TSIG's error and MAC size, and miekg's
// TsigVerify of it under the request MAC (if it has a MAC).
func serveTsigReply(b []byte, mac string, reqTime uint64) string {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return "unpack: " + err.Error()
	}
	s := dns.RcodeToString[m.Rcode]
	for _, rr := range m.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			s += " " + strings.Join(txt.Txt, ",")
		}
	}
	ts := m.IsTsig()
	if ts == nil {
		return s + " unsigned"
	}
	s += fmt.Sprintf(" err=%d mac=%d", ts.Error, ts.MACSize)
	if ts.MACSize == 0 {
		return s
	}
	if m.Rcode == dns.RcodeNotAuth {
		// miekg's TsigVerify refuses any NOTAUTH message. A BADTIME
		// reply has the request's time and fudge, and the server's time
		// as other data.
		other, _ := strconv.ParseUint(ts.OtherData, 16, 64)
		now := uint64(time.Now().Unix())
		fresh := ts.OtherLen == 6 && other+2 >= now && other <= now+2
		s += fmt.Sprintf(" time=%v fudge=%d other=%v", ts.TimeSigned == reqTime, ts.Fudge, fresh)
		return s + " hmac=" + strconv.FormatBool(serveTsigHmac(b, ts, mac))
	}
	if err := dns.TsigVerify(b, serveTsigSecret, mac, false); err != nil {
		return s + " verify=" + err.Error()
	}
	return s + " verify=ok"
}

// RFC 8945 4.3.3 by hand: the reply's MAC over the request MAC, the
// message without its (uncompressed, last) TSIG and the TSIG variables.
func serveTsigHmac(b []byte, ts *dns.TSIG, requestMAC string) bool {
	off := len(b) - dns.Len(ts)
	msg := append([]byte(nil), b[:off]...)
	binary.BigEndian.PutUint16(msg[0:2], ts.OrigId)
	binary.BigEndian.PutUint16(msg[10:12], binary.BigEndian.Uint16(msg[10:12])-1)
	var buf []byte
	reqMAC, _ := hex.DecodeString(requestMAC)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(reqMAC)))
	buf = append(append(buf, reqMAC...), msg...)
	name := make([]byte, 256)
	n, _ := dns.PackDomainName(strings.ToLower(ts.Hdr.Name), name, 0, nil, false)
	buf = append(buf, name[:n]...)
	buf = binary.BigEndian.AppendUint16(buf, dns.ClassANY)
	buf = binary.BigEndian.AppendUint32(buf, 0)
	n, _ = dns.PackDomainName(strings.ToLower(ts.Algorithm), name, 0, nil, false)
	buf = append(buf, name[:n]...)
	buf = append(buf, byte(ts.TimeSigned>>40), byte(ts.TimeSigned>>32), byte(ts.TimeSigned>>24), byte(ts.TimeSigned>>16), byte(ts.TimeSigned>>8), byte(ts.TimeSigned))
	buf = binary.BigEndian.AppendUint16(buf, ts.Fudge)
	buf = binary.BigEndian.AppendUint16(buf, ts.Error)
	buf = binary.BigEndian.AppendUint16(buf, ts.OtherLen)
	other, _ := hex.DecodeString(ts.OtherData)
	buf = append(buf, other...)
	key, _ := base64.StdEncoding.DecodeString(serveTsigSecret)
	h := hmac.New(sha256.New, key)
	h.Write(buf)
	got, _ := hex.DecodeString(ts.MAC)
	return hmac.Equal(h.Sum(nil), got)
}

func serveTsigExchange(network, addr string, b []byte) ([]byte, error) {
	conn, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if network == "udp" {
		if _, err := conn.Write(b); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	if err := writeFrame(conn, b); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, err
	}
	reply := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err = io.ReadFull(conn, reply)
	return reply, err
}

var serveTsigCases = []serveTsigCase{
	{name: "good", key: "key.", alg: dns.HmacSHA256, secret: serveTsigSecret, want: "NOERROR nil err=0 mac=32 verify=ok"},
	{name: "fudge", key: "key.", alg: dns.HmacSHA256, secret: serveTsigSecret, skew: -290, want: "NOERROR nil err=0 mac=32 verify=ok"},
	{name: "ahead", key: "key.", alg: dns.HmacSHA256, secret: serveTsigSecret, skew: 290, want: "NOERROR nil err=0 mac=32 verify=ok"},
	{name: "late", key: "key.", alg: dns.HmacSHA256, secret: serveTsigSecret, skew: -400, want: "NOTAUTH dns: bad time err=18 mac=32 time=true fudge=300 other=true hmac=true"},
	{name: "early", key: "key.", alg: dns.HmacSHA256, secret: serveTsigSecret, skew: 400, want: "NOTAUTH dns: bad time err=18 mac=32 time=true fudge=300 other=true hmac=true"},
	{name: "nokey", key: "nokey.", alg: dns.HmacSHA256, secret: serveTsigSecret, want: "NOTAUTH dns: no secrets defined err=17 mac=0"},
	{name: "badsig", key: "key.", alg: dns.HmacSHA256, secret: "pRZgBrBvI4NAHZYhxmhs/Q==", want: "NOTAUTH dns: bad signature err=16 mac=0"},
	// RFC 8945 5.2.2.1 would have FORMERR or BADTRUNC; both say BADSIG.
	{name: "trunc", key: "key.", alg: dns.HmacSHA256, secret: serveTsigSecret, trunc: 16, want: "NOTAUTH dns: bad signature err=16 mac=0"},
	// A bad signature outside the fudge: the MAC is checked first.
	{name: "badlate", key: "key.", alg: dns.HmacSHA256, secret: "pRZgBrBvI4NAHZYhxmhs/Q==", skew: -400, want: "NOTAUTH dns: bad signature err=16 mac=0"},
	{name: "unsigned", want: "NOERROR nil unsigned"},
	// The key name in another case: the same key to Blood's keyring
	// (names compare in canonical form), none to miekg's map.
	{name: "upper", key: "KEY.", alg: dns.HmacSHA256, secret: serveTsigSecret, want: "NOTAUTH dns: no secrets defined err=17 mac=0", blood: "NOERROR nil err=0 mac=32 verify=ok"},
	// hmac-md5, which neither signs with: miekg's HMAC has no MD5
	// (ErrKeyAlg, answered BADSIG); Blood's keyring holds key. for
	// hmac-sha256 (BADKEY).
	{name: "md5", key: "key.", alg: dns.HmacMD5, secret: serveTsigSecret, want: "NOTAUTH dns: bad key algorithm err=16 mac=0", blood: "NOTAUTH dns: bad key err=17 mac=0"},
	// A handler that signs a reply to a request whose MAC failed: miekg
	// chains the bad request's MAC into a MAC under its key (a signing
	// oracle); Blood's loop refuses it (RFC 8945 5.3), so no reply comes
	// (UDP) or the connection is closed (TCP).
	{name: "forge", key: "key.", alg: dns.HmacSHA256, secret: "pRZgBrBvI4NAHZYhxmhs/Q==", want: "NOERROR dns: bad signature err=0 mac=32 verify=ok", blood: "refused"},
	// Narrow bucket: miekg's TsigSecret verifies under the request's
	// algorithm, the Blood keyring pins key. to hmac-sha256 (BADKEY).
	{name: "alg", key: "key.", alg: dns.HmacSHA1, secret: serveTsigSecret, want: "NOERROR nil err=0 mac=20 verify=ok", blood: "NOTAUTH dns: bad key err=17 mac=0"},
}

func TestServeTsig(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		sides := map[string]*tsigSide{"miekg": miekgTsigServer(t, network), "blood": bloodTsigServer(t, network)}
		for _, side := range []string{"miekg", "blood"} {
			s := sides[side]
			for i, c := range serveTsigCases {
				want := c.want
				if side == "blood" && c.blood != "" {
					want = c.blood
				}
				if want == "refused" {
					want = map[string]string{"udp": "timeout", "tcp": "EOF"}[network]
				}
				b, mac := serveTsigRequest(t, c, uint16(100+i))
				reqTime := uint64(0)
				if u := new(dns.Msg); u.Unpack(b) == nil && u.IsTsig() != nil {
					reqTime = u.IsTsig().TimeSigned
				}
				// Twice: neither server keeps a replay cache, so the same
				// signed request verifies again within the fudge.
				for k := 0; k < 2; k++ {
					reply, err := serveTsigExchange(network, s.addr, b)
					got := ""
					var ne net.Error
					switch {
					case errors.Is(err, io.EOF):
						got = "EOF"
					case errors.As(err, &ne) && ne.Timeout():
						got = "timeout"
					case err != nil:
						got = "error: " + err.Error()
					default:
						got = serveTsigReply(reply, mac, reqTime)
					}
					if got != want {
						t.Errorf("%s %s %s #%d: got %q, want %q", network, side, c.name, k, got, want)
					}
				}
			}
		}
		// The two refused forge replies are counted as failures.
		if got := sides["blood"].stop(); got != "served ok 2 TsigError.Refused" {
			t.Errorf("%s blood server: %q", network, got)
		}
		sides["miekg"].stop()
	}
}

// A signed AXFR read by miekg's Transfer.In (which verifies the chain,
// timers-only after the first message): the records, or the error.
func serveTsigAxfr(addr, name, secret string) string {
	m := new(dns.Msg).SetAxfr(name)
	m.SetTsig("key.", dns.HmacSHA256, 300, time.Now().Unix())
	tr := &dns.Transfer{TsigSecret: map[string]string{"key.": secret}, ReadTimeout: 3 * time.Second}
	ch, err := tr.In(m, addr)
	if err != nil {
		return "error: " + err.Error()
	}
	var out []string
	for env := range ch {
		if env.Error != nil {
			out = append(out, "error: "+env.Error.Error())
			continue
		}
		for _, rr := range env.RR {
			if a, ok := rr.(*dns.A); ok {
				out = append(out, a.A.String())
			} else {
				out = append(out, dns.TypeToString[rr.Header().Rrtype])
			}
		}
	}
	return strings.Join(out, " ")
}

// Read raw: each message of the stream as signed or not, verified under
// the chain (timers-only after the first) or not.
func serveTsigFrames(t *testing.T, addr string, n int) string {
	m := new(dns.Msg).SetAxfr(fmt.Sprintf("axfr%d.example.", n))
	m.SetTsig("key.", dns.HmacSHA256, 300, time.Now().Unix())
	b, mac, err := dns.TsigGenerate(m, serveTsigSecret, "", false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := writeFrame(conn, b); err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := 0; i < n; i++ {
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return strings.Join(append(out, err.Error()), " ")
		}
		w := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, w); err != nil {
			return strings.Join(append(out, err.Error()), " ")
		}
		u := new(dns.Msg)
		if err := u.Unpack(w); err != nil {
			t.Fatal(err)
		}
		ts := u.IsTsig()
		if ts == nil {
			out = append(out, "unsigned")
			continue
		}
		err := dns.TsigVerify(w, serveTsigSecret, mac, i > 0)
		if err != nil {
			out = append(out, err.Error())
		} else {
			out = append(out, "ok")
		}
		mac = ts.MAC
	}
	return strings.Join(out, " ")
}

func TestServeTsigAxfr(t *testing.T) {
	sides := map[string]*tsigSide{"miekg": miekgTsigServer(t, "tcp"), "blood": bloodTsigServer(t, "tcp")}
	for _, side := range []string{"miekg", "blood"} {
		s := sides[side]
		for _, c := range []struct{ name, secret, want string }{
			{"axfr5.example.", serveTsigSecret, "SOA 192.0.2.0 192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4 SOA"},
			// A bad signature: the stream goes unsigned, which miekg's
			// Transfer.In takes.
			{"axfr3.example.", "pRZgBrBvI4NAHZYhxmhs/Q==", "SOA 192.0.2.0 192.0.2.1 192.0.2.2 SOA"},
		} {
			if got := serveTsigAxfr(s.addr, c.name, c.secret); got != c.want {
				t.Errorf("%s %s: got %q, want %q", side, c.name, got, c.want)
			}
		}
		if got, want := serveTsigFrames(t, s.addr, 4), "ok ok ok ok"; got != want {
			t.Errorf("%s frames: got %q, want %q", side, got, want)
		}
	}
	if got := sides["blood"].stop(); got != "served ok 0" {
		t.Errorf("blood server: %q", got)
	}
	sides["miekg"].stop()
}
