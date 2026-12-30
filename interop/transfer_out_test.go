package interop

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Transfer.Out: the zones xo<n>-<per>-<how>. of serve-tsig, served by
// miekg's Transfer.Out (tsigServeHandler, xoServe here) and by Blood's
// Transfer.out (tsig_serve_ok, xo_serve in main.blood), read by miekg's
// Transfer.In and by Blood's, signed and not, and compared frame by
// frame.

// xoEnvelopes is the zone xo_envelopes builds: n A records r<i>.<zone>
// (10.0.0.0 + i) between the zone's SOA, per records an envelope.
func xoEnvelopes(name string, n, per int) [][]dns.RR {
	var out [][]dns.RR
	cur := []dns.RR{serveTsigSoa(name)}
	for i := 0; i < n; i++ {
		if len(cur) >= per {
			out = append(out, cur)
			cur = nil
		}
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, 0x0a000000+uint32(i))
		cur = append(cur, &dns.A{Hdr: dns.RR_Header{Name: fmt.Sprintf("r%d.%s", i, name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: ip})
	}
	return append(out, append(cur, serveTsigSoa(name)))
}

// xoParse splits xo<n>-<per>-<how>.: n, per (at least 1), how.
func xoParse(name string) (int, int, string) {
	f := strings.Split(name[2:strings.Index(name, ".")], "-")
	if len(f) != 3 {
		return 0, 1, ""
	}
	n, _ := strconv.Atoi(f[0])
	per, _ := strconv.Atoi(f[1])
	return n, max(per, 1), f[2]
}

// xoServe is miekg's side: Transfer.Out fed by a goroutine. The Blood
// only zones (e<k>, m<k>, r<k>, t<k>, with or without a c before) are
// not served here.
func xoServe(w dns.ResponseWriter, r *dns.Msg, name string) {
	n, per, _ := xoParse(name)
	ch := make(chan *dns.Envelope)
	go func() {
		for _, rrs := range xoEnvelopes(name, n, per) {
			ch <- &dns.Envelope{RR: rrs}
		}
		close(ch)
	}()
	tr := new(dns.Transfer)
	_ = tr.Out(w, r, ch)
}

// xoWant is the transfer of name as a client reads it: an envelope per
// message, none after k for e<k>, m<k> and t<k>, or past k records for
// r<k> (Blood's server ends there: the client sees EOF).
func xoWant(name string) string {
	n, per, how := xoParse(name)
	if len(how) > 1 && how[0] == 'c' {
		how = how[1:]
	}
	var envs []xfrEnv
	for _, rrs := range xoEnvelopes(name, n, per) {
		e := xfrEnv{}
		for _, rr := range rrs {
			e.rrs = append(e.rrs, rr.String())
		}
		envs = append(envs, e)
	}
	k, _ := strconv.Atoi(how[1:])
	if how[0] == 'r' {
		// The messages whose records, with those before, are at most k.
		sent, records := 0, 0
		for _, e := range envs {
			if records += len(e.rrs); records > k {
				break
			}
			sent++
		}
		k = sent
	}
	if strings.ContainsRune("emrt", rune(how[0])) && k < len(envs) {
		envs = append(envs[:k:k], xfrEnv{err: "EOF"})
	}
	return xfrJoin(envs)
}

// xoFrames reads the raw frames of q's answer from addr: n of them, or
// up to the server closing.
func xoFrames(t *testing.T, addr string, q []byte, n int) [][]byte {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)); err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for len(out) < n {
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			break
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// xoStrip is a frame less its TSIG record's MAC and time signed (which
// differ by the moment it was signed), packed again, and whether it
// had one.
func xoStrip(t *testing.T, b []byte) (string, bool) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		t.Fatal(err)
	}
	ts := m.IsTsig()
	if ts != nil {
		ts.MAC, ts.MACSize, ts.TimeSigned = "", 0, 0
	}
	m.Compress = false
	p, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(p), ts != nil
}

var xoZones = []string{
	"xo0-1-c", "xo1-10-s", "xo5-1-c", "xo5-1-s", "xo40-3-c", "xo40-3-s",
	"xo2000-100-c", "xo2000-7-s",
	// Large: 100 and 400 messages of 46 KB and 23 KB.
	"xo100000-1000-c", "xo200000-500-s",
}

// The Blood-only zones and how Blood's handler fails them: an envelope
// error (e<k>), max_messages (m<k>), max_records (r<k>), out_all and
// (c) a channel whose producer out must stop by closing it; a producer
// that stalls (ct<k>) past timeout_ms.
var xoBloodZones = []struct{ zone, why string }{
	{"xo40-3-e0", "TransferError.Soa"},
	{"xo40-3-e5", "TransferError.Soa"},
	{"xo40-3-ce0", "TransferError.Soa"},
	{"xo40-3-ce5", "TransferError.Soa"},
	{"xo40-3-m4", "TransferError.TooManyMessages"},
	{"xo40-3-cm4", "TransferError.TooManyMessages"},
	{"xo1000-10-m100", "TransferError.TooManyMessages"},
	// The producer blocked on 46 KB envelopes when out stops.
	{"xo100000-1000-cm20", "TransferError.TooManyMessages"},
	{"xo40-3-r10", "TransferError.TooManyRecords"},
	{"xo40-3-cr10", "TransferError.TooManyRecords"},
	{"xo40-3-ct2", "ConnError.Timeout"},
}

func TestTransferOut(t *testing.T) {
	sides := map[string]*tsigSide{"miekg": miekgTsigServer(t, "tcp"), "blood": bloodTsigServer(t, "tcp")}
	type xoCase struct {
		zone, secret string // secret "": unsigned
	}
	var cases []xoCase
	for _, z := range xoZones {
		cases = append(cases, xoCase{z, ""}, xoCase{z, serveTsigSecret})
	}
	// A wrong secret: the server's TsigStatus fails, so it answers
	// unsigned, which miekg's Transfer.In takes and Blood's refuses.
	cases = append(cases, xoCase{"xo40-3-c", connSecret})
	id := uint16(200)
	for _, side := range []string{"miekg", "blood"} {
		addr := sides[side].addr
		zs := cases
		if side == "blood" {
			for _, z := range xoBloodZones {
				zs = append(zs, xoCase{z.zone, ""}, xoCase{z.zone, serveTsigSecret})
			}
		}
		var lines, wants []string
		for _, c := range zs {
			id++
			zone := c.zone + ".example."
			q := new(dns.Msg).SetAxfr(zone)
			q.Id = id
			keys := "-"
			tr := &dns.Transfer{ReadTimeout: 5 * time.Second}
			if c.secret != "" {
				q.SetTsig("key.", dns.HmacSHA256, 300, time.Now().Unix())
				keys = "key.:" + dns.HmacSHA256 + ":" + c.secret
				tr.TsigSecret = map[string]string{"key.": c.secret}
			}
			want := xoWant(zone)
			mq := q.Copy()
			stampNow(mq)
			ch, err := tr.In(mq, addr)
			if err != nil {
				t.Fatal(err)
			}
			var envs []xfrEnv
			for env := range ch {
				e := xfrEnv{}
				for _, rr := range env.RR {
					e.rrs = append(e.rrs, rr.String())
				}
				if env.Error != nil {
					e.err = xfrErr(env.Error)
				}
				envs = append(envs, e)
			}
			if got := xfrJoin(envs); got != want {
				t.Errorf("%s %s secret %q: miekg In:\n got %.300s\nwant %.300s", side, zone, c.secret, got, want)
			}
			if c.secret == connSecret {
				want = "!dns: no signature found"
			}
			wants = append(wants, want)
			b, err := q.Pack()
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, strings.Join([]string{addr, hex.EncodeToString(b), keys, "5000", "0", "0", "0"}, "\t"))
		}
		got := bloodIn(t, lines)
		for i := range wants {
			if got[i] != wants[i] {
				t.Errorf("%s %s secret %q: Blood In:\n got %.300s\nwant %.300s", side, zs[i].zone, zs[i].secret, got[i], wants[i])
			}
		}
	}
	// Frame by frame: the same query, unsigned and signed, answered the
	// same by both servers (TSIG MAC and time aside; the MACs are
	// checked by the transfers above).
	for _, z := range xoZones {
		for _, signed := range []bool{false, true} {
			id++
			zone := z + ".example."
			q := new(dns.Msg).SetAxfr(zone)
			q.Id = id
			q.RecursionDesired = id%2 == 0
			var b []byte
			var err error
			if signed {
				// Fudge 77: both servers sign with the query's.
				q.SetTsig("key.", dns.HmacSHA256, 77, time.Now().Unix())
				b, _, err = dns.TsigGenerate(q, serveTsigSecret, "", false)
			} else {
				b, err = q.Pack()
			}
			if err != nil {
				t.Fatal(err)
			}
			n, per, _ := xoParse(zone)
			count := len(xoEnvelopes(zone, n, per))
			m := xoFrames(t, sides["miekg"].addr, b, count)
			bl := xoFrames(t, sides["blood"].addr, b, count)
			if len(m) != count || len(bl) != count {
				t.Fatalf("%s signed %v: %d miekg and %d Blood frames, want %d", zone, signed, len(m), len(bl), count)
			}
			for i := range m {
				ms, mt := xoStrip(t, m[i])
				bs, bt := xoStrip(t, bl[i])
				if ms != bs || mt != signed || bt != signed {
					t.Errorf("%s signed %v frame %d:\nmiekg %.200s\nblood %.200s", zone, signed, i, ms, bs)
					break
				}
				if !signed && hex.EncodeToString(m[i]) != hex.EncodeToString(bl[i]) {
					t.Errorf("%s frame %d: the octets differ", zone, i)
					break
				}
			}
		}
	}
	// The Blood-only zones fail their handler, unsigned and signed, read
	// by both clients: four times each, as xoBloodZones has it (the
	// server logs each failure, "xo-fail <zone> <why>").
	got := sides["blood"].stop()
	// stop gives the served line, trimmed, then the logs.
	served, logs := got, ""
	if i := strings.Index(got, "xo-fail "); i >= 0 {
		served, logs = got[:i], got[i:]
	}
	fails := map[string]int{}
	for _, l := range strings.Split(strings.TrimSpace(logs), "\n") {
		if l != "" {
			fails[l]++
		}
	}
	// The wrong-secret xo40-3-c transfer: Blood's client refuses the
	// unsigned answer on its first message and closes the connection,
	// so the server's handler may still be writing envelopes and fail
	// ConnError.Closed. Whether it does is a race with the close (seen
	// on Linux, usually not on macOS); allow it, and the one extra
	// handler failure it counts.
	aborted := "xo-fail xo40-3-c.example. ConnError.Closed"
	abortedN := fails[aborted]
	delete(fails, aborted)
	if abortedN > 1 {
		t.Errorf("blood server: %d of %q, want at most 1", abortedN, aborted)
	}
	if want := fmt.Sprintf("served ok %d ", 4*len(xoBloodZones)+abortedN); !strings.HasPrefix(served, want) {
		t.Errorf("blood server: %q, want %q...", served, want)
	}
	for _, z := range xoBloodZones {
		l := "xo-fail " + z.zone + ".example. " + z.why
		if fails[l] != 4 {
			t.Errorf("blood server: %d of %q, want 4", fails[l], l)
		}
		delete(fails, l)
	}
	for l, n := range fails {
		t.Errorf("blood server: %d unexpected %q", n, l)
	}
	sides["miekg"].stop()
}
