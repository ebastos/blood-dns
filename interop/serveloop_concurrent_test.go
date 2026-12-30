package interop

import (
	"crypto/sha256"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A query for respondScript's script, packed.
func loopQuery(script string, id uint16) []byte {
	q := new(dns.Msg).SetQuestion("o"+script+".respond.example.", dns.TypeA)
	q.Id = id
	wire, err := q.Pack()
	if err != nil {
		panic(err)
	}
	return wire
}

// A reply as a short line: its length and digest.
func loopDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%d:%x", len(b), sum[:6])
}

// A miekg client of its own for each of `clients`, all at once, each
// sending `queries` scripted queries in turn and reading their replies.
// Each client's transcript, in client order.
func loopClients(t *testing.T, s *loopSide, network string, clients, queries int) []string {
	ops := "mzw"
	if network == "tcp" {
		ops += "B"
	}
	out := make([]string, clients)
	var wg sync.WaitGroup
	for k := 0; k < clients; k++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			r := rand.New(rand.NewSource(int64(100 + k)))
			c := &loopClient{t: t, s: s, net: network}
			nc, err := net.Dial(network, s.addr)
			if err != nil {
				out[k] = "dial " + err.Error()
				return
			}
			c.co = &dns.Conn{Conn: nc}
			defer c.co.Close()
			var log []string
			for i := 0; i < queries; i++ {
				script := ""
				for n := 1 + r.Intn(3); n > 0; n-- {
					script += string(ops[r.Intn(len(ops))])
				}
				if _, err := c.co.Write(loopQuery(script, uint16(k*1000+i))); err != nil {
					log = append(log, "write "+err.Error())
					break
				}
				for range script {
					reply, err := c.recv()
					if err != nil {
						log = append(log, fmt.Sprintf("%d %s %v", i, script, err))
						break
					}
					log = append(log, fmt.Sprintf("%d %s %s", i, script, loopDigest(reply)))
				}
			}
			out[k] = fmt.Sprintf("client %d: %s", k, strings.Join(log, " "))
		}(k)
	}
	wg.Wait()
	return out
}

// A slow query (s: 200 ms) on one client, then a quick one on another:
// the order the replies come in.
func loopOrder(t *testing.T, s *loopSide, network string) string {
	got := make(chan string, 2)
	ask := func(name, script string, id uint16) {
		nc, err := net.Dial(network, s.addr)
		if err != nil {
			got <- "dial " + err.Error()
			return
		}
		c := &loopClient{t: t, s: s, net: network, co: &dns.Conn{Conn: nc}}
		defer c.co.Close()
		if _, err := c.co.Write(loopQuery(script, id)); err != nil {
			got <- "write " + err.Error()
			return
		}
		reply, err := c.recv()
		if err != nil {
			got <- name + " " + err.Error()
			return
		}
		got <- name + " " + loopDigest(reply)
	}
	go ask("slow", "sm", 1)
	time.Sleep(50 * time.Millisecond)
	go ask("quick", "m", 2)
	return "order " + <-got + ", " + <-got
}

// One TCP answer of 62 frames of 65535 octets, over Blood's max_queued,
// then a query on the same connection.
func loopStream(t *testing.T, s *loopSide) string {
	c := &loopClient{t: t, s: s, net: "tcp"}
	c.dial()
	defer c.co.Close()
	c.send(loopQuery(strings.Repeat("B", 62), 3))
	frames := 0
	all := sha256.New()
	for frames < 62 {
		reply, err := c.recv()
		if err != nil {
			return fmt.Sprintf("stream %d frames, then %v", frames, err)
		}
		all.Write(reply)
		frames++
	}
	c.send(loopQuery("m", 4))
	reply, err := c.recv()
	if err != nil {
		return fmt.Sprintf("stream %d frames %x, then %v", frames, all.Sum(nil)[:6], err)
	}
	return fmt.Sprintf("stream %d frames %x, then %s", frames, all.Sum(nil)[:6], loopDigest(reply))
}

func loopConcurrent(t *testing.T, s *loopSide, network string) []string {
	const clients, queries = 8, 15
	total := clients*queries + 2
	if network == "tcp" {
		total += 2
	}
	// The handler lines, in whatever order the handlers ran.
	var lines []string
	read := make(chan struct{})
	go func() {
		defer close(read)
		for len(lines) < total {
			l, err := s.line()
			if err != nil {
				lines = append(lines, "line "+err.Error())
				return
			}
			if len(l) > 80 {
				l = l[:40] + "..." + loopDigest([]byte(l))
			}
			lines = append(lines, l)
		}
	}()
	out := loopClients(t, s, network, clients, queries)
	out = append(out, loopOrder(t, s, network))
	if network == "tcp" {
		out = append(out, loopStream(t, s))
	}
	select {
	case <-read:
	case <-time.After(20 * time.Second):
		t.Fatalf("%d of %d handler lines: %q", len(lines), total, out[len(out)-2:])
	}
	sort.Strings(lines)
	out = append(out, "lines "+strings.Join(lines, " | "))
	out = append(out, s.shutdown(0))
	return out
}

// Blood's worker pool against miekg's goroutine per request: 8 miekg
// clients at once get the same replies byte for byte over UDP and TCP;
// a slow handler holds up no other client's answer on either; and over
// TCP a 4 MB answer streams in full past Blood's max_queued (200000:
// 7d's queue failed QueueFull at the fourth frame), the connection
// going on after it.
func TestServerLoopConcurrent(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			cfg := loopConfig{network: network, maxQueued: 200000}
			want := loopConcurrent(t, miekgLoop(t, cfg), network)
			got := loopConcurrent(t, bloodLoop(t, cfg), network)
			if len(got) != len(want) {
				t.Fatalf("Blood %q\nmiekg %q", got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("event %d:\nBlood %q\nmiekg %q", i, got[i], want[i])
				}
			}
			if !strings.HasPrefix(want[8], "order quick ") {
				t.Errorf("miekg %q", want[8])
			}
			t.Logf("%s", want[8])
			if network == "tcp" {
				t.Logf("%s", want[9])
			}
		})
	}
}
