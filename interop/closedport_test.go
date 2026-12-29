package interop

import (
	"net"
	"testing"
)

// closedPort is a 127.0.0.1 port that refuses UDP and TCP, held until t
// ends, so that the system cannot hand it out as another socket's
// ephemeral port (a client dialing it could then reach itself). Each
// socket on it is connected elsewhere, so nothing takes the client's
// datagram or SYN: UDP gets ICMP port unreachable and TCP gets RST. (A
// bound TCP socket that does not listen will not do: macOS drops the
// SYN.) The TCP socket is connected to a listener here that never reads.
func closedPort(t *testing.T) string {
	t.Helper()
	sink, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				c.Close()
			}
		}()
		for {
			c, err := sink.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	for range 100 {
		u, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
		if err != nil {
			t.Fatal(err)
		}
		addr := u.LocalAddr().(*net.UDPAddr)
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: addr.IP, Port: addr.Port}}
		tcp, err := d.Dial("tcp4", sink.Addr().String())
		if err != nil {
			u.Close()
			continue
		}
		t.Cleanup(func() {
			tcp.Close()
			u.Close()
		})
		return addr.String()
	}
	t.Fatal("no port free for both UDP and TCP")
	return ""
}
