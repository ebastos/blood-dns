package interop

import (
	"net"
	"syscall"
	"testing"
	"time"
)

// hangPort is a 127.0.0.1 TCP port whose connects hang: its listener's
// accept queue (backlog 0) is filled by connections held until t ends
// and never accepted (macOS takes 128 at least), so the system drops
// further SYNs rather than answer them.
func hangPort(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	addr := (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sa.(*syscall.SockaddrInet4).Port}).String()
	// Two timeouts in a row: one alone could be a slow handshake while
	// the queue still has room.
	timeouts := 0
	for range 4096 {
		c, err := net.DialTimeout("tcp4", addr, 200*time.Millisecond)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if timeouts++; timeouts == 2 {
					return addr
				}
				continue
			}
			t.Fatal(err)
		}
		timeouts = 0
		t.Cleanup(func() { c.Close() })
	}
	t.Fatal("the accept queue did not fill")
	return ""
}
