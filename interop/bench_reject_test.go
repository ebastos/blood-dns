package interop

// miekg v1.1.57 on the rejection inputs of bench/reject.blood, for
// comparison with `blood bench bench`: `make bench` runs both. The inputs
// are read from the Blood source, so the two cannot drift.
// TestBenchRejectInputs, run by make check, checks the same fixtures are
// rejected under miekg too. All inputs are local; nothing uses the network.

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

type rejectInputs struct {
	truncatedRR     []byte
	invalidPointer  []byte
	overlongName    []byte
	malformedZone   string
	invalidDER      []byte
	tsigMessage     []byte
	tsigWrongSecret string
}

func loadRejectInputs(tb testing.TB) rejectInputs {
	tb.Helper()
	src, err := os.ReadFile("../bench/reject.blood")
	if err != nil {
		tb.Fatal(err)
	}
	s := string(src)
	plain := func(name string) string {
		m := regexp.MustCompile(`(?m)^pub const ` + name + `: str = \"([^\"\\\\$]*)\"$`).FindStringSubmatch(s)
		if m == nil {
			tb.Fatalf("no plain str const %s in bench/reject.blood", name)
		}
		return m[1]
	}
	text := func(name string) string {
		m := regexp.MustCompile(`(?s)pub const ` + name + `: str = r#\"(.*?)\"#`).FindStringSubmatch(s)
		if m == nil {
			tb.Fatalf("no raw str const %s in bench/reject.blood", name)
		}
		return m[1]
	}
	decode := func(name string) []byte {
		b, err := hex.DecodeString(plain(name))
		if err != nil {
			tb.Fatalf("%s: %v", name, err)
		}
		return b
	}
	var in rejectInputs
	in.truncatedRR = decode("TRUNCATED_RR_HEX")
	in.invalidPointer = decode("INVALID_POINTER_HEX")
	in.overlongName = decode("OVERLONG_NAME_HEX")
	in.malformedZone = text("MALFORMED_ZONE")
	in.invalidDER = decode("INVALID_DER_HEX")
	in.tsigMessage = decode("TSIG_MESSAGE_HEX")
	in.tsigWrongSecret = plain("TSIG_WRONG_SECRET")
	return in
}

func TestBenchRejectInputs(t *testing.T) {
	in := loadRejectInputs(t)
	for _, c := range []struct {
		name string
		wire []byte
	}{
		{"truncated RR", in.truncatedRR},
		{"invalid compression pointer", in.invalidPointer},
		{"overlong name", in.overlongName},
	} {
		m := new(dns.Msg)
		if err := m.Unpack(c.wire); err == nil {
			t.Errorf("%s: miekg accepted wire %x", c.name, c.wire)
		}
	}
	zp := dns.NewZoneParser(strings.NewReader(in.malformedZone), "", "")
	if _, ok := zp.Next(); ok {
		t.Fatal("malformed zone: miekg parsed a record")
	}
	if err := zp.Err(); err == nil {
		t.Fatal("malformed zone: miekg returned no error")
	}
	if _, err := x509.ParseCertificate(in.invalidDER); err == nil {
		t.Fatalf("invalid DER: x509.ParseCertificate accepted %x", in.invalidDER)
	}
	if err := dns.TsigVerify(in.tsigMessage, in.tsigWrongSecret, "", false); !errors.Is(err, dns.ErrSig) {
		t.Fatalf("incorrect TSIG: TsigVerify got %v, want %v", err, dns.ErrSig)
	}
}

func benchRejectUnpack(b *testing.B, wire []byte) {
	b.Helper()
	var rejected uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m := new(dns.Msg)
		if err := m.Unpack(wire); err != nil {
			rejected++
		} else {
			b.Fatal("Unpack accepted invalid wire")
		}
	}
	if rejected != uint64(b.N) {
		b.Fatalf("rejected %d of %d inputs", rejected, b.N)
	}
}

func BenchmarkRejectTruncatedRR(b *testing.B) {
	in := loadRejectInputs(b)
	benchRejectUnpack(b, in.truncatedRR)
}

func BenchmarkRejectInvalidPointer(b *testing.B) {
	in := loadRejectInputs(b)
	benchRejectUnpack(b, in.invalidPointer)
}

func BenchmarkRejectOverlongName(b *testing.B) {
	in := loadRejectInputs(b)
	benchRejectUnpack(b, in.overlongName)
}

func BenchmarkRejectMalformedZone(b *testing.B) {
	in := loadRejectInputs(b)
	var rejected uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		zp := dns.NewZoneParser(strings.NewReader(in.malformedZone), "", "")
		if _, ok := zp.Next(); ok {
			b.Fatal("zone parser accepted malformed record")
		}
		if err := zp.Err(); err != nil {
			rejected++
		} else {
			b.Fatal("zone parser returned no error")
		}
	}
	if rejected != uint64(b.N) {
		b.Fatalf("rejected %d of %d inputs", rejected, b.N)
	}
}

func BenchmarkRejectInvalidDER(b *testing.B) {
	in := loadRejectInputs(b)
	var rejected uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := x509.ParseCertificate(in.invalidDER); err != nil {
			rejected++
		} else {
			b.Fatal("x509.ParseCertificate accepted invalid DER")
		}
	}
	if rejected != uint64(b.N) {
		b.Fatalf("rejected %d of %d inputs", rejected, b.N)
	}
}

func BenchmarkRejectIncorrectTSIG(b *testing.B) {
	in := loadRejectInputs(b)
	// miekg's TsigVerify decrements the Arcount and rewrites the ID in
	// its input buffer, so restore the fixture in a reusable buffer before
	// each call.
	buf := make([]byte, len(in.tsigMessage))
	var rejected uint64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(buf, in.tsigMessage)
		if err := dns.TsigVerify(buf, in.tsigWrongSecret, "", false); errors.Is(err, dns.ErrSig) {
			rejected++
		} else {
			b.Fatalf("TsigVerify got %v, want %v", err, dns.ErrSig)
		}
	}
	if rejected != uint64(b.N) {
		b.Fatalf("rejected %d of %d inputs", rejected, b.N)
	}
}
