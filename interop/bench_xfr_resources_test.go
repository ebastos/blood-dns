package interop

// Isolated whole-process resource metrics for the XFR client baseline.
//
// For each workload the Blood oracle and a special helper mode of this test
// binary each run as a separate child process: one untimed warmup followed
// by the same 11 timed transfers. CPU time is the child's
// ProcessState.UserTime()+SystemTime(); peak RSS is the child's rusage
// Maxrss (bytes on macOS, KiB on Linux and other Unix). Both values cover
// the whole client process, including process startup and setup, not a
// per-call measurement; the parent test and its servers are excluded.

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const xfrClientGoMarker = "XFRCLIENT"

type xfrClientUsage struct {
	cpu      time.Duration
	rssBytes uint64
}

func xfrClientValidateLoopback(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("address %q is not a literal loopback IP", addr)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return fmt.Errorf("address %q has invalid port", addr)
	}
	return nil
}

// xfrClientMaxRSSBytes reads Maxrss through reflection because
// syscall.Rusage has no Maxrss field on Windows. Darwin reports bytes;
// Linux and the other Unix rusage implementations report KiB.
func xfrClientMaxRSSBytes(ps *os.ProcessState) (uint64, error) {
	usage := ps.SysUsage()
	rv := reflect.ValueOf(usage)
	for rv.Kind() == reflect.Ptr {
		if rv.IsNil() {
			return 0, fmt.Errorf("process usage is nil")
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return 0, fmt.Errorf("process usage %T is not a struct", usage)
	}
	f := rv.FieldByName("Maxrss")
	if !f.IsValid() {
		return 0, fmt.Errorf("process usage %T has no Maxrss", usage)
	}
	var n int64
	switch f.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n = f.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n = int64(f.Uint())
	default:
		return 0, fmt.Errorf("Maxrss has type %s", f.Type())
	}
	if n <= 0 {
		return 0, fmt.Errorf("Maxrss = %d", n)
	}
	if runtime.GOOS == "darwin" {
		return uint64(n), nil
	}
	return uint64(n) * 1024, nil
}

func xfrClientProcessUsage(ps *os.ProcessState) (xfrClientUsage, error) {
	if ps == nil {
		return xfrClientUsage{}, fmt.Errorf("process state is nil")
	}
	rss, err := xfrClientMaxRSSBytes(ps)
	if err != nil {
		return xfrClientUsage{}, err
	}
	return xfrClientUsage{cpu: ps.UserTime() + ps.SystemTime(), rssBytes: rss}, nil
}

func xfrClientReportResources(w *xfrClientWorkload, blood, goUsage xfrClientUsage) {
	bloodCPU := float64(blood.cpu) / float64(time.Millisecond)
	goCPU := float64(goUsage.cpu) / float64(time.Millisecond)
	bloodRSS := float64(blood.rssBytes) / 1048576
	goRSS := float64(goUsage.rssBytes) / 1048576
	fmt.Printf("BASELINE\txfr\t%s\t%s\t%.3f\t%.3f\n", w.slug+"_whole_process_cpu_ms", "ms", bloodCPU, goCPU)
	fmt.Printf("BASELINE\txfr\t%s\t%s\t%.3f\t%.3f\n", w.slug+"_whole_process_peak_rss_mib", "MiB", bloodRSS, goRSS)
}

func xfrClientParseGoSample(t *testing.T, w *xfrClientWorkload, line string) xfrClientSample {
	t.Helper()
	fields := strings.Split(strings.TrimPrefix(line, xfrClientGoMarker+"\t"), "\t")
	if len(fields) != 4 {
		t.Fatalf("go child %s: unexpected result line %q", w.slug, line)
	}
	var vals [4]int64
	for i, field := range fields {
		v, err := strconv.ParseInt(field, 10, 64)
		if err != nil {
			t.Fatalf("go child %s field %d %q: %v", w.slug, i, field, err)
		}
		vals[i] = v
	}
	return xfrClientSample{
		records:   int(vals[0]),
		messages:  int(vals[1]),
		firstNs:   vals[2],
		elapsedNs: vals[3],
	}
}

func xfrClientGoChildSamples(t *testing.T, w *xfrClientWorkload, addr string) ([]xfrClientSample, xfrClientUsage) {
	t.Helper()
	if err := xfrClientValidateLoopback(addr); err != nil {
		t.Fatalf("go child %s: %v", w.slug, err)
	}
	q := w.query.Copy()
	stampNow(q)
	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("go child %s pack query: %v", w.slug, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBaselineXfrGoHelper$")
	cmd.Env = append(os.Environ(),
		"XFR_CLIENT_HELPER=1",
		"XFR_CLIENT_TRANSPORT="+w.transport,
		"XFR_CLIENT_ADDR="+addr,
		"XFR_CLIENT_QUERY="+hex.EncodeToString(wire),
		"XFR_CLIENT_REPEATS="+strconv.Itoa(w.repeats),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go child %s: %v: %s", w.slug, err, out)
	}
	usage, err := xfrClientProcessUsage(cmd.ProcessState)
	if err != nil {
		t.Fatalf("go child %s usage: %v", w.slug, err)
	}
	var samples []xfrClientSample
	for _, line := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		if !strings.HasPrefix(line, xfrClientGoMarker+"\t") {
			continue
		}
		s := xfrClientParseGoSample(t, w, line)
		if err := xfrClientValidate(s, w); err != nil {
			t.Fatalf("go child %s run %d: %v", w.slug, len(samples), err)
		}
		samples = append(samples, s)
	}
	if len(samples) != w.repeats {
		t.Fatalf("go child %s: got %d results, want %d: %s", w.slug, len(samples), w.repeats, out)
	}
	return samples, usage
}

// TestBaselineXfrGoHelper is the special helper mode of this test binary;
// normal test runs skip it. It dials only the validated loopback address
// with the existing GoOnce client, running one warmup and the requested
// repeats without starting a server or creating fixtures.
func TestBaselineXfrGoHelper(t *testing.T) {
	if os.Getenv("XFR_CLIENT_HELPER") != "1" {
		t.Skip("XFR client helper mode only")
	}
	transport := os.Getenv("XFR_CLIENT_TRANSPORT")
	if transport != "tcp" && transport != "tls" {
		t.Fatalf("helper transport %q", transport)
	}
	addr := os.Getenv("XFR_CLIENT_ADDR")
	if err := xfrClientValidateLoopback(addr); err != nil {
		t.Fatalf("helper address: %v", err)
	}
	wire, err := hex.DecodeString(os.Getenv("XFR_CLIENT_QUERY"))
	if err != nil {
		t.Fatalf("helper query: %v", err)
	}
	q := new(dns.Msg)
	if err := q.Unpack(wire); err != nil {
		t.Fatalf("helper query unpack: %v", err)
	}
	repeatsText := os.Getenv("XFR_CLIENT_REPEATS")
	repeats, err := strconv.Atoi(repeatsText)
	if err != nil || repeats <= 0 {
		t.Fatalf("helper repeats %q invalid", repeatsText)
	}
	var roots *x509.CertPool
	if transport == "tls" {
		roots = xfrDotRoots()
	}
	w := &xfrClientWorkload{transport: transport, query: q, repeats: repeats}
	for i := 0; i < xfrClientWarmup+repeats; i++ {
		s, err := xfrClientGoOnce(w, addr, roots)
		if err != nil {
			t.Fatalf("helper run %d: %v", i, err)
		}
		if s.records <= 0 || s.messages <= 0 || s.firstNs <= 0 || s.elapsedNs <= 0 || s.firstNs > s.elapsedNs {
			t.Fatalf("helper run %d: invalid sample %+v", i, s)
		}
		if i >= xfrClientWarmup {
			fmt.Printf("%s\t%d\t%d\t%d\t%d\n", xfrClientGoMarker, s.records, s.messages, s.firstNs, s.elapsedNs)
		}
	}
}
