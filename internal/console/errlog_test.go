package console

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type lineSink struct {
	mu    sync.Mutex
	lines []string
}

func (s *lineSink) logf(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, fmt.Sprintf(format, args...))
}

func (s *lineSink) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

func (s *lineSink) waitN(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if l := s.snapshot(); len(l) >= n {
			return l
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("want %d lines, have %q", n, s.snapshot())
	return nil
}

func TestTLSErrorLogCoalesces(t *testing.T) {
	sink := &lineSink{}
	const every = 200 * time.Millisecond
	l := NewTLSErrorLog(sink.logf, every)
	for i := 0; i < 5; i++ {
		l.Printf("http: TLS handshake error from 192.168.210.5:%d: remote error: tls: unknown certificate", 50000+i)
	}
	l.Printf("http: TLS handshake error from 192.168.210.6:40000: EOF")
	l.Printf("http: TLS handshake error from [fe80::1%%eth0]:40000: EOF")
	l.Printf("http: superfluous response.WriteHeader call") // other errors pass through
	got := sink.snapshot()
	want := []string{
		"console: TLS handshake error from 192.168.210.5:50000: remote error: tls: unknown certificate (repeats from this address are summarized at most once per " + every.String() + ")",
		"console: TLS handshake error from 192.168.210.6:40000: EOF (repeats from this address are summarized at most once per " + every.String() + ")",
		"console: TLS handshake error from [fe80::1%eth0]:40000: EOF (repeats from this address are summarized at most once per " + every.String() + ")",
		"http: superfluous response.WriteHeader call",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("immediate lines:\n%s", strings.Join(got, "\n"))
	}
	got = sink.waitN(t, 5)
	if got[4] != "console: 4 more TLS handshake error(s) from 192.168.210.5 in the last "+every.String()+" (last: remote error: tls: unknown certificate)" {
		t.Fatalf("summary %q", got[4])
	}
	// Quiet addresses produce no summary; after a quiet interval the
	// next error is logged in full again.
	time.Sleep(3 * every)
	if got := sink.snapshot(); len(got) != 5 {
		t.Fatalf("extra lines: %q", got[5:])
	}
	l.Printf("http: TLS handshake error from 192.168.210.5:50010: EOF")
	if got := sink.snapshot(); len(got) != 6 || !strings.HasPrefix(got[5], "console: TLS handshake error from 192.168.210.5:50010: EOF") {
		t.Fatalf("after quiet interval: %q", got)
	}
	tw := l.Writer().(*tlsErrorWriter)
	time.Sleep(3 * every)
	tw.mu.Lock()
	left := len(tw.srcs)
	tw.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d sources kept after going quiet", left)
	}
}

func TestTLSErrorLogBounded(t *testing.T) {
	sink := &lineSink{}
	l := NewTLSErrorLog(sink.logf, time.Hour)
	for i := 0; i < maxTLSErrSources+50; i++ {
		l.Printf("http: TLS handshake error from 10.%d.%d.%d:1: EOF", i>>16&255, i>>8&255, i&255)
	}
	tw := l.Writer().(*tlsErrorWriter)
	tw.mu.Lock()
	n, over := len(tw.srcs), tw.srcs[tlsErrOverflow]
	tw.mu.Unlock()
	if n != maxTLSErrSources+1 || over == nil || over.n != 49 {
		t.Fatalf("sources %d, overflow %+v", n, over)
	}
	if got := len(sink.snapshot()); got != maxTLSErrSources+1 {
		t.Fatalf("%d lines", got)
	}
}
