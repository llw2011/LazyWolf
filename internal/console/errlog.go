package console

import (
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// tlsErrPrefix starts the line net/http logs for every failed TLS
// handshake. Browsers that do not (yet) trust the self-signed console
// certificate abort the handshake on each attempt and each preconnect, so
// these lines can flood the log while carrying no news after the first.
const tlsErrPrefix = "http: TLS handshake error from "

// maxTLSErrSources bounds the per-address state; addresses beyond it share
// one aggregate entry.
const maxTLSErrSources = 1024

const tlsErrOverflow = "other addresses"

// NewTLSErrorLog returns a logger for http.Server.ErrorLog that passes
// every line to logf except TLS handshake errors, which it coalesces per
// remote IP: the first one is logged as is, later ones within every are
// counted and reported in one summary line when the interval ends. An
// address that stays quiet for a whole interval is forgotten, so its next
// error is logged in full again. No timer runs while no errors arrive.
func NewTLSErrorLog(logf func(string, ...any), every time.Duration) *log.Logger {
	if every <= 0 {
		every = time.Minute
	}
	return log.New(&tlsErrorWriter{logf: logf, every: every, srcs: map[string]*tlsErrSource{}}, "", 0)
}

type tlsErrSource struct {
	n    int    // suppressed since the last line for this address
	last string // reason of the most recent suppressed error
}

type tlsErrorWriter struct {
	logf  func(string, ...any)
	every time.Duration
	mu    sync.Mutex
	srcs  map[string]*tlsErrSource
}

func (w *tlsErrorWriter) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\r\n")
	rest, ok := strings.CutPrefix(line, tlsErrPrefix)
	if !ok {
		w.logf("%s", line)
		return len(p), nil
	}
	addr, reason, _ := strings.Cut(rest, ": ")
	ip := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		ip = h
	}
	w.mu.Lock()
	src := w.srcs[ip]
	if src == nil && len(w.srcs) >= maxTLSErrSources {
		ip = tlsErrOverflow
		src = w.srcs[ip]
	}
	if src != nil {
		src.n++
		src.last = reason
		w.mu.Unlock()
		return len(p), nil
	}
	w.srcs[ip] = &tlsErrSource{}
	w.arm(ip)
	w.mu.Unlock()
	w.logf("console: TLS handshake error from %s: %s (repeats from this address are summarized at most once per %s)", addr, reason, fmtEvery(w.every))
	return len(p), nil
}

// arm schedules the end of ip's current interval (one-shot; w.mu held).
func (w *tlsErrorWriter) arm(ip string) {
	time.AfterFunc(w.every, func() { w.flush(ip) })
}

func (w *tlsErrorWriter) flush(ip string) {
	w.mu.Lock()
	src := w.srcs[ip]
	if src == nil {
		w.mu.Unlock()
		return
	}
	if src.n == 0 {
		delete(w.srcs, ip)
		w.mu.Unlock()
		return
	}
	n, last := src.n, src.last
	src.n, src.last = 0, ""
	w.arm(ip)
	w.mu.Unlock()
	w.logf("console: %d more TLS handshake error(s) from %s in the last %s (last: %s)", n, ip, fmtEvery(w.every), last)
}

func fmtEvery(d time.Duration) string {
	if d == time.Minute {
		return "minute"
	}
	return d.String()
}
