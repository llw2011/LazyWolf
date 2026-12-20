package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"lazywolf/internal/store"
)

// LiveSchema is the status.json schema written by this version.
// Schema 2 added the endpoint index, backoff and give-up fields; schema 3
// the per-forward proto, dropped and byte counters (UDP forwards); schema
// 4 no_network. A schema 3 file (an older client still running) reads
// fine: it only lacks no_network.
const LiveSchema = 4

// DefaultStatusDelay coalesces status.json writes: the first change arms
// a one-shot timer, later changes before it fires ride along.
const DefaultStatusDelay = time.Second

// LiveStatus is status.json: the non-secret live state of a client run.
// It never holds key material (not even public keys).
type LiveStatus struct {
	Schema       int       `json:"schema"`
	PID          int       `json:"pid"`
	Started      time.Time `json:"started"`
	Updated      time.Time `json:"updated"`
	Endpoint     string    `json:"endpoint"`      // host:port as configured
	EndpointAddr string    `json:"endpoint_addr"` // resolved IPv4:port in use
	// EndpointIndex is 1-based in the profile's endpoint list.
	EndpointIndex int    `json:"endpoint_index"`
	EndpointCount int    `json:"endpoint_count"`
	EndpointError string `json:"endpoint_error,omitempty"` // last resolve or IpcSet failure
	// BackoffStep counts endpoint moves since the last handshake or
	// network change. NextAttempt is when the armed backoff timer moves
	// to the next endpoint (zero = not armed: no failure since);
	// NextBackoff is the wait the next failure arms.
	BackoffStep int       `json:"backoff_step"`
	NextAttempt time.Time `json:"next_attempt,omitzero"`
	NextBackoff string    `json:"next_backoff"`
	// NoNetwork: the last network change left no usable local IPv4
	// address; the backoff is paused and the endpoint kept until one
	// returns (or a handshake succeeds).
	NoNetwork bool   `json:"no_network,omitempty"`
	LocalPort uint16 `json:"local_udp_port"`
	// Connected is set by a handshake response and cleared by a handshake
	// retry or give-up line from wireguard-go.
	Connected bool `json:"connected"`
	// GaveUp: wireguard-go stopped retrying (until traffic, a keepalive or
	// a backoff step); cleared by the next retry or handshake.
	GaveUp           bool            `json:"gave_up"`
	LastHandshake    time.Time       `json:"last_handshake,omitzero"`
	HandshakeRetries int             `json:"handshake_retries"` // since the last handshake
	Forwards         []ForwardStatus `json:"forwards"`
	Launch           []LaunchService `json:"-"` // only for the owning desktop, never CLI status.json
}

// ForwardStatus holds one forward's counters. For UDP, Active and Total
// count sessions (one per local sender address:port).
type ForwardStatus struct {
	Proto  string `json:"proto"` // "tcp" or "udp"
	Listen string `json:"listen"`
	Target string `json:"target"`
	Active int64  `json:"active"` // open now
	Total  uint64 `json:"total"`  // accepted since start
	Failed uint64 `json:"failed"` // could not reach the target
	// UDP only: datagrams dropped (session cap, oversize, write error)
	// and payload bytes relayed each way.
	Dropped   uint64 `json:"dropped,omitempty"`
	BytesUp   uint64 `json:"bytes_up,omitempty"`
	BytesDown uint64 `json:"bytes_down,omitempty"`
}

// statusWriter writes status.json only on change, coalesced by a one-shot
// timer that only changed() arms; nothing re-arms itself.
type statusWriter struct {
	dir     string // "" = no file (tests)
	delay   time.Duration
	build   func() LiveStatus
	observe func(LiveStatus)

	mu     sync.Mutex
	timer  *time.Timer
	closed bool
	paused bool // startup has not finished publishing the listener list
	writes int  // for tests
	last   []byte
}

func (w *statusWriter) changed() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.paused || w.timer != nil {
		return
	}
	w.timer = time.AfterFunc(w.delay, w.flush)
}

func (w *statusWriter) start() {
	w.mu.Lock()
	w.paused = false
	w.mu.Unlock()
	w.changed()
}

func (w *statusWriter) flush() {
	w.mu.Lock()
	w.timer = nil
	if w.closed {
		w.mu.Unlock()
		return
	}
	s, ok := w.writeLocked()
	callback := w.observe
	w.mu.Unlock()
	if ok && callback != nil {
		// Never hold the writer mutex while calling application code; a GUI
		// may stop the tunnel while processing this event.
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		if !closed {
			callback(s)
		}
	}
}

func (w *statusWriter) writeLocked() (LiveStatus, bool) {
	s := w.build()
	s.Updated = time.Now().UTC()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return LiveStatus{}, false
	}
	w.last = b
	w.writes++
	if w.dir != "" {
		_ = store.WriteFileAtomic(w.dir, StatusFile, append(b, '\n'))
	}
	return s, true
}

// close stops the timer and removes status.json (a stopped run has no
// live state; client status then reports "not running").
func (w *statusWriter) close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	if w.dir != "" {
		_ = os.Remove(filepath.Join(w.dir, StatusFile))
	}
}

const maxStatusSize = 1 << 20

// ReadLive reads dir\status.json (strict; unknown fields refused).
func ReadLive(dir string) (*LiveStatus, error) {
	f, err := os.Open(filepath.Join(dir, StatusFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxStatusSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxStatusSize {
		return nil, errors.New("status.json too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var s LiveStatus
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("status.json: %v", err)
	}
	if s.Schema != LiveSchema && s.Schema != 3 {
		return nil, fmt.Errorf("status.json: unsupported schema %d", s.Schema)
	}
	return &s, nil
}

// handshakeStale is how old a handshake may be before status warns: the
// sending side rekeys every 2 minutes and a session is rejected after 3.
const handshakeStale = 3 * time.Minute

// writeLive renders the live part of client status.
func writeLive(w io.Writer, s *LiveStatus, now time.Time) {
	ago := func(t time.Time) string { return now.Sub(t).Truncate(time.Second).String() + " ago" }
	fmt.Fprintf(w, "running since %s (pid %d), status updated %s\n", s.Started.Local().Format("2006-01-02 15:04:05"), s.PID, ago(s.Updated))
	fmt.Fprintf(w, "active endpoint: #%d of %d, %s (%s), local UDP port %d\n", s.EndpointIndex, s.EndpointCount, s.Endpoint, s.EndpointAddr, s.LocalPort)
	if s.EndpointError != "" {
		fmt.Fprintf(w, "  last endpoint switch failed: %s\n", s.EndpointError)
	}
	switch {
	case s.NoNetwork:
		fmt.Fprintln(w, "network: none (no usable local IPv4 address); backoff paused, endpoint kept until an address returns")
	case !s.NextAttempt.IsZero():
		in := s.NextAttempt.Sub(now).Truncate(time.Second)
		fmt.Fprintf(w, "backoff: step %d, next endpoint at %s (in %s) unless a handshake succeeds\n", s.BackoffStep, s.NextAttempt.Local().Format("15:04:05"), max(in, 0))
	case s.BackoffStep > 0:
		fmt.Fprintf(w, "backoff: step %d, idle (the next handshake failure waits %s)\n", s.BackoffStep, s.NextBackoff)
	default:
		fmt.Fprintln(w, "backoff: none")
	}
	// The handshake age is always shown: "connected" is only as fresh as
	// the last handshake (with keepalive 0 an idle tunnel stays quiet).
	hs := func() string {
		return fmt.Sprintf("last handshake %s (%s)", ago(s.LastHandshake), s.LastHandshake.Local().Format("15:04:05"))
	}
	switch {
	case s.GaveUp && s.LastHandshake.IsZero():
		fmt.Fprintln(w, "connection: gave up for now, never connected; retries on the next traffic, keepalive or backoff step")
	case s.GaveUp:
		fmt.Fprintf(w, "connection: gave up for now, %s; retries on the next traffic, keepalive or backoff step\n", hs())
	case s.LastHandshake.IsZero():
		fmt.Fprintf(w, "connection: connecting, no handshake yet (%d retries)\n", s.HandshakeRetries)
	case !s.Connected:
		fmt.Fprintf(w, "connection: handshake failing (%d retries), %s\n", s.HandshakeRetries, hs())
	case now.Sub(s.LastHandshake) > handshakeStale:
		fmt.Fprintf(w, "connection: idle or stale, %s; renewed on the next traffic\n", hs())
	default:
		fmt.Fprintf(w, "connection: connected, %s\n", hs())
	}
	fmt.Fprintln(w, "live forwards:")
	if len(s.Forwards) == 0 {
		fmt.Fprintln(w, "  none")
	}
	for _, f := range s.Forwards {
		if f.Proto == "udp" {
			fmt.Fprintf(w, "  udp %s -> %s  sessions %d, total %d, failed %d, dropped %d, %d B up / %d B down\n",
				f.Listen, f.Target, f.Active, f.Total, f.Failed, f.Dropped, f.BytesUp, f.BytesDown)
			continue
		}
		fmt.Fprintf(w, "  tcp %s -> %s  active %d, total %d, failed %d\n", f.Listen, f.Target, f.Active, f.Total, f.Failed)
	}
}
