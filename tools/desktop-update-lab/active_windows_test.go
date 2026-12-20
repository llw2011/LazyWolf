//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/client"
	"lazywolf/internal/desktop"
	"lazywolf/internal/ota"
)

// Exercise the desktop controller, pinned catalog and both userspace network
// stacks without starting a native window, installing software or changing SCM.
// The callback gets only the original connection's ping function, never a dialer.
func withActiveStream(t *testing.T, f *fixture, exercise func(context.Context, string, func())) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second+time.Duration(f.release.Manifest.Size/(2<<20))*time.Second)
	defer cancel()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cert, pin, err := labCert()
	if err != nil {
		t.Fatal(err)
	}
	var events bytes.Buffer
	f.host, f.log, f.active = ln.Addr().String(), json.NewEncoder(&events), &activeLab{}
	defer f.active.close()
	data := t.TempDir()
	if f.createProfile(data, pin) != nil {
		t.Fatal("could not prepare active profile")
	}
	p, err := client.Load(data, profileName)
	if err != nil || len(p.Endpoints) != 1 || p.RelayURL != "" || len(p.DNS)+len(p.Forwards) != 0 ||
		p.Endpoints[0] != netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), f.active.engine.ListenPort()).String() {
		t.Fatal("unexpected active profile")
	}
	srv := &http.Server{Handler: f, ReadHeaderTimeout: 3 * time.Second}
	defer srv.Close()
	go srv.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	ready := make(chan desktop.Snapshot, 1)
	ctrl, err := desktop.New(data, func(s desktop.Snapshot) {
		if s.State == desktop.StateConnected && len(s.Services) > 0 {
			select {
			case ready <- s:
			default:
			}
		}
	})
	if err != nil {
		t.Fatal("controller unavailable")
	}
	defer ctrl.Close()
	if ctrl.Select(profileName) != nil || ctrl.Connect(ctx) != nil {
		t.Fatal("could not connect to local catalog")
	}
	var s desktop.Snapshot
	select {
	case s = <-ready:
	case <-ctx.Done():
		t.Fatal("no authenticated handshake")
	}
	if len(s.Services) != 1 || s.Services[0].Kind != "tcp" || s.Services[0].Name != "OTA TCP" {
		t.Fatal("unexpected catalog")
	}
	addr, err := netip.ParseAddrPort(s.Services[0].LocalAddress)
	if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 {
		t.Fatal("forward not bound to loopback")
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}}
	conn, err := dialer.DialContext(ctx, "tcp4", addr.String())
	if err != nil {
		t.Fatal("could not open authorized forward")
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	exercise(ctx, data, func() {
		t.Helper()
		if _, err := io.WriteString(conn, "PING"); err != nil {
			t.Fatal(err)
		}
		var b [4]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil || string(b[:]) != "PONG" {
			t.Fatal("forwarded stream interrupted")
		}
	})
	// No arbitrary payloads are reflected or written to the evidence file.
	if _, err := io.WriteString(conn, "TEST"); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 4)); n != 0 || err != io.EOF {
		t.Fatal("invalid request did not close stream")
	}
	f.logMu.Lock()
	defer f.logMu.Unlock()
	log := events.String()
	if strings.Contains(log, f.id) || strings.Contains(log, "TEST") {
		t.Fatal("sensitive or untrusted event data")
	}
	return log
}

func TestDesktopUpdateLabActiveStream(t *testing.T) {
	log := withActiveStream(t, &fixture{}, func(_ context.Context, _ string, ping func()) {
		for n := 0; n < 3; n++ {
			ping()
		}
	})
	if strings.Count(log, `"event":"stream_open"`) != 1 || strings.Count(log, `"event":"stream_ping"`) != 3 ||
		strings.Count(log, `"event":"stream_close"`) != 1 || strings.Count(log, `"stream":1`) != 5 {
		t.Fatal("unexpected stream evidence")
	}
}

func TestDesktopUpdateLabActiveSignedRelease(t *testing.T) {
	f := signedReleaseFixture(t)
	size := f.release.Manifest.Size
	pings := 0
	log := withActiveStream(t, f, func(ctx context.Context, data string, ping func()) {
		probe := func() { ping(); pings++ }
		probe()
		src, err := client.DesktopUpdateSource(data, profileName)
		if err != nil {
			t.Fatal("cannot read enrolled source")
		}
		defer src.Clear()
		got, err := ota.Check(ctx, src, ota.Windows)
		if err != nil || got != f.release {
			t.Fatal("active check failed")
		}
		var last int64 = -1
		file, err := ota.Download(ctx, src, got, t.TempDir(), func(done, total int64) {
			if total != size || done <= last || done > size || (last == -1 && done != 0) {
				t.Fatal("invalid progress during active transfer")
			}
			last = done
			probe()
		})
		if err != nil || last != size || os.Remove(file) != nil {
			t.Fatal("active transfer did not finish cleanly")
		}
		next, err := client.DesktopUpdateSource(data, profileName)
		defer next.Clear()
		if err != nil || next != src {
			t.Fatal("enrollment changed during transfer")
		}
		if release, err := ota.Check(ctx, next, ota.Windows); err != nil || release != got || ota.Newer(release, got.Manifest.Version) {
			t.Fatal("signed recheck failed")
		}
		// The HTTP response may reach the client just before the server
		// records the recheck. Wait for that exact event before probing.
		select {
		case <-f.rechecked:
			probe()
		case <-ctx.Done():
			t.Fatal("no recheck event")
		}
	})
	// Require actual round trips on both sides of the download as well
	// as between server-side byte progress and transfer completion.
	var sequence []string
	var progress int64
	before, during, after, count := false, false, false, 0
	for line := range strings.Lines(log) {
		var e struct {
			Event         string
			Stream, Count int
			Bytes, Total  int64
		}
		if json.Unmarshal([]byte(line), &e) != nil {
			t.Fatal("invalid event")
		}
		if strings.HasPrefix(e.Event, "stream_") {
			if e.Event == "stream_ping" {
				count++
			}
			if e.Stream != 1 || e.Count != count {
				t.Fatal("stream changed or lost a reply")
			}
		}
		switch e.Event {
		case "stream_ping":
			if len(sequence) > 0 {
				switch sequence[len(sequence)-1] {
				case "check":
					before = true
				case "progress":
					during = true
				case "recheck":
					after = true
				}
			}
			continue
		case "progress":
			if e.Bytes <= progress || e.Bytes >= size || e.Total != size {
				t.Fatal("invalid server-side byte progress")
			}
			progress = e.Bytes
			if len(sequence) > 0 && sequence[len(sequence)-1] == "progress" {
				continue
			}
		case "download":
			if e.Bytes != size || e.Total != size {
				t.Fatal("incomplete download event")
			}
		}
		sequence = append(sequence, e.Event)
	}
	if strings.Join(sequence, "/") != "catalog/stream_open/check/progress/download/recheck/stream_close" ||
		count != pings || !before || !during || !after {
		t.Fatal("missing or disordered active transfer evidence")
	}
	t.Logf("Windows %s: %d verified bytes, %d replies on one tunnel stream", f.release.Manifest.Version, size, count)
}
