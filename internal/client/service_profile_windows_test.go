package client

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/secret"
	"lazywolf/internal/tlspin"
)

func TestServiceProfileSnapshot(t *testing.T) {
	data := t.TempDir()
	k := newTestKeys(t)
	p, err := Import(data, DefaultName, []byte(k.confText("", "")))
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := Dir(data, p.Name)
	p.Endpoints = []string{"127.0.0.1:12345"}
	p.RelayURL, p.RelaySPKISHA256 = "127.0.0.1:8443", strings.Repeat("ab", 32)
	if err := Save(data, p); err != nil {
		t.Fatal(err)
	}
	if _, err := SealServiceProfile(data, p.Name, nil); err == nil {
		t.Fatal("silently lost the relay key")
	}
	hello := bytes.Repeat([]byte{0x45}, 32)
	if err := SaveRelaySecret(dir, hello); err != nil {
		t.Fatal(err)
	}
	read := func(file string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before := map[string][]byte{}
	for _, file := range []string{ProfileFile, SecretsFile, RelaySecretFile} {
		before[file] = read(file)
	}
	f := mustForward(t, "12345=10.66.67.2:80")
	for _, invalid := range [][]Forward{
		{f, f}, {mustForward(t, "0.0.0.0:12345=10.66.67.2:80")},
		{mustForward(t, "12345=10.66.66.6:80")},
	} {
		if _, err := SealServiceProfile(data, p.Name, invalid); err == nil {
			t.Fatal("managed profile accepted an invalid forward")
		}
	}
	blob, err := SealServiceProfile(data, p.Name, []Forward{f})
	if err != nil {
		t.Fatal(err)
	}
	for file, original := range before {
		if !bytes.Equal(read(file), original) {
			t.Fatal("sealing modified the user's profile")
		}
	}
	for _, b := range [][]byte{k.priv[:], k.psk[:], hello, []byte(k.privB64), []byte(k.pskB64), []byte(p.RelayURL)} {
		if bytes.Contains(blob, b) {
			t.Fatal("managed snapshot contains unencrypted data")
		}
	}
	m, err := openServiceProfile(blob)
	if err != nil {
		t.Fatal(err)
	}
	if m.keys.PrivateKey != k.priv || m.keys.PresharedKey != k.psk || !bytes.Equal(m.hello[:], hello) ||
		m.Profile.RelayURL != p.RelayURL || len(m.Extra) != 1 || m.Extra[0] != f {
		t.Fatal("service snapshot is incomplete")
	}
	m.zero()
	if !m.keys.PrivateKey.IsZero() || !m.keys.PresharedKey.IsZero() || m.hello != [32]byte{} {
		t.Fatal("secret wipe incomplete")
	}
	bad := bytes.Clone(blob)
	bad[len(bad)-1] ^= 1
	wrong, err := secret.ProtectMachine([]byte("bad"), serviceProfileLabel)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{nil, bad, wrong, blob[:len(blob)/2], before[SecretsFile], make([]byte, maxServiceBlob+1)} {
		if ValidateServiceProfile(invalid) == nil {
			t.Fatal("invalid service blob accepted")
		}
	}
}

func TestServiceProfileBootRecovery(t *testing.T) {
	r := newE2E(t)
	data := t.TempDir()
	p, err := Import(data, DefaultName, r.conf)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	stream := make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case devicecatalog.Path:
			requests.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case devicecatalog.PublicAPIPrefix + devicecatalog.Path:
			if requests.Load() == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(devicecatalog.Reply{
				Format: devicecatalog.Format, Services: []devicecatalog.Service{
					{ID: "svc_0123456789abcdef", Name: "Web", Proto: "tcp", Port: 80, VirtualIP: "10.66.67.2"},
				},
				ConnectPath: "enhanced", DeviceCIDR: "10.66.66.0/24",
			})
		case devicecatalog.PublicAPIPrefix + devicecatalog.StreamPath:
			select {
			case stream <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	p.DeviceID, p.ConsoleOrigin, p.CatalogVersion = "dev_0123456789abcdef", srv.URL, devicecatalog.Version
	p.ConsoleSPKISHA256 = tlspin.Of(srv.Certificate()).String()
	if err := Save(data, p); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	web := mustForward(t, fmt.Sprintf("%d=10.66.67.2:80", port))
	// A saved raw peer address must stay inactive even in enhanced mode.
	peer := mustForward(t, fmt.Sprintf("udp:%d=10.66.66.6:3389", freeUDPPort(t)))
	blob, err := SealServiceProfile(data, p.Name, []Forward{web, peer})
	if err != nil {
		t.Fatal(err)
	}
	if err := Remove(data, p.Name); err != nil {
		t.Fatal(err)
	}
	if err := ValidateServiceProfile(blob); err != nil || requests.Load() != 0 {
		t.Fatalf("offline validation failed or contacted the console: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	logs := new(syncLog)
	status := make(chan LiveStatus, 16)
	done := make(chan error, 1)
	go func() {
		done <- RunServiceProfile(ctx, blob, RunOptions{
			BindAddr: netip.MustParseAddr("127.0.0.1"), DisableInboundBridge: true,
			Logf: logs.logf, StatusDelay: 10 * time.Millisecond,
			OnStatus: func(s LiveStatus) {
				select {
				case status <- s:
				default:
				}
			},
		})
	}()
	waiting, started := false, false
	for !started {
		select {
		case err := <-done:
			t.Fatalf("service stopped before startup: %v", err)
		case <-ctx.Done():
			t.Fatal("service startup timed out")
		case s := <-status:
			if s.LocalPort == 0 && !s.NextAttempt.IsZero() {
				waiting = true
			}
			for _, fw := range s.Forwards {
				if fw.Target != web.Target.String() {
					t.Fatal("saved peer forward started without an app grant")
				}
			}
			started = s.LocalPort != 0 && len(s.Forwards) > 0
		}
	}
	if !waiting || requests.Load() < 2 {
		t.Fatal("service permanently fell back to direct at boot")
	}
	select {
	case <-stream:
	case <-ctx.Done():
		t.Fatal("catalog push was not started at the discovered prefix")
	}
	c, err := net.DialTimeout("tcp4", web.Listen.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "managed"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("managed"))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "managed" {
		t.Fatalf("managed forward failed: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("service did not stop on cancellation")
	}
	r.assertNoSecrets(t, "service logs", logs.text())
}

func TestServiceProfileLiveDeviceRefusal(t *testing.T) {
	data := t.TempDir()
	p, err := Import(data, DefaultName, []byte(newTestKeys(t).confText("", "")))
	if err != nil {
		t.Fatal(err)
	}
	var reads, upgrades atomic.Int32
	var refused atomic.Bool
	bridge := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case devicecatalog.Path:
			reads.Add(1)
			if !refused.Load() {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{}})
				return
			}
		case devicecatalog.StreamPath:
			if upgrades.Add(1) == 1 {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				hash := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
				fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(hash[:]))
				hello := `{"type":"hello","revision":1}`
				_, _ = conn.Write(append([]byte{0x81, byte(len(hello))}, hello...))
				// Revocation closes the original stream only once the managed
				// window bridge is blocking. The next handshake is rejected.
				select {
				case <-bridge:
					refused.Store(true)
				case <-time.After(3 * time.Second):
					t.Error("managed window bridge was not started")
				}
				return
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="lazywolf-device-catalog"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"device_unauthorized"}`)
	}))
	defer srv.Close()
	p.Endpoints = []string{"127.0.0.1:12345"}
	p.DeviceID, p.ConsoleOrigin, p.CatalogVersion = "dev_0123456789abcdef", srv.URL, devicecatalog.Version
	p.ConsoleSPKISHA256 = tlspin.Of(srv.Certificate()).String()
	if err := Save(data, p); err != nil {
		t.Fatal(err)
	}
	blob, err := SealServiceProfile(data, p.Name, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(blob)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	opt := RunOptions{BindAddr: netip.MustParseAddr("127.0.0.1"), DisableInboundBridge: true}
	var notices atomic.Int32
	opt.OnDeviceUnauthorized = func() { notices.Add(1) }
	opt.ManagedWindows = func(run context.Context, _ *Tunnel) {
		close(bridge)
		<-run.Done()
	}
	if err := RunServiceProfile(ctx, blob, opt); !errors.Is(err, devicecatalog.ErrDeviceUnauthorized) || ctx.Err() != nil {
		t.Fatalf("live refusal did not stop the running service: %v", err)
	}
	if notices.Load() != 1 || reads.Load() != 1 || upgrades.Load() != 2 {
		t.Fatalf("unexpected traffic: notices=%d reads=%d upgrades=%d", notices.Load(), reads.Load(), upgrades.Load())
	}
	if err := RunServiceProfile(ctx, blob, opt); !errors.Is(err, devicecatalog.ErrDeviceUnauthorized) {
		t.Fatalf("refused service reconnected: %v", err)
	}
	if err := Run(ctx, data, p.Name, opt); !errors.Is(err, devicecatalog.ErrDeviceUnauthorized) {
		t.Fatalf("refused CLI started direct mode: %v", err)
	}
	if reads.Load() != 3 || upgrades.Load() != 2 || ValidateServiceProfile(blob) != nil {
		t.Fatal("retry lost the profile or started a tunnel despite confirmed refusal")
	}
}

func TestServiceProfileRecheckUsesRunningSnapshot(t *testing.T) {
	data := t.TempDir()
	p, err := Import(data, DefaultName, []byte(newTestKeys(t).confText("", "")))
	if err != nil {
		t.Fatal(err)
	}
	var roots, reads atomic.Int32
	stream := make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case devicecatalog.Path:
			roots.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case devicecatalog.PublicAPIPrefix + devicecatalog.StreamPath:
			// Simulate a proxy which does not forward WebSocket upgrades.
			w.WriteHeader(http.StatusNotFound)
			select {
			case stream <- struct{}{}:
			default:
			}
		case devicecatalog.PublicAPIPrefix + devicecatalog.Path:
			if r.Header.Get(devicecatalog.BrowserHeader) != "1" || r.Header.Get(devicecatalog.PurposeHeader) != "1" {
				t.Error("service lost its catalog capabilities")
			}
			w.Header().Set("Content-Type", "application/json")
			switch reads.Add(1) {
			case 1, 4:
				io.WriteString(w, `{"format":"lazywolf-services/1","services":[]}`)
			case 2:
				io.WriteString(w, `{"format":"lazywolf-services/1","services":[{"id":"svc_0123456789abcdef","name":"test","proto":"tcp","virtual_ip":"10.66.67.2","port":22}]}`)
			case 3:
				w.WriteHeader(http.StatusForbidden)
			case 5:
				w.Header().Set("WWW-Authenticate", `Bearer realm="lazywolf-device-catalog"`)
				w.WriteHeader(http.StatusUnauthorized)
				io.WriteString(w, `{"error":"device_unauthorized"}`)
			default:
				t.Error("unexpected extra read")
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	p.Endpoints = []string{"127.0.0.1:12345"}
	p.DeviceID, p.ConsoleOrigin, p.CatalogVersion = "dev_0123456789abcdef", srv.URL, devicecatalog.Version
	p.ConsoleSPKISHA256 = tlspin.Of(srv.Certificate()).String()
	if err := Save(data, p); err != nil {
		t.Fatal(err)
	}
	blob, err := SealServiceProfile(data, p.Name, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(blob)
	if err := Remove(data, p.Name); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	opt := RunOptions{BindAddr: netip.MustParseAddr("127.0.0.1"), DisableInboundBridge: true}
	opt.ManagedWindows = func(ctx context.Context, _ *Tunnel) { <-ctx.Done() }
	var visible atomic.Int32
	opt.OnStatus = func(s LiveStatus) { visible.Store(int32(len(s.Launch))) }
	opt.ManagedRecheck = func(ctx context.Context, check func() error) {
		select {
		case <-stream:
		case <-ctx.Done():
			return
		}
		if err := check(); err != nil || visible.Load() != 1 {
			t.Errorf("grant not immediately visible: %v", err)
		}
		if err := check(); !errors.Is(err, devicecatalog.ErrAuth) || visible.Load() != 1 || ctx.Err() != nil {
			t.Errorf("gateway refusal changed live grants: %v", err)
		}
		if err := check(); err != nil || visible.Load() != 0 || ctx.Err() != nil {
			t.Errorf("empty grants stopped service or left stale action: %v", err)
		}
		if err := check(); !errors.Is(err, devicecatalog.ErrDeviceUnauthorized) || ctx.Err() == nil {
			t.Errorf("device refusal did not stop this service: %v", err)
		}
	}
	if err := RunServiceProfile(ctx, blob, opt); !errors.Is(err, devicecatalog.ErrDeviceUnauthorized) ||
		ctx.Err() != nil || roots.Load() != 1 || reads.Load() != 5 || ValidateServiceProfile(blob) != nil {
		t.Fatalf("managed recheck returned %v, roots=%d reads=%d", err, roots.Load(), reads.Load())
	}
}

func TestServiceProfileRefusal(t *testing.T) {
	data := t.TempDir()
	p, err := Import(data, DefaultName, []byte(newTestKeys(t).confText("", "")))
	if err != nil {
		t.Fatal(err)
	}
	var code atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if c := code.Load(); c != http.StatusOK {
			w.WriteHeader(int(c))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(devicecatalog.Reply{Format: devicecatalog.Format, Services: []devicecatalog.Service{}})
	}))
	defer srv.Close()
	p.Endpoints = []string{"127.0.0.1:12345"}
	p.DeviceID, p.ConsoleOrigin, p.CatalogVersion = "dev_0123456789abcdef", srv.URL, devicecatalog.Version
	p.ConsoleSPKISHA256 = tlspin.Of(srv.Certificate()).String()
	if err := Save(data, p); err != nil {
		t.Fatal(err)
	}
	peer := mustForward(t, "12345=10.66.66.6:3389")
	blob, err := SealServiceProfile(data, p.Name, []Forward{peer})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	opt := RunOptions{BindAddr: netip.MustParseAddr("127.0.0.1"), DisableInboundBridge: true}
	code.Store(http.StatusForbidden)
	if err := RunServiceProfile(ctx, blob, opt); !errors.Is(err, devicecatalog.ErrAuth) {
		t.Fatalf("authorization failure not propagated: %v", err)
	}
	code.Store(http.StatusOK)
	tun, err := tryServiceTunnel(ctx, blob, opt)
	if err != nil {
		t.Fatal(err)
	}
	fs, apps := tun.desktopStats()
	tun.Close()
	if len(fs)+len(apps) != 0 {
		t.Fatal("offline validation widened live routes")
	}
	code.Store(http.StatusTooManyRequests)
	var notified bool
	opt.OnStatus = func(s LiveStatus) {
		notified = s.LocalPort == 0 && s.NextAttempt.Sub(s.Updated) >= time.Minute
		cancel()
	}
	if err := RunServiceProfile(ctx, blob, opt); err != nil || !notified || !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("retry did not respect cancellation: %v", err)
	}
}
