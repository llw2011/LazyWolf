package client

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/lock"
)

func TestCheckEndpointIPv4Only(t *testing.T) {
	for _, ok := range []string{"192.168.210.188:51888", "home.example.test:51888"} {
		if err := CheckEndpoint(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, v6 := range []string{"[::1]:51888", "[fd00::1]:51888", "[::ffff:192.168.1.1]:51888"} {
		err := CheckEndpoint(v6)
		if !errors.Is(err, ErrIPv6Endpoint) || !strings.Contains(err.Error(), "客户端仅支持 IPv4") {
			t.Errorf("%s: %v", v6, err)
		}
	}
	p, _ := testProfile(t)
	if err := p.AddEndpoint("[::1]:51888", false); err == nil || !strings.Contains(err.Error(), "客户端仅支持 IPv4") {
		t.Fatalf("AddEndpoint IPv6: %v", err)
	}
	k := newTestKeys(t)
	text := strings.Replace(k.confText("", ""), "Endpoint = 192.168.210.188:51888", "Endpoint = [fd00::1]:51888", 1)
	if _, err := ParseConf([]byte(text)); err == nil || !strings.Contains(err.Error(), "客户端仅支持 IPv4") {
		t.Fatalf("ParseConf IPv6 endpoint: %v", err)
	}
	if _, err := ResolveEndpoint(context.Background(), "[::1]:51888", netip.AddrPort{}); !errors.Is(err, ErrIPv6Endpoint) {
		t.Fatalf("ResolveEndpoint IPv6: %v", err)
	}
	ap, err := ResolveEndpoint(context.Background(), "192.168.210.188:51888", netip.AddrPort{})
	if err != nil || ap != netip.MustParseAddrPort("192.168.210.188:51888") {
		t.Fatalf("ResolveEndpoint literal: %v %v", ap, err)
	}
}

func TestRunForwards(t *testing.T) {
	p, _ := testProfile(t)
	if err := p.AddForward(mustForward(t, "17861=10.66.67.2:80")); err != nil {
		t.Fatal(err)
	}
	all, err := p.RunForwards([]Forward{mustForward(t, "127.0.0.2:17861=10.66.67.3:80")}, false)
	if err != nil || len(all) != 2 {
		t.Fatalf("%v %v", all, err)
	}
	for spec, want := range map[string]string{
		"17861=10.66.67.3:80":             "used twice",
		"17862=10.99.0.1:80":              "outside the profile's AllowedIPs",
		"17862=10.66.66.3:80":             "own tunnel address",
		"192.168.1.5:17862=10.66.67.2:80": "loopback",
	} {
		if _, err := p.RunForwards([]Forward{mustForward(t, spec)}, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", spec, err, want)
		}
	}
	old := localAddrs
	defer func() { localAddrs = old }()
	localAddrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.168.1.5")}, nil
	}
	if _, err := p.RunForwards([]Forward{mustForward(t, "192.168.1.5:17862=10.66.67.2:80")}, true); err != nil {
		t.Errorf("-allow-lan: %v", err)
	}
	for spec, want := range map[string]string{
		"0.0.0.0:17862=10.66.67.2:80":         "not 0.0.0.0",
		"[::]:17862=10.66.67.2:80":            "IPv4",
		"255.255.255.255:17862=10.66.67.2:80": "unicast",
		"224.0.0.1:17862=10.66.67.2:80":       "unicast",
		"192.168.1.6:17862=10.66.67.2:80":     "not an address of this PC",
	} {
		if _, err := p.RunForwards([]Forward{mustForward(t, spec)}, true); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("-allow-lan %s: %v (want %q)", spec, err, want)
		}
	}
	localAddrs = old
	if real, err := localAddrs(); err != nil || len(real) == 0 {
		t.Errorf("localAddrs: %v %v", real, err)
	}
	if _, err := p.RunForwards([]Forward{mustForward(t, "192.168.1.5:17862=10.99.0.1:80")}, true); err == nil {
		t.Error("-allow-lan must not lift the AllowedIPs check")
	}
}

func mustForward(t *testing.T, spec string) Forward {
	t.Helper()
	f, err := ParseForward(spec)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestStatusWriterCoalesces(t *testing.T) {
	dir := t.TempDir()
	var builds atomic.Int32
	w := &statusWriter{dir: dir, delay: 50 * time.Millisecond, build: func() LiveStatus {
		builds.Add(1)
		return LiveStatus{Schema: LiveSchema, Endpoint: "192.168.210.188:51888", Forwards: []ForwardStatus{{Listen: "127.0.0.1:1", Target: "10.66.67.2:80", Active: 2, Total: 5}}}
	}}
	for range 100 {
		w.changed()
	}
	time.Sleep(300 * time.Millisecond)
	if n := builds.Load(); n != 1 {
		t.Fatalf("100 changes gave %d writes, want 1", n)
	}
	time.Sleep(200 * time.Millisecond)
	if n := builds.Load(); n != 1 {
		t.Fatalf("timer re-armed itself: %d writes", n)
	}
	s, err := ReadLive(dir)
	if err != nil || s.Forwards[0].Active != 2 || s.Updated.IsZero() {
		t.Fatalf("%+v %v", s, err)
	}
	w.changed()
	w.close()
	time.Sleep(150 * time.Millisecond)
	if n := builds.Load(); n != 1 {
		t.Fatalf("write after close: %d", n)
	}
	if _, err := os.Stat(filepath.Join(dir, StatusFile)); !os.IsNotExist(err) {
		t.Fatalf("status.json left after close: %v", err)
	}
}

func TestWriteLiveNoKeys(t *testing.T) {
	now := time.Now()
	var b strings.Builder
	writeLive(&b, &LiveStatus{Schema: LiveSchema, PID: 7, Started: now, Updated: now, Endpoint: "wolf:1", EndpointAddr: "1.2.3.4:1",
		EndpointIndex: 2, EndpointCount: 3, Connected: true, LastHandshake: now.Add(-5 * time.Second),
		Forwards: []ForwardStatus{{Listen: "127.0.0.1:17861", Target: "10.66.67.2:80", Active: 1, Total: 3, Failed: 1}}}, now)
	for _, want := range []string{"active endpoint: #2 of 3, wolf:1 (1.2.3.4:1)", "backoff: none", "connected, last handshake 5s ago (", "127.0.0.1:17861 -> 10.66.67.2:80  active 1, total 3, failed 1"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("missing %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	writeLive(&b, &LiveStatus{Schema: LiveSchema, Started: now, Updated: now, Connected: true, LastHandshake: now.Add(-10 * time.Minute)}, now)
	if !strings.Contains(b.String(), "idle or stale, last handshake 10m0s ago") {
		t.Fatalf("stale handshake not shown:\n%s", b.String())
	}
	b.Reset()
	writeLive(&b, &LiveStatus{Schema: LiveSchema, Started: now, Updated: now, GaveUp: true, BackoffStep: 2,
		NextAttempt: now.Add(60 * time.Second), EndpointError: "lookup x: no such host"}, now)
	for _, want := range []string{"gave up for now, never connected; retries on the next traffic, keepalive or backoff step",
		"backoff: step 2, next endpoint at ", "(in 1m0s)", "last endpoint switch failed: lookup x: no such host"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("missing %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	writeLive(&b, &LiveStatus{Schema: LiveSchema, Started: now, Updated: now, NoNetwork: true, LastHandshake: now.Add(-time.Minute)}, now)
	if s := b.String(); !strings.Contains(s, "network: none (no usable local IPv4 address); backoff paused, endpoint kept until an address returns") || strings.Contains(s, "backoff: ") {
		t.Fatalf("no-network not shown:\n%s", s)
	}
}

func TestRemoveTakesLock(t *testing.T) {
	data := t.TempDir()
	p, _ := testProfile(t)
	dir, _ := Dir(data, p.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Save(data, p); err != nil {
		t.Fatal(err)
	}
	l, err := lock.Acquire(filepath.Join(dir, LockFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := Remove(data, p.Name); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("remove while locked: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ProfileFile)); err != nil {
		t.Fatalf("profile touched while locked: %v", err)
	}
	l.Release()
	if err := Remove(data, p.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Root(data)); !os.IsNotExist(err) {
		t.Fatalf("left behind: %v", err)
	}
}
