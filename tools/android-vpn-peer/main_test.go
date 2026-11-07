package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func echoRequest(payload []byte) []byte {
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[6] = 0x40 // DF is permitted; fragments are not.
	copy(packet[12:16], clientIP[:])
	copy(packet[16:20], serviceIP[:])
	packet[20], packet[24], packet[26], packet[27] = 8, 0x12, 0x34, 0x56
	copy(packet[28:], payload)
	sealChecksums(packet)
	return packet
}

func sealChecksums(packet []byte) {
	packet[10], packet[11], packet[22], packet[23] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(packet[10:12], checksum(packet[:20]))
	binary.BigEndian.PutUint16(packet[22:24], checksum(packet[20:]))
}

func TestEchoReply(t *testing.T) {
	for _, payload := range [][]byte{nil, []byte("odd payload"), bytes.Repeat([]byte{0xa5}, mtu-28)} {
		request := echoRequest(payload)
		original := bytes.Clone(request)
		reply := echoReply(request)
		if len(reply) != len(request) || !bytes.Equal(request, original) {
			t.Fatal("reply length changed or request mutated")
		}
		if reply[20] != 0 || reply[21] != 0 || !bytes.Equal(reply[24:], request[24:]) ||
			!bytes.Equal(reply[12:16], serviceIP[:]) || !bytes.Equal(reply[16:20], clientIP[:]) ||
			checksum(reply[:20]) != 0 || checksum(reply[20:]) != 0 {
			t.Fatal("reply is not a valid echo response with preserved identity and payload")
		}
	}
}

func TestEchoRejectsInvalidOrUnrelatedPackets(t *testing.T) {
	tests := map[string]func([]byte) []byte{
		"short":         func(p []byte) []byte { return p[:27] },
		"truncated":     func(p []byte) []byte { return p[:len(p)-1] },
		"trailing":      func(p []byte) []byte { return append(p, 0) },
		"ipv6":          func(p []byte) []byte { p[0] = 0x65; sealChecksums(p); return p },
		"options":       func(p []byte) []byte { p[0] = 0x46; sealChecksums(p); return p },
		"udp":           func(p []byte) []byte { p[9] = 17; sealChecksums(p); return p },
		"zero ttl":      func(p []byte) []byte { p[8] = 0; sealChecksums(p); return p },
		"more fragment": func(p []byte) []byte { p[6] |= 0x20; sealChecksums(p); return p },
		"fragment":      func(p []byte) []byte { p[7] = 1; sealChecksums(p); return p },
		"reserved flag": func(p []byte) []byte { p[6] |= 0x80; sealChecksums(p); return p },
		"ip checksum":   func(p []byte) []byte { p[10] ^= 1; return p },
		"icmp checksum": func(p []byte) []byte { p[22] ^= 1; return p },
		"other source":  func(p []byte) []byte { p[15]++; sealChecksums(p); return p },
		"other vip":     func(p []byte) []byte { p[19]++; sealChecksums(p); return p },
		"echo response": func(p []byte) []byte { p[20] = 0; sealChecksums(p); return p },
		"icmp code":     func(p []byte) []byte { p[21] = 1; sealChecksums(p); return p },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			if echoReply(mutate(echoRequest([]byte("test")))) != nil {
				t.Fatal("invalid or unrelated packet received a response")
			}
		})
	}
	if echoReply(echoRequest(make([]byte, mtu))) != nil {
		t.Fatal("oversize packet received a response")
	}
}

func TestEchoTUNOffsetsAndClose(t *testing.T) {
	tun := newEchoTUN()
	request := echoRequest([]byte("payload"))
	if _, err := tun.Write([][]byte{append(make([]byte, 16), request...)}, 16); err != nil {
		t.Fatal(err)
	}
	bufs, sizes := [][]byte{make([]byte, mtu+32)}, []int{0}
	if n, err := tun.Read(bufs, sizes, 32); err != nil || n != 1 ||
		!bytes.Equal(bufs[0][32:32+sizes[0]], echoReply(request)) || tun.replies.Load() != 1 {
		t.Fatal("TUN did not preserve offsets and complete echo packets")
	}
	closed := make(chan error, 1)
	go func() { _, err := tun.Read(bufs, sizes, 0); closed <- err }()
	_ = tun.Close()
	_ = tun.Close()
	select {
	case err := <-closed:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatal("close did not unblock Read")
		}
	case <-time.After(time.Second):
		t.Fatal("close left Read blocked")
	}
}

func TestFixtureContractAndExclusiveFile(t *testing.T) {
	server, client, psk := syntheticKeys()
	public, err := server.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	// The opt-in Android system lifecycle runner only accepts this synthetic identity.
	if public.String() != "Xwm3+XpAtQIgaXBktDsnQRsHpKof4FNwsnUZgmmD0w0=" {
		t.Fatal("public fixture identity no longer matches SystemVpnFixtureRunner")
	}
	fixture := clientFixture(12345, public, client, psk)
	priv, err := base64.StdEncoding.Strict().DecodeString(fixture.PrivateKey)
	if err != nil || !bytes.Equal(priv, client[:]) || priv[0]&7 != 0 || priv[31]&0xc0 != 0x40 ||
		fixture.Profile.Endpoints[0] != "127.0.0.1:12345" || fixture.Profile.Address != "10.66.66.20/32" ||
		fixture.Profile.ServerPublicKey != public.String() || fixture.Profile.DeviceName != "Test VPN" {
		t.Fatal("synthetic client fixture does not match the peer")
	}
	path := filepath.Join(t.TempDir(), "fixture.json")
	if err := writeNewConfig(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeNewConfig(path, []byte("second")); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing file was not protected")
	}
	value, _ := os.ReadFile(path)
	if string(value) != "first" {
		t.Fatal("existing file was overwritten")
	}
}

func TestBindEndpointNeverUsesDnsOrOtherInterfaces(t *testing.T) {
	b := &loopbackBind{}
	for _, bad := range []string{"0.0.0.0:1234", "127.0.0.1:0", "[::1]:1234", "example.com:1234", "192.168.1.1:1234"} {
		if _, err := b.ParseEndpoint(bad); err == nil {
			t.Fatal("accepted a non-fixture endpoint")
		}
	}
	if _, err := b.ParseEndpoint("127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
}

func TestFixedListenPortRetainsLoopbackAndFixtureEndpoint(t *testing.T) {
	// Choose a free loopback port, then request that exact port through the peer.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "fixture.json")
	var output bytes.Buffer
	if err := run(ctx, path, port, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), fmt.Sprintf("ready port=%d\n", port)) {
		t.Fatal("peer did not keep the requested port")
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture fixtureDocument
	if err := json.Unmarshal(encoded, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Profile.Endpoints) != 1 || fixture.Profile.Endpoints[0] != fmt.Sprintf("127.0.0.1:%d", port) {
		t.Fatal("fixture did not retain the fixed loopback endpoint")
	}
	// The bind itself must still select only IPv4 loopback, never wildcard/IPv6.
	b := &loopbackBind{}
	if _, actual, err := b.Open(uint16(port)); err != nil || int(actual) != port {
		t.Fatal("fixed port was not released when the bounded peer stopped")
	}
	defer b.Close()
	address := b.socket.LocalAddr().(*net.UDPAddr)
	if !address.IP.Equal(net.IPv4(127, 0, 0, 1)) || address.Port != port {
		t.Fatal("fixed port changed the loopback-only bind")
	}
}

func TestFixedListenPortRejectsOccupiedWithoutFallback(t *testing.T) {
	occupied, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	// Exercise repeated starts while keeping the port occupied: an asynchronous
	// TUN-up event formerly raced the explicit start and retried on port zero.
	dir := t.TempDir()
	for i := 0; i < 64; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		path := filepath.Join(dir, fmt.Sprintf("fixture-%d.json", i))
		var output bytes.Buffer
		if err := run(ctx, path, occupied.LocalAddr().(*net.UDPAddr).Port, &output); err == nil {
			t.Fatalf("attempt %d: occupied fixed port unexpectedly started", i)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || output.Len() != 0 {
			t.Fatalf("attempt %d: failed fixed-port peer published a fixture or output", i)
		}
	}
}

func TestListenPortBounds(t *testing.T) {
	for _, port := range []int{-1, 65536} {
		path := filepath.Join(t.TempDir(), "fixture.json")
		var output bytes.Buffer
		if err := run(context.Background(), path, port, &output); err == nil {
			t.Fatal("invalid listen port accepted")
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || output.Len() != 0 {
			t.Fatal("invalid listen port changed files or published output")
		}
	}
}

func TestDefaultListenPortStillSelectsFreeLoopbackPort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "fixture.json")
	var output bytes.Buffer
	if err := run(ctx, path, 0, &output); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture fixtureDocument
	if err := json.Unmarshal(encoded, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Profile.Endpoints) != 1 {
		t.Fatal("default peer did not publish exactly one endpoint")
	}
	b := &loopbackBind{}
	endpoint, err := b.ParseEndpoint(fixture.Profile.Endpoints[0])
	if err != nil {
		t.Fatal("default peer did not select a nonzero loopback port")
	}
	port := endpoint.(*loopbackEndpoint).address.Port()
	if !strings.Contains(output.String(), fmt.Sprintf("ready port=%d\n", port)) {
		t.Fatal("published fixture and bound port differ")
	}
}
