// android-vpn-peer is a bounded, loopback-only manual Android VPN test peer.
// ALL KEYS ARE PUBLIC, DETERMINISTIC FIXTURES. Never use it as a real VPN server.
// It changes no host interfaces, routes, firewall rules, or existing services.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"lazywolf/internal/keys"
)

const mtu = 1420

var (
	loopback  = netip.MustParseAddr("127.0.0.1")
	clientIP  = [4]byte{10, 66, 66, 20}
	serviceIP = [4]byte{10, 66, 67, 1}
)

func main() {
	config := flag.String("config", "", "new file for the public synthetic client fixture")
	duration := flag.Duration("max-duration", 180*time.Second, "stop automatically after this duration (maximum 10m)")
	listenPort := flag.Int("listen-port", 0, "127.0.0.1 UDP port (0 selects a random free port)")
	flag.Parse()
	if *config == "" || flag.NArg() != 0 || *duration <= 0 || *duration > 10*time.Minute {
		fmt.Fprintln(os.Stderr, "config is required; max-duration must be in (0, 10m]")
		os.Exit(2)
	}
	signals, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signals, *duration)
	defer cancel()
	if err := run(ctx, *config, *listenPort, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, configPath string, listenPort int, output io.Writer) error {
	if listenPort < 0 || listenPort > 65535 {
		return errors.New("listen-port must be in [0, 65535]")
	}
	server, client, psk := syntheticKeys()
	defer server.Zero()
	defer client.Zero()
	defer psk.Zero()
	serverPublic, err := server.PublicKey()
	if err != nil {
		return errors.New("fixture key derivation failed")
	}
	clientPublic, err := client.PublicKey()
	if err != nil {
		return errors.New("fixture key derivation failed")
	}
	t := newEchoTUN()
	b := &loopbackBind{}
	dev := device.NewDevice(t, b, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	defer dev.Close()
	conf := fmt.Appendf(nil, "private_key=%x\nlisten_port=%d\nreplace_peers=true\npublic_key=%x\npreshared_key=%x\nreplace_allowed_ips=true\nallowed_ip=10.66.66.20/32\n",
		server[:], listenPort, clientPublic[:], psk[:])
	err = dev.IpcSetOperation(bytes.NewReader(conf))
	clear(conf)
	if err != nil {
		return errors.New("fixture peer configuration failed")
	}
	if err := dev.Up(); err != nil {
		return errors.New("loopback peer start failed")
	}
	port := b.boundPort()
	if port == 0 {
		return errors.New("loopback peer has no bound port")
	}
	if listenPort != 0 && int(port) != listenPort {
		return errors.New("loopback peer did not bind the requested port")
	}
	fixture := clientFixture(port, serverPublic, client, psk)
	encoded, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		return errors.New("fixture encoding failed")
	}
	defer clear(encoded)
	if err := writeNewConfig(configPath, append(encoded, '\n')); err != nil {
		return errors.New("fixture file must be a new writable file")
	}
	fmt.Fprintf(output, "ready port=%d\n", port)
	<-ctx.Done()
	dev.Close()
	fmt.Fprintf(output, "stopped echo_replies=%d\n", t.replies.Load())
	return nil
}

// Constants are deliberately obvious test material; no input can supply real keys.
func syntheticKeys() (server, client keys.PrivateKey, psk keys.PresharedKey) {
	for i := range server {
		server[i] = byte(0x31 + i)
		client[i] = byte(0x71 + i)
		psk[i] = byte(11 + 3*i)
	}
	keys.Clamp((*[32]byte)(&server))
	keys.Clamp((*[32]byte)(&client))
	return
}

type fixtureDocument struct {
	Profile      fixtureProfile `json:"profile"`
	PrivateKey   string         `json:"private_key"`
	PresharedKey string         `json:"preshared_key"`
}

type fixtureProfile struct {
	Schema              int      `json:"schema"`
	Name                string   `json:"name"`
	DeviceID            string   `json:"device_id"`
	DeviceName          string   `json:"device_name"`
	Address             string   `json:"address"`
	MTU                 int      `json:"mtu"`
	ServerPublicKey     string   `json:"server_public_key"`
	PresharedKey        bool     `json:"preshared_key"`
	AllowedIPs          []string `json:"allowed_ips"`
	Endpoints           []string `json:"endpoints"`
	Resolver            string   `json:"resolver"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

func clientFixture(port uint16, serverPublic keys.PublicKey, client keys.PrivateKey, psk keys.PresharedKey) fixtureDocument {
	return fixtureDocument{
		Profile: fixtureProfile{Schema: 1, Name: "home", DeviceID: "dev_manual_vpn_fixture", DeviceName: "Test VPN",
			Address: "10.66.66.20/32", MTU: mtu, ServerPublicKey: serverPublic.String(), PresharedKey: true,
			AllowedIPs: []string{"10.66.66.0/24", "10.66.67.0/24"},
			Endpoints:  []string{netip.AddrPortFrom(loopback, port).String()}, Resolver: "127.0.0.1:53", PersistentKeepalive: 1},
		PrivateKey: base64.StdEncoding.EncodeToString(client[:]), PresharedKey: base64.StdEncoding.EncodeToString(psk[:]),
	}
}

func writeNewConfig(path string, value []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(value); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

// No netstack, OS TUN, shell command, or network dependency is needed to answer
// one well-formed ICMPv4 echo from the one synthetic client to the one test VIP.
func echoReply(packet []byte) []byte {
	if len(packet) < 28 || len(packet) > mtu || packet[0] != 0x45 || packet[9] != 1 || packet[8] == 0 {
		return nil
	}
	if int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) ||
		binary.BigEndian.Uint16(packet[6:8])&0xbfff != 0 || checksum(packet[:20]) != 0 {
		return nil // no fragments, reserved flags, options, truncation, or padding
	}
	if !bytes.Equal(packet[12:16], clientIP[:]) || !bytes.Equal(packet[16:20], serviceIP[:]) {
		return nil
	}
	icmp := packet[20:]
	if icmp[0] != 8 || icmp[1] != 0 || checksum(icmp) != 0 {
		return nil
	}
	reply := append([]byte(nil), packet...)
	copy(reply[12:16], serviceIP[:])
	copy(reply[16:20], clientIP[:])
	reply[8] = 64
	reply[10], reply[11] = 0, 0
	binary.BigEndian.PutUint16(reply[10:12], checksum(reply[:20]))
	reply[20], reply[21], reply[22], reply[23] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(reply[22:24], checksum(reply[20:]))
	return reply
}

func checksum(value []byte) uint16 {
	var sum uint32
	for len(value) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(value[:2]))
		value = value[2:]
	}
	if len(value) != 0 {
		sum += uint32(value[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

type echoTUN struct {
	events  chan tun.Event
	packets chan []byte
	done    chan struct{}
	once    sync.Once
	replies atomic.Uint64
}

func newEchoTUN() *echoTUN {
	// run starts the device explicitly after setting its complete configuration.
	// An asynchronous EventUp here can race that start and retry a failed fixed
	// port bind with WireGuard's reset-to-zero (ephemeral) port.
	return &echoTUN{events: make(chan tun.Event, 1), packets: make(chan []byte, 64), done: make(chan struct{})}
}

func (*echoTUN) File() *os.File             { return nil }
func (*echoTUN) Name() (string, error)      { return "loopback-icmp-fixture", nil }
func (*echoTUN) MTU() (int, error)          { return mtu, nil }
func (t *echoTUN) Events() <-chan tun.Event { return t.events }
func (*echoTUN) BatchSize() int             { return 1 }
func (t *echoTUN) Close() error             { t.once.Do(func() { close(t.done); close(t.events) }); return nil }
func (t *echoTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.done:
		return 0, os.ErrClosed
	case packet := <-t.packets:
		if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset > len(bufs[0]) || len(bufs[0])-offset < len(packet) {
			return 0, io.ErrShortBuffer
		}
		sizes[0] = copy(bufs[0][offset:], packet)
		return 1, nil
	}
}

func (t *echoTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, buffer := range bufs {
		if offset < 0 || offset > len(buffer) {
			continue
		}
		if reply := echoReply(buffer[offset:]); reply != nil {
			select {
			case <-t.done:
				return 0, os.ErrClosed
			case t.packets <- reply:
				t.replies.Add(1)
			default: // bounded test-only queue; overload is a dropped echo
			}
		}
	}
	return len(bufs), nil
}

// Minimal UDP binding with no wildcard/default address path and no DNS lookup.
type loopbackBind struct {
	mu     sync.Mutex
	socket *net.UDPConn
	port   uint16
}

type loopbackEndpoint struct{ address netip.AddrPort }

func (*loopbackEndpoint) ClearSrc()             {}
func (*loopbackEndpoint) SrcToString() string   { return "" }
func (e *loopbackEndpoint) DstToString() string { return e.address.String() }
func (e *loopbackEndpoint) DstToBytes() []byte  { b, _ := e.address.MarshalBinary(); return b }
func (e *loopbackEndpoint) DstIP() netip.Addr   { return e.address.Addr() }
func (*loopbackEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (*loopbackBind) SetMark(uint32) error      { return nil }
func (*loopbackBind) BatchSize() int            { return 1 }

func (b *loopbackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback.AsSlice(), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	b.port = uint16(socket.LocalAddr().(*net.UDPAddr).Port)
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		for {
			n, source, err := socket.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			if source.Addr() != loopback {
				continue
			}
			sizes[0] = n
			endpoints[0] = &loopbackEndpoint{source}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{receive}, b.port, nil
}

func (b *loopbackBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket, b.port = nil, 0
	return err
}

func (b *loopbackBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	e, ok := endpoint.(*loopbackEndpoint)
	if !ok || e.address.Addr() != loopback {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	socket := b.socket
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	for _, packet := range packets {
		if _, err := socket.WriteToUDPAddrPort(packet, e.address); err != nil {
			return err
		}
	}
	return nil
}

func (*loopbackBind) ParseEndpoint(value string) (conn.Endpoint, error) {
	address, err := netip.ParseAddrPort(value)
	if err != nil || address.Addr() != loopback || address.Port() == 0 {
		return nil, errors.New("fixture endpoint must be 127.0.0.1 with a port")
	}
	return &loopbackEndpoint{address}, nil
}

func (b *loopbackBind) boundPort() uint16 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.port
}

var _ tun.Device = (*echoTUN)(nil)
var _ conn.Bind = (*loopbackBind)(nil)
