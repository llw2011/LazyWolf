package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"lazywolf/internal/keys"
	"lazywolf/internal/relay"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/wgnet"
)

// Both WireGuard devices use channel TUNs. The only OS sockets are on
// 127.0.0.1: phone -> pinned TLS relay -> hub's WireGuard UDP listener.
func TestRefreshMobileRelayTLSLoopback(t *testing.T) {
	relayRecoveryLoopback(t, false)
}

func TestRelayReconnectAfterHubRestart(t *testing.T) {
	relayRecoveryLoopback(t, true)
}

func relayRecoveryLoopback(t *testing.T, restartHub bool) {
	pair := func() (keys.PrivateKey, keys.PublicKey) {
		t.Helper()
		priv, err := keys.NewPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := priv.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return priv, pub
	}
	hubKey, hubPub := pair()
	defer hubKey.Zero()
	phoneKey, phonePub := pair()
	defer phoneKey.Zero()
	hubIP := netip.MustParseAddr("10.66.66.1")
	phoneIP := netip.MustParseAddr("10.66.66.2")
	hubTUN := tuntest.NewChannelTUN()
	hubBind := loopbackBind().(*wgnet.UDPBind)
	hub := device.NewDevice(hubTUN.TUN(), hubBind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(hub.Close)
	conf := ipcConfig(&Config{
		PrivateKey: &hubKey, ServerPublicKey: phonePub,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(phoneIP, 32)},
	}, testSilentUDPEndpoint(t).String())
	err := hub.IpcSetOperation(bytes.NewReader(conf))
	clear(conf)
	if err != nil {
		t.Fatal("could not configure relay hub")
	}
	if err := hub.Up(); err != nil {
		t.Fatal(err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := relay.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	server, err := relay.NewServer(relay.ServerConfig{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		TLSListen: "127.0.0.1:0", HubLeg: netip.AddrPortFrom(hubBind.Addr, hubBind.BoundPort()),
		SecretHash: relay.HashSecret(secret),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	addr := server.TLSAddr().String()
	endpoint := netip.MustParseAddrPort(addr)
	id, err := relay.NewNodeID()
	if err != nil {
		t.Fatal(err)
	}
	var latest atomic.Pointer[net.TCPConn]
	var dials atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		if network != "tcp" || address != addr || !endpoint.Addr().IsLoopback() {
			return nil, errors.New("unexpected relay dial")
		}
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, Timeout: 3 * time.Second}
		c, err := d.DialContext(ctx, "tcp4", addr)
		if err == nil {
			latest.Store(c.(*net.TCPConn))
		}
		return c, err
	}
	session := relay.NewLazyDeviceSession(addr, tlspin.Of(cert), id, secret, dial)
	t.Cleanup(func() { _ = session.Close() })
	phoneUDP := loopbackBind().(*wgnet.UDPBind)
	bind := &wgnet.PathBind{
		Inner:   phoneUDP,
		TLSDial: func() (wgnet.DataStream, error) { return session, nil },
	}
	phoneTUN := tuntest.NewChannelTUN()
	original := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	source := NewPushNet(original)
	changes := make(mobileStatusSignal, 1)
	phone, err := Start(t.Context(), Config{
		PrivateKey: &phoneKey, ServerPublicKey: hubPub,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(hubIP, 32)},
		Endpoints:  []string{"relay-tls://" + addr},
		Resolve:    func(context.Context, string) (netip.AddrPort, error) { return endpoint, nil },
		PathForce:  PathForceRelayTLS, RelayTLSHostPort: addr, ResetMobileRelay: session.ResetTransport,
		TUN: phoneTUN.TUN(), Bind: bind, Net: source, Status: changes, NetDebounce: 400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(phone.Close)
	send := func(from, to *tuntest.ChannelTUN, packet []byte) {
		t.Helper()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case from.Outbound <- packet:
		case <-timer.C:
			t.Fatal("TUN did not accept packet")
		}
		select {
		case got := <-to.Inbound:
			if !bytes.Equal(got, packet) {
				t.Fatal("relay delivered wrong plaintext")
			}
		case <-timer.C:
			t.Fatal("peer received no decrypted packet through TLS relay")
		}
	}
	exchange := func() {
		t.Helper()
		send(phoneTUN, hubTUN, tuntest.Ping(hubIP, phoneIP))
		send(hubTUN, phoneTUN, tuntest.Ping(phoneIP, hubIP))
	}
	exchange()
	first, old, udp := phone.State(), latest.Load(), phoneUDP.UDPConn()
	initial := session.Welcome()
	defer clear(initial.Token)
	if !first.Connected || first.LastHandshake.IsZero() || first.Path != PathForceRelayTLS ||
		server.DeviceCount() != 1 || old == nil || udp == nil || len(initial.Token) != relay.TokenSize {
		t.Fatal("missing authenticated TLS relay session")
	}

	wait := device.RekeyTimeout + 5*time.Second
	if restartHub {
		// Forget the hub's in-memory peer sessions without changing its keys,
		// socket or TUN. Only the TLS transport drops on the client, with no
		// network event. The first datagram using old keys is unrecoverable.
		if err := hub.IpcSet("replace_peers=true\npublic_key=" + hex.EncodeToString(phonePub[:]) + "\nallowed_ip=" + phoneIP.String() + "/32\n"); err != nil {
			t.Fatal("could not reset hub peer")
		}
		session.ResetTransport()
		select {
		case phoneTUN.Outbound <- tuntest.Ping(hubIP, phoneIP):
		case <-time.After(3 * time.Second):
			t.Fatal("client did not accept trigger packet")
		}
		wait = 4 * time.Second // fail before even the first ordinary WG retry
	} else {
		// Leave the old TCP connection healthy: a network event alone must
		// retire it. No test packet or keepalive is sent to provoke a redial.
		source.Set(nil)
		if state := phone.State(); state.Connected || !state.NoNetwork {
			t.Fatal("network loss did not invalidate the previous relay handshake")
		}
		source.Set(original)
	}
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	for {
		state := phone.State()
		if state.Connected && !state.NoNetwork && state.LastHandshake.After(first.LastHandshake) {
			if state.Path != PathForceRelayTLS || server.DeviceCount() != 1 {
				t.Fatal("recovered outside the authenticated TLS relay")
			}
			break
		}
		select {
		case <-changes:
		case <-timeout.C:
			t.Fatal("no automatic WireGuard handshake after relay recovery")
		}
	}
	fresh := latest.Load()
	if fresh == nil || old == fresh || !errors.Is(old.SetDeadline(time.Time{}), net.ErrClosed) {
		t.Fatal("old relay socket was not replaced")
	}
	current := session.Welcome()
	defer clear(current.Token)
	if len(current.Token) != relay.TokenSize || bytes.Equal(current.Token, initial.Token) {
		t.Fatal("relay did not issue a fresh authenticated session")
	}
	if udp != phoneUDP.UDPConn() {
		t.Fatal("relay recovery unnecessarily replaced the UDP bind")
	}
	exchange()
	if dials.Load() != 2 {
		t.Fatal("extra relay dial during recovery")
	}
	phone.Close()
	if phoneUDP.UDPConn() != nil || !errors.Is(fresh.SetDeadline(time.Time{}), net.ErrClosed) {
		t.Fatal("closing the phone left a relay or UDP socket open")
	}
	t.Log("same-address recovery: fresh TLS, relay and WireGuard handshakes, bidirectional data and socket cleanup")
}
