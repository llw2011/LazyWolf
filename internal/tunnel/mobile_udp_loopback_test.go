package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"lazywolf/internal/keys"
	"lazywolf/internal/wgnet"
)

type mobileStatusSignal chan struct{}

func (s mobileStatusSignal) Changed() {
	select {
	case s <- struct{}{}:
	default:
	}
}

// Only the outer WireGuard packets use OS sockets. Both TUNs are in memory
// and the simulated physical address is just a PushNet notification.
func TestRefreshMobileUDPLoopback(t *testing.T) {
	keyPair := func() (keys.PrivateKey, keys.PublicKey) {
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
	hubKey, hubPub := keyPair()
	phoneKey, phonePub := keyPair()
	hubIP := netip.MustParseAddr("10.66.66.1")
	phoneIP := netip.MustParseAddr("10.66.66.2")
	hubTUN, phoneTUN := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	hubBind := loopbackBind().(*wgnet.UDPBind)
	phoneBind := loopbackBind().(*wgnet.UDPBind)
	// For the final handoff only, hold a successful listen until Close
	// cancels the endpoint manager. This puts teardown inside BindUpdate
	// without guessing when the recovery timer fires.
	closeOnOpen := make(chan context.Context, 1)
	opening := make(chan *net.UDPConn, 1)
	phoneBind.ListenUDP = func(network string, addr *net.UDPAddr) (*net.UDPConn, error) {
		c, err := net.ListenUDP(network, addr)
		if err == nil {
			select {
			case ctx := <-closeOnOpen:
				opening <- c
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
					t.Error("Close did not cancel the in-flight recovery")
				}
			default:
			}
		}
		return c, err
	}
	hub := device.NewDevice(hubTUN.TUN(), hubBind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(hub.Close)
	// The hub learns its peer's endpoint only from authenticated traffic.
	conf := ipcConfig(&Config{
		PrivateKey: &hubKey, ServerPublicKey: phonePub,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(phoneIP, 32)},
	}, testSilentUDPEndpoint(t).String())
	err := hub.IpcSetOperation(bytes.NewReader(conf))
	clear(conf)
	if err != nil {
		t.Fatal("could not configure the loopback hub")
	}
	if err := hub.Up(); err != nil {
		t.Fatal(err)
	}
	endpoint := netip.AddrPortFrom(hubBind.Addr, hubBind.BoundPort())
	physical := func(id byte) []netip.Addr {
		return []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, id})}
	}
	source := NewPushNet(physical(1))
	changes := make(mobileStatusSignal, 1)
	phone, err := Start(t.Context(), Config{
		PrivateKey: &phoneKey, ServerPublicKey: hubPub,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(hubIP, 32)},
		Endpoints:  []string{endpoint.String()},
		Resolve:    func(context.Context, string) (netip.AddrPort, error) { return endpoint, nil },
		TUN:        phoneTUN.TUN(), Bind: phoneBind,
		Net: source, RefreshMobileUDP: true, Status: changes, NetDebounce: 400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(phone.Close)
	send := func(from, to *tuntest.ChannelTUN, packet []byte) {
		t.Helper()
		timeout := time.NewTimer(5 * time.Second)
		defer timeout.Stop()
		select {
		case from.Outbound <- packet:
		case <-timeout.C:
			t.Fatal("TUN did not accept packet")
		}
		select {
		case got := <-to.Inbound:
			if !bytes.Equal(got, packet) {
				t.Fatal("decrypted packet mismatch")
			}
		case <-timeout.C:
			t.Fatal("peer received no decrypted packet")
		}
	}
	exchange := func() {
		t.Helper()
		send(phoneTUN, hubTUN, tuntest.Ping(hubIP, phoneIP))
		send(hubTUN, phoneTUN, tuntest.Ping(phoneIP, hubIP))
	}
	exchange()
	if first := phone.State(); phoneBind.UDPConn() == nil || !first.Connected || first.LastHandshake.IsZero() {
		t.Fatal("missing initial UDP session")
	}
	await := func(phase string, ready func(State) bool) {
		t.Helper()
		timeout := time.NewTimer(device.RekeyTimeout + 5*time.Second)
		defer timeout.Stop()
		for !ready(phone.State()) {
			select {
			case <-changes:
			case <-timeout.C:
				t.Fatalf("%s: timed out waiting for tunnel state", phase)
			}
		}
	}
	recoverLink := func(phase string, transition func()) {
		t.Helper()
		before := phone.State().LastHandshake
		old := phoneBind.UDPConn()
		transition()
		if phone.Connected() {
			t.Fatalf("%s: previous handshake still counted as connected", phase)
		}
		// Don't send another TUN packet to provoke a handshake. Let the
		// real mobile path handle WireGuard's initiation cooldown.
		await(phase, func(s State) bool {
			return s.Connected && !s.NoNetwork && s.LastHandshake.After(before)
		})
		// A real rebind can retain the port, but cannot reuse the socket.
		fresh := phoneBind.UDPConn()
		if fresh == nil || fresh == old || !errors.Is(old.SetDeadline(time.Time{}), net.ErrClosed) {
			t.Fatalf("%s: original UDP socket was not replaced", phase)
		}
		exchange()
		t.Logf("%s: fresh handshake and bidirectional data", phase)
	}
	recoverLink("brief loss, same address", func() {
		source.Set(nil)
		if phone.Connected() {
			t.Fatal("address loss retained connected state")
		}
		source.Set(physical(1))
	})
	recoverLink("rapid handoff", func() {
		source.Set(physical(2))
		source.Set(physical(3))
	})
	recoverLink("offline, new address", func() {
		source.Set(nil)
		await("offline", func(s State) bool { return s.NoNetwork && !s.Connected })
		source.Set(physical(4))
	})

	previous := phoneBind.UDPConn()
	closeOnOpen <- phone.ep.ctx
	source.Set(physical(5))
	var inFlight *net.UDPConn
	select {
	case inFlight = <-opening:
	case <-time.After(5 * time.Second):
		t.Fatal("final rebind did not start")
	}
	phone.Close()
	hub.Close()
	source.mu.Lock()
	watching := source.changed != nil
	source.mu.Unlock()
	if watching || phone.mobile.timer != nil || phoneBind.UDPConn() != nil || hubBind.UDPConn() != nil ||
		!errors.Is(previous.SetDeadline(time.Time{}), net.ErrClosed) ||
		!errors.Is(inFlight.SetDeadline(time.Time{}), net.ErrClosed) {
		t.Fatal("mobile recovery retained a watcher, timer or socket after close")
	}
}
