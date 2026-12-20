package relaypair

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

type testGateway struct {
	*Gateway
	public string
	stop   func()
}

func startGateway(t *testing.T) *testGateway {
	t.Helper()
	listen := func() net.Listener {
		t.Helper()
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	control, public := listen(), listen()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	r := mustRegistry(t, t.TempDir(), nil)
	s, err := NewService(control.Addr().String(), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, r)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGateway(s, public.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, control, public) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			if len(g.streams) != 0 {
				t.Error("gateway shutdown leaked return streams")
			}
		case <-time.After(5 * time.Second):
			t.Error("gateway did not drain")
		}
	})
	t.Cleanup(stop)
	return &testGateway{Gateway: g, public: public.Addr().String(), stop: stop}
}

func (g *testGateway) pair(t *testing.T, id *Identity) {
	t.Helper()
	i, err := g.service.Invite(HostKey{}, time.Minute)
	if err != nil || i.Pair(t.Context(), id) != nil {
		t.Fatal("could not pair home")
	}
}

// Replies carry the home identifier plus the payload. Keep each handler
// alive until cancellation so tests can distinguish active and idle streams.
func (g *testGateway) connectHome(t *testing.T, id *Identity, tag byte) func() {
	t.Helper()
	c, err := newConnector(g.public, id, g.service.target)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- c.Run(ctx, func(_ context.Context, conn net.Conn) {
			if _, err := conn.Write([]byte{tag}); err == nil {
				_, _ = io.Copy(conn, conn)
			}
		})
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil || c.Ready() {
				t.Error("connector failed to release all channels")
			}
		case <-time.After(5 * time.Second):
			t.Error("connector did not drain")
		}
	})
	t.Cleanup(stop)
	select {
	case <-c.FirstOnline():
	case <-time.After(5 * time.Second):
		t.Fatal("home did not connect")
	}
	if !c.Ready() || c.Address() != g.public {
		t.Fatal("online status disagrees with established stream")
	}
	duplicate, end := context.WithCancel(ctx)
	end()
	if !errors.Is(c.Run(duplicate, func(context.Context, net.Conn) {}), ErrRejected) {
		t.Fatal("allowed concurrent connector owners")
	}
	return stop
}

func gatewayDial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func gatewayReply(t *testing.T, conn net.Conn, expected byte) {
	t.Helper()
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != expected {
		t.Fatalf("wrong home or mixed stream: %v", err)
	}
}

func gatewayClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [1]byte
	if n, err := conn.Read(b[:]); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("client remained connected")
	}
}

func (g *testGateway) rejectAttach(t *testing.T, id *Identity, public string) {
	t.Helper()
	conn, err := g.service.target.connect(t.Context(), id, attach, entryBinding(public))
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, ErrRejected) {
		t.Fatalf("unexpected attachment outcome: %v", err)
	}
}

func TestGatewayConcurrentStreamsAndCancellation(t *testing.T) {
	for _, side := range []string{"home", "relay"} {
		t.Run(side, func(t *testing.T) {
			g := startGateway(t)
			id := newTestIdentity(t)
			g.pair(t, id)
			stop := g.connectHome(t, id, 'A')
			// More concurrent device streams than the four warm channels.
			var streams [8]net.Conn
			for i := range streams {
				streams[i] = gatewayDial(t, g.public)
				if _, err := streams[i].Write([]byte{byte(i)}); err != nil {
					t.Fatal(err)
				}
			}
			for i, conn := range streams {
				gatewayReply(t, conn, 'A')
				gatewayReply(t, conn, byte(i))
			}
			if side == "home" {
				stop()
			} else {
				g.stop()
			}
			for _, conn := range streams {
				gatewayClosed(t, conn)
			}
		})
	}
}

func TestGatewayRotateAndRevokeActiveHome(t *testing.T) {
	g := startGateway(t)
	old, next := newTestIdentity(t), newTestIdentity(t)
	g.pair(t, old)
	g.connectHome(t, old, 'A')
	conn := gatewayDial(t, g.public)
	gatewayReply(t, conn, 'A')
	replacement, err := g.service.Invite(old.Public(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	gatewayReply(t, conn, 42) // old owner stays online until commit
	if err := replacement.Pair(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	gatewayClosed(t, conn)
	g.rejectAttach(t, old, g.public)
	g.connectHome(t, next, 'B')
	conn = gatewayDial(t, g.public)
	gatewayReply(t, conn, 'B')
	if err := g.service.registry.Revoke(next.Public()); err != nil {
		t.Fatal(err)
	}
	gatewayClosed(t, conn)
	g.rejectAttach(t, next, g.public)
}

func TestGatewaySingleHouseholdAndEndpointBinding(t *testing.T) {
	g, other := startGateway(t), startGateway(t)
	if _, err := NewGateway(g.service, other.public); !errors.Is(err, ErrRejected) {
		t.Fatal("same household registered behind two public listeners")
	}
	ids := [2]*Identity{newTestIdentity(t), newTestIdentity(t)}
	var invites [2]Invitation
	for i := range invites {
		v, err := g.service.Invite(HostKey{}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		invites[i] = v
	}
	// Race two otherwise valid invitations. The losing invitation must
	// never become valid later when the winning home is removed.
	var results [2]error
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range ids {
		wg.Go(func() {
			<-start
			results[i] = invites[i].Pair(t.Context(), ids[i])
		})
	}
	close(start)
	wg.Wait()
	winner := 0
	if results[0] != nil {
		winner = 1
	}
	loser := 1 - winner
	if results[winner] != nil || !errors.Is(results[loser], ErrRejected) || len(g.service.registry.Hosts()) != 1 {
		t.Fatal("competing households were not serialized")
	}
	if _, err := g.service.Invite(HostKey{}, time.Minute); !errors.Is(err, ErrRejected) {
		t.Fatal("allowed a second household")
	}
	a, b := ids[winner], ids[loser]
	other.pair(t, b)
	g.rejectAttach(t, a, other.public) // authorized host, wrong binding
	g.rejectAttach(t, b, g.public)     // correct binding, different household
	other.rejectAttach(t, a, other.public)
	g.connectHome(t, a, 'A')
	other.connectHome(t, b, 'B')
	gatewayReply(t, gatewayDial(t, g.public), 'A')
	bClient := gatewayDial(t, other.public)
	gatewayReply(t, bClient, 'B')
	if err := g.service.registry.Revoke(a.Public()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(invites[loser].Pair(t.Context(), b), ErrRejected) {
		t.Fatal("losing invitation survived initial registration")
	}
	if _, err := bClient.Write([]byte{7}); err != nil {
		t.Fatal(err)
	}
	gatewayReply(t, bClient, 7)
}

func TestGatewayShutdownWhileUnpaired(t *testing.T) {
	g := startGateway(t)
	control := gatewayDial(t, g.service.target.Address) // incomplete TLS
	client := gatewayDial(t, g.public)                  // waiting for a home
	g.stop()
	gatewayClosed(t, control)
	gatewayClosed(t, client)
}
