package relaypair

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/tlscert"
	"lazywolf/internal/tlspin"
)

func newTestIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Close)
	return id
}

func TestRelayPairAddressAndInvitation(t *testing.T) {
	for input, want := range map[string]string{
		"RELAY.Example": "relay.example:443", " 192.0.2.15:7443 ": "192.0.2.15:7443",
	} {
		if got, err := Address(input); err != nil || got != want {
			t.Fatalf("address %q", got)
		}
	}
	for _, bad := range []string{"", "https://host:443", "host/path", "host:0", "host:01", "host:+443", "host:65536", "host:443#code",
		"host:443?q=1", "host:443\nsecond:443", "me@host", "0.0.0.0", "224.0.0.1", "[::1]:443", "127.1", "[host]:443"} {
		if _, err := Address(bad); !errors.Is(err, ErrAddress) {
			t.Error("accepted malformed address")
		}
	}
	i := Invitation{target: Target{Address: "relay.example:443", Pin: tlspin.Pin{42}}, token: [32]byte{1}}
	for _, input := range []string{i.Link(), i.Code()} {
		if got, err := Parse(input, "Relay.Example"); err != nil || got != i {
			t.Fatal("failed to roundtrip")
		}
	}
	if _, err := Parse(i.Code(), "relay.example:444"); !errors.Is(err, ErrMismatch) {
		t.Fatal("manual destination not checked")
	}
	for _, bad := range []string{"", invitePrefix, i.Code() + "=", i.Link() + "#more", strings.ToUpper(i.Link()), strings.Repeat("a", 513), i.Code()[:20] + "\n" + i.Code()[20:]} {
		if _, err := Parse(bad, ""); !errors.Is(err, ErrRejected) {
			t.Fatal("accepted malformed code")
		}
	}
	if fmt.Sprintf("%v %+#v", i, i) != "[relay invitation] [relay invitation]" {
		t.Fatal("unsafe invitation formatting")
	}
}

func loopbackService(t *testing.T) *Service {
	t.Helper()
	cert, err := tlscert.Ensure(t.TempDir(), []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	registry := mustRegistry(t, t.TempDir(), nil)
	s, err := NewService(ln.Addr().String(), cert.Cert, registry)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestRelayPairOverTLS(t *testing.T) {
	ctx := t.Context()
	s := loopbackService(t)
	first, second := newTestIdentity(t), newTestIdentity(t)
	i, err := s.Invite(HostKey{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	manual, err := Parse(i.Code(), s.target.Address)
	if err != nil {
		t.Fatal(err)
	}
	bad := manual
	bad.target.Pin[0] ^= 1
	if err := bad.Pair(ctx, first); !errors.Is(err, ErrIdentity) {
		t.Fatalf("wrong relay, %v", err)
	}
	if !errors.Is(i.Target().Check(ctx, first), ErrRejected) {
		t.Fatal("unpaired identity authorized")
	}
	if err := manual.Pair(ctx, first); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(manual.Pair(ctx, second), ErrRejected) || s.registry.Authorized(second.Public()) {
		t.Fatal("replay")
	}
	if err := i.Target().Check(ctx, first); err != nil {
		t.Fatal(err)
	}
	other := loopbackService(t)
	if !errors.Is(other.target.Check(ctx, first), ErrRejected) {
		t.Fatal("authorization leaked to another relay")
	}
	rotation, err := s.Invite(first.Public(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pasted, err := Parse(rotation.Link(), "")
	if err != nil || pasted.Pair(ctx, second) != nil {
		t.Fatal("rotation failed")
	}
	if !errors.Is(i.Target().Check(ctx, first), ErrRejected) || pasted.Target().Check(ctx, second) != nil {
		t.Fatal("wrong identity after rotation")
	}
	if s.registry.Revoke(second.Public()) != nil || !errors.Is(pasted.Target().Check(ctx, second), ErrRejected) {
		t.Fatal("revocation")
	}
}

func TestRelayPairCancelAndList(t *testing.T) {
	var conn net.Conn
	t.Cleanup(func() {
		if conn != nil {
			conn.Close()
		}
	})
	s := loopbackService(t)
	i, err := s.Invite(HostKey{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	id := newTestIdentity(t)
	if i.Pair(t.Context(), id) != nil {
		t.Fatal("initial registration")
	}
	if !errors.Is(s.Cancel(i), ErrRejected) {
		t.Fatal("consumed invitation was revocable as pending")
	}
	known := s.registry.Hosts()
	if len(known) != 1 || known[0] != id.Public() {
		t.Fatal("wrong registration")
	}
	rotate, err := s.Invite(known[0], time.Minute)
	if err != nil || s.Cancel(rotate) != nil {
		t.Fatal("cancellation failed")
	}
	if !errors.Is(rotate.Pair(t.Context(), newTestIdentity(t)), ErrRejected) {
		t.Fatal("used a canceled invitation")
	}
	known[0] = HostKey{}
	if err := i.Target().Check(t.Context(), id); err != nil {
		t.Fatal("cancellation affected current identity")
	}
	// Leave a raw handshake incomplete. The fixture checks that Serve drains it.
	conn, err = net.DialTimeout("tcp", s.target.Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
}

func openTestTLS(t *testing.T, s *Service) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", s.target.Address, &tls.Config{
		NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13, InsecureSkipVerify: true,
		VerifyConnection: tlspin.VerifyConnection(s.target.Pin),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err = conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestRelayPairProofIsSessionBound(t *testing.T) {
	s := loopbackService(t)
	id := newTestIdentity(t)
	i, err := s.Invite(HostKey{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var req frame
	req[0] = enrol
	key := id.Public()
	copy(req[1:33], i.token[:])
	copy(req[33:bodySize], key[:])
	first := openTestTLS(t, s)
	msg, err := proof(first, s.target.Address, req[:bodySize])
	if err != nil {
		t.Fatal(err)
	}
	copy(req[bodySize:], id.sign(msg))
	second := openTestTLS(t, s)
	if _, err := second.Write(req[:]); err != nil {
		t.Fatal(err)
	}
	var reply [1]byte
	if _, err := io.ReadFull(second, reply[:]); err != nil || reply[0] != 0 || s.registry.Authorized(key) {
		t.Fatal("accepted a different TLS session")
	}
	if _, err := first.Write(req[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(first, reply[:]); err != nil || reply[0] != 1 {
		t.Fatal("invalid proof consumed the invitation")
	}
}

func TestRelayPairCanceledAndClosed(t *testing.T) {
	s := loopbackService(t)
	id := newTestIdentity(t)
	i, err := s.Invite(HostKey{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(i.Pair(ctx, id), context.Canceled) {
		t.Fatal("canceled dial")
	}
	id.Close()
	if !errors.Is(i.Pair(t.Context(), id), ErrRejected) {
		t.Fatal("closed identity")
	}
}
