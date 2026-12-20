package relaypair

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lazywolf/internal/tlscert"
)

// Drop only the encrypted success acknowledgement after durable registration.
type loseReceipt struct {
	net.Conn
	r *Registry
}

func (c loseReceipt) Write(b []byte) (int, error) {
	c.r.mu.Lock()
	paired := len(c.r.hosts) > 0
	c.r.mu.Unlock()
	if paired {
		c.Close()
		return 0, io.ErrClosedPipe
	}
	return c.Conn.Write(b)
}

func TestRelayPairLostReceiptAndRestart(t *testing.T) {
	ctx := t.Context()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	reDir, homeDir := privateIdentityDir(t), privateIdentityDir(t)
	cert, err := tlscert.Ensure(privateIdentityDir(t), []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	start := func() (*Service, *Host) {
		t.Helper()
		s, err := NewService(ln.Addr().String(), cert.Cert, mustRegistry(t, reDir, nil))
		if err != nil {
			t.Fatal(err)
		}
		h, err := OpenHost(homeDir)
		if err != nil {
			t.Fatal(err)
		}
		return s, h
	}
	once := func(s *Service, lose bool, call func() error) error {
		t.Helper()
		done := make(chan error, 1)
		if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		go func() {
			raw, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			if lose {
				raw = loseReceipt{raw, s.registry}
			}
			done <- s.ServeConn(ctx, raw)
		}()
		got := call()
		if err := <-done; err != nil && !errors.Is(err, ErrUnconfirmed) && !errors.Is(err, ErrRejected) {
			t.Fatal(err)
		}
		return got
	}
	s, h := start()
	i, err := s.Invite(HostKey{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := once(s, true, func() error { return h.Connect(ctx, i.Code(), s.target.Address) }); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("lost reply: %v", err)
	}
	pending, err := os.ReadFile(filepath.Join(homeDir, pendingFile))
	if err != nil || bytes.Contains(pending, i.token[:]) || bytes.Contains(pending, []byte(i.Code())) {
		t.Fatal("pending state invalid")
	}
	if !errors.Is(h.Check(ctx), os.ErrNotExist) || !errors.Is(h.Connect(ctx, i.Link(), ""), ErrPending) {
		t.Fatal("pending identity activated or replaced")
	}
	s, h = start()
	if err := once(s, false, func() error { return h.Recover(ctx) }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(homeDir, pendingFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending file retained")
	}
	s, h = start()
	if err := once(s, false, func() error { return h.Check(ctx) }); err != nil {
		t.Fatal(err)
	}
	if err := once(s, false, func() error { return h.Connect(ctx, i.Link(), "") }); !errors.Is(err, ErrRejected) {
		t.Fatal("replay")
	}
	if err := once(s, false, func() error { return h.Check(ctx) }); err != nil {
		t.Fatal("rejection damaged confirmed identity")
	}
}

func TestRelayPairLocalPromotionRetry(t *testing.T) {
	ctx := t.Context()
	dir := privateIdentityDir(t)
	s := loopbackService(t)
	h, err := OpenHost(dir)
	if err != nil {
		t.Fatal(err)
	}
	i, err := s.Invite(HostKey{}, time.Minute)
	if err != nil || h.Connect(ctx, i.Link(), "") != nil {
		t.Fatal("initial pairing")
	}
	original, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	hold, err := os.Open(filepath.Join(dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	next, err := s.Invite(HostKey{}, time.Minute)
	if err != nil {
		hold.Close()
		t.Fatal(err)
	}
	err = h.Connect(ctx, next.Link(), "")
	hold.Close()
	if !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("locked promotion: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, identityFile)); err != nil || !bytes.Equal(b, original) {
		t.Fatal("previous identity changed")
	}
	if err := h.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, identityFile)); err != nil || bytes.Equal(b, original) {
		t.Fatal("new identity not committed")
	}
	if err := h.Check(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRelayPairNoALPNSendsNoCode(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cert, err := tlscert.Ensure(privateIdentityDir(t), []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewService(ln.Addr().String(), cert.Cert, mustRegistry(t, t.TempDir(), nil))
	if err != nil {
		t.Fatal(err)
	}
	i, err := s.Invite(HostKey{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func(ctx context.Context) {
		raw, err := ln.Accept()
		if err != nil {
			done <- -1
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(3 * time.Second))
		conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert.Cert}})
		if err := conn.HandshakeContext(ctx); err != nil {
			done <- -1
			return
		}
		b := make([]byte, 1)
		n, _ := conn.Read(b)
		done <- n
	}(t.Context())
	err = i.Pair(t.Context(), newTestIdentity(t))
	if !errors.Is(err, ErrIdentity) || <-done != 0 {
		t.Fatal("unexpected data sent to an unrelated service")
	}
}
