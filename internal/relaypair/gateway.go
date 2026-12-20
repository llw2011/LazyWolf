package relaypair

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"time"
)

// One Gateway per registry and public listener. No routing identifier from
// unauthenticated clients can select a different household or destination.
type Gateway struct {
	service  *Service
	binding  [32]byte
	incoming chan net.Conn
	streams  map[*tls.Conn]HostKey // under registry.mu
}

const (
	take  byte = 0x81
	taken byte = 0x82
)

var returnKeepalive = net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}

func entryBinding(addr string) [32]byte {
	return sha256.Sum256([]byte("lazywolf-entry-v1\x00" + addr))
}
func NewGateway(s *Service, public string) (*Gateway, error) {
	addr, err := Address(public)
	if err != nil || s == nil || addr == s.target.Address {
		return nil, ErrAddress
	}
	r := s.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gateway != nil || len(r.hosts) > 1 {
		return nil, ErrRejected
	}
	g := &Gateway{service: s, binding: entryBinding(addr), incoming: make(chan net.Conn), streams: make(map[*tls.Conn]HostKey)}
	r.gateway = g
	return g, nil
}

// Serve owns both listeners until shutdown. The public side only exchanges
// opaque TLS bytes with a home-initiated channel. No local application or
// admin listener is required on the relay.
func (g *Gateway) Serve(ctx context.Context, control, public net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { err := g.service.Serve(ctx, control); cancel(); done <- err }()
	stop := context.AfterFunc(ctx, func() { public.Close() })
	defer stop()
	var wg sync.WaitGroup
	var failure error
	waiting := make(chan struct{}, 24)
	for {
		client, err := public.Accept()
		if err != nil {
			if ctx.Err() == nil {
				failure = ErrUnavailable
			}
			break
		}
		select {
		case waiting <- struct{}{}:
			wg.Go(func() {
				defer func() { <-waiting }()
				wait := time.NewTimer(4 * time.Second)
				defer wait.Stop()
				select {
				case g.incoming <- client:
					return
				case <-ctx.Done():
				case <-wait.C:
				}
				client.Close()
			})
		default:
			client.Close()
		}
	}
	cancel()
	wg.Wait()
	if err := <-done; err != nil {
		return err
	}
	return failure
}

func (g *Gateway) disconnectLocked(key HostKey) {
	for conn, k := range g.streams {
		if k == key {
			conn.NetConn().Close()
		}
	}
}

// Online reports a currently authorized home connection, without counting
// a retiring session whose key was just replaced or revoked.
func (r *Registry) Online() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gateway != nil {
		for _, key := range r.gateway.streams {
			if r.hosts[key] {
				return true
			}
		}
	}
	return false
}

func (s *Service) attach(ctx context.Context, conn *tls.Conn, key HostKey, binding [32]byte) error {
	r := s.registry
	r.mu.Lock()
	g := r.gateway
	if g == nil || g.service != s || binding != g.binding || !r.hosts[key] || len(g.streams) >= 24 {
		r.mu.Unlock()
		_, _ = conn.Write([]byte{0})
		return ErrRejected
	}
	g.streams[conn] = key
	r.mu.Unlock()
	defer func() { r.mu.Lock(); delete(g.streams, conn); r.mu.Unlock() }()
	if tcp, ok := conn.NetConn().(*net.TCPConn); ok {
		_ = tcp.SetKeepAliveConfig(returnKeepalive)
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		return ErrUnavailable
	}
	if conn.SetDeadline(time.Time{}) != nil {
		return ErrUnavailable
	}
	// While idle a read detects a closed connection immediately. Only a
	// one-byte acknowledgement follows dispatch. No HTTP polling or replay.
	ack := make(chan bool, 1)
	go func() {
		var b [1]byte
		_, err := io.ReadFull(conn, b[:])
		ack <- err == nil && b[0] == taken
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ack:
		return ErrUnavailable
	case c := <-g.incoming:
		defer c.Close()
		if conn.SetDeadline(time.Now().Add(timeout)) != nil {
			return ErrUnavailable
		}
		if _, err := conn.Write([]byte{take}); err != nil || !<-ack {
			return ErrUnavailable
		}
		if conn.SetDeadline(time.Time{}) != nil {
			return ErrUnavailable
		}
		bridge(conn, c)
		return nil
	}
}

// Losing either side invalidates the entire stream. Never replay a partial
// request on a different connection, even after the home reconnects.
func bridge(conn *tls.Conn, client net.Conn) {
	done := make(chan struct{}, 2)
	copySide := func(dst, src net.Conn) { _, _ = io.Copy(dst, src); done <- struct{}{} }
	go copySide(conn, client)
	go copySide(client, conn)
	<-done
	conn.NetConn().Close()
	client.Close()
	<-done
}
