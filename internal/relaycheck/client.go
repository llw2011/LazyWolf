package relaycheck

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// CheckWhenReady reserves both ports for the official installer. The optional
// ready callback must observe its context and return "" to start the check.
// The four-second network budget starts only after that confirmation.
func CheckWhenReady(ctx context.Context, transport http.RoundTripper, endpoint string, expected netip.Addr,
	ready func(context.Context) string) string {
	return check(ctx, transport, endpoint, expected, ready, listenPort)
}

func listenPort(ctx context.Context, port uint16) (net.Listener, error) {
	cfg := net.ListenConfig{Control: ExclusiveSocket}
	return cfg.Listen(ctx, "tcp4", "0.0.0.0:"+strconv.Itoa(int(port)))
}

func waitForReady(ctx context.Context, ready func(context.Context) string) string {
	if ready == nil {
		return ""
	}
	wait, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	// Even an unresponsive UI must not leave the listeners open indefinitely.
	done := make(chan string, 1)
	go func() { done <- ready(wait) }()
	var result string
	select {
	case result = <-done:
	case <-wait.Done():
	}
	switch wait.Err() {
	case context.DeadlineExceeded:
		return "expired"
	case context.Canceled:
		return "cancelled"
	}
	switch result {
	case "", "cancelled", "expired", "firewall":
		return result
	default:
		return "unknown"
	}
}

func check(ctx context.Context, transport http.RoundTripper, endpoint string, expected netip.Addr, ready func(context.Context) string,
	listen func(context.Context, uint16) (net.Listener, error)) string {
	if transport == nil || !IsPublic(expected) || ctx.Err() != nil {
		return "unknown"
	}
	if t, ok := transport.(*http.Transport); ok &&
		(t == nil || t.Proxy != nil || t.TLSClientConfig != nil && t.TLSClientConfig.InsecureSkipVerify) {
		return "unknown"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil ||
		req.URL.Fragment != "" || req.URL.RawQuery != "" || req.URL.ForceQuery {
		return "unknown"
	}
	// Reserve both ports before asking the website to connect. Never attach
	// to or interrupt an existing listener, including an installed relay.
	control, err := listen(ctx, controlPort)
	if err != nil {
		return "busy"
	}
	device, err := listen(ctx, devicePort)
	if err != nil {
		control.Close()
		return "busy"
	}
	var workers sync.WaitGroup
	defer func() {
		control.Close()
		device.Close()
		workers.Wait()
	}()
	// No Accept, challenge key, or website request while Windows is waiting
	// for the user. Keep the same exclusive sockets for the entire check.
	if status := waitForReady(ctx, ready); status != "" {
		return status
	}
	if ctx.Err() != nil {
		return "cancelled"
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var key secret
	rand.Read(key[:])
	req = req.WithContext(ctx)
	req.Body = io.NopCloser(bytes.NewReader(key[:]))
	req.ContentLength = int64(len(key))
	req.Header.Set("User-Agent", "")
	req.Header.Set("Content-Type", mediaType)
	req.Header.Set(proofHeader, hex.EncodeToString(key.mac("exit", 0, expected.AsSlice())))

	var seen, exhausted atomic.Uint32
	var misrouted atomic.Bool
	accept := func(l net.Listener, port, otherPort uint16, bit uint32) {
		// One idle or invalid connection should not disable the real test.
		// Bound both the number of connections and their individual lifetime.
		for range 8 {
			conn, err := l.Accept()
			if err != nil {
				break
			}
			workers.Go(func() {
				defer boundConn(ctx, conn)()
				var challenge [2 * sha256.Size]byte
				if _, err := io.ReadFull(conn, challenge[:]); err != nil || ctx.Err() != nil {
					return
				}
				nonce, proof := challenge[:sha256.Size], challenge[sha256.Size:]
				if !hmac.Equal(proof, key.mac("website", port, nonce)) {
					// A valid challenge for the other port identifies a bad
					// mapping. Never answer it or count it as a success.
					if hmac.Equal(proof, key.mac("website", otherPort, nonce)) {
						misrouted.Store(true)
					}
					return
				}
				if seen.Or(bit)&bit != 0 {
					return
				}
				if _, err := conn.Write(key.mac("installer", port, challenge[:])); err == nil {
					// Let the website close first to avoid local TIME_WAIT.
					var b [1]byte
					_, _ = conn.Read(b[:])
				}
			})
		}
		exhausted.Or(bit)
	}
	workers.Go(func() { accept(control, controlPort, devicePort, 1) })
	workers.Go(func() { accept(device, devicePort, controlPort, 2) })
	// A single RoundTrip has no cookie jar and never follows a redirect.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return "unknown"
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return "cooldown"
	case http.StatusConflict:
		return "changed"
	}
	if resp.StatusCode != http.StatusOK || single(resp.Header, "Content-Type") != mediaType ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.Uncompressed {
		return "unknown"
	}
	reply, err := io.ReadAll(io.LimitReader(resp.Body, sha256.Size+2))
	if err != nil || len(reply) != 1+sha256.Size || ctx.Err() != nil ||
		!hmac.Equal(reply[1:], key.mac("result", 0, reply[:1])) {
		return "unknown"
	}
	// Only a callback authenticated here can produce a positive result.
	mask := uint32(reply[0])
	if mask > 3 || seen.Load() != mask || exhausted.Load()&^mask != 0 {
		return "unknown"
	}
	if misrouted.Load() {
		return "misrouted"
	}
	return [...]string{"blocked", "control", "device", "ok"}[mask]
}
