package relaycheck

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	maxConcurrent = 12
	perSecond     = 8
	maxPeers      = 128
	cooldown      = 5 * time.Second
)

type handler struct {
	dial func(context.Context, string, string) (net.Conn, error)
	mu   sync.Mutex
	next map[netip.Addr]time.Time
	end  time.Time
	rate int
	busy int
}

// NewHandler is exclusively for the website's private loopback listener.
// Its reverse proxy MUST replace X-LazyWolf-Peer with the trusted source
// of the original TLS connection, never append or forward a client header.
func NewHandler() http.Handler {
	return &handler{dial: (&net.Dialer{}).DialContext, next: make(map[netip.Addr]time.Time)}
}

func (h *handler) admit(ip netip.Addr, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !now.Before(h.end) {
		h.rate, h.end = 0, now.Add(time.Second)
		for p, expiry := range h.next {
			if !now.Before(expiry) {
				delete(h.next, p)
			}
		}
	}
	if h.busy >= maxConcurrent || h.rate >= perSecond || len(h.next) >= maxPeers || now.Before(h.next[ip]) {
		return false
	}
	h.next[ip] = now.Add(cooldown)
	h.rate++
	h.busy++
	return true
}

func (h *handler) release() {
	h.mu.Lock()
	h.busy--
	h.mu.Unlock()
}

func single(header http.Header, name string) string {
	if values := header.Values(name); len(values) == 1 {
		return values[0]
	}
	return ""
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, no-transform")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	origin, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || origin.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) ||
		r.Host != "lw-reach.local" || r.Method != http.MethodPost || r.RequestURI != "/check" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	peer, err := netip.ParseAddr(single(r.Header, peerHeader))
	proof := single(r.Header, proofHeader)
	if err != nil || !IsPublic(peer) || len(proof) != 2*sha256.Size ||
		single(r.Header, "Content-Type") != mediaType || r.ContentLength != sha256.Size ||
		len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Trailer) != 0 || r.Body == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	raw, err := io.ReadAll(io.LimitReader(r.Body, sha256.Size+1))
	if err != nil || len(raw) != sha256.Size || ctx.Err() != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	key := (*secret)(raw)
	// Bind the request to the exit the installer just observed. This is
	// only a comparison: the client never supplies a destination.
	want := hex.EncodeToString(key.mac("exit", 0, peer.AsSlice()))
	if !hmac.Equal([]byte(want), []byte(proof)) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	if !h.admit(peer, time.Now()) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	defer h.release()
	callback, stop := context.WithTimeout(ctx, 1600*time.Millisecond)
	defer stop()
	var control, device bool
	var calls sync.WaitGroup
	calls.Go(func() { control = h.verify(callback, peer, controlPort, key) })
	calls.Go(func() { device = h.verify(callback, peer, devicePort, key) })
	calls.Wait()
	if ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var mask byte
	if control {
		mask |= 1
	}
	if device {
		mask |= 2
	}
	w.Header().Set("Content-Type", mediaType)
	_, _ = w.Write(append([]byte{mask}, key.mac("result", 0, []byte{mask})...))
}

func (h *handler) verify(ctx context.Context, ip netip.Addr, port uint16, key *secret) bool {
	c, err := h.dial(ctx, "tcp4", netip.AddrPortFrom(ip, port).String())
	if err != nil {
		return false
	}
	defer boundConn(ctx, c)()
	challenge := key.challenge(port)
	if _, err := c.Write(challenge); err != nil {
		return false
	}
	var answer [sha256.Size]byte
	_, err = io.ReadFull(c, answer[:])
	return err == nil && hmac.Equal(answer[:], key.mac("installer", port, challenge)) && ctx.Err() == nil
}
