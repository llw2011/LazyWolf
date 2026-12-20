// Package relaycheck verifies that the two default relay connections from
// the website really terminate at this particular installer invocation.
package relaycheck

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"time"
)

const (
	controlPort = 39743
	devicePort  = 39744
	mediaType   = "application/octet-stream"
	peerHeader  = "X-LazyWolf-Peer"
	proofHeader = "X-LazyWolf-Confirm"
)

// Neither multicast nor private, carrier NAT, special-use, documentation
// and reserved ranges may be used as an outbound callback destination.
var special = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// IsPublic reports whether a canonical IPv4 address can be tested.
func IsPublic(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range special {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

type secret [sha256.Size]byte

// The HTTPS body is a fresh random key. It never crosses either TCP
// listener. Separate domains prevent echo, reflection and port swapping.
func (k *secret) mac(role string, port uint16, payload []byte) []byte {
	h := hmac.New(sha256.New, k[:])
	h.Write([]byte("lazywolf/relay-check/v1/" + role + "\x00"))
	h.Write(binary.BigEndian.AppendUint16(nil, port))
	h.Write(payload)
	return h.Sum(nil)
}

func (k *secret) challenge(port uint16) []byte {
	nonce := make([]byte, sha256.Size)
	rand.Read(nonce)
	return append(nonce, k.mac("website", port, nonce)...)
}

// Both endpoints relinquish accepted sockets immediately on cancellation,
// including any connection that has not sent a single byte yet.
func boundConn(ctx context.Context, c net.Conn) func() {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > time.Second {
		deadline = time.Now().Add(time.Second)
	}
	if c.SetDeadline(deadline) != nil {
		c.Close()
	}
	return func() {
		stop()
		c.Close()
	}
}
