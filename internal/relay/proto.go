// Package relay holds the LazyWolf Relay Protocol (LWRP) v1 codec, the
// TLS stream client, and the embedded/external relay server. Path
// selection (which leg to use) is owned by higher layers.
package relay

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	// Magic is the 4-byte UDP datagram prefix. WireGuard message types
	// occupy the first byte values 1–4, so they never collide with 'L'.
	Magic = "LWRP"

	// Version is the LWRP protocol version carried in HELLO/WELCOME.
	Version = 1

	// ALPN is the TLS ALPN id for LWRP streams. nginx ssl_preread can
	// multiplex it with HTTPS on the same front-door port.
	ALPN = "lwrp"

	headerUDPSize   = 7 // magic(4) + type(1) + len(2 LE)
	headerFrameSize = 8 // type(1) + flags(1) + reserved(2) + len(4 BE)

	// MaxFramePayload is the largest TLS-frame payload (≤ 65536).
	MaxFramePayload = 65536
	// MaxCandidates is the most address candidates in one ADDR/PEER/HUB frame.
	MaxCandidates = 8

	TokenSize   = 16
	NonceSize   = 8
	MACSize     = 16
	CounterSize = 8

	// pingPayloadSize is nonce|counter|mac.
	pingPayloadSize = NonceSize + CounterSize + MACSize
	// punchPayloadSize is a fixed 64-byte punch datagram payload.
	punchPayloadSize = 64
)

// UDP message types (datagrams that begin with Magic).
const (
	UDPPing  uint8 = 1
	UDPPong  uint8 = 2
	UDPPunch uint8 = 3
)

// TLS frame types.
const (
	FrameHello   uint8 = 0x10
	FrameWelcome uint8 = 0x11
	FrameAddr    uint8 = 0x12
	FramePeer    uint8 = 0x13
	FrameHub     uint8 = 0x14
	FrameLeg     uint8 = 0x15
	FrameData    uint8 = 0x20
	FramePing    uint8 = 0x30
	FramePong    uint8 = 0x31
	FrameErr     uint8 = 0x7F
)

// Role values in HELLO.
const (
	RoleHub    uint8 = 0
	RoleDevice uint8 = 1
)

// Leg values in LEG.
const (
	LegUDP uint8 = 0
	LegTLS uint8 = 1
)

var (
	ErrShort         = errors.New("relay: short message")
	ErrBadMagic      = errors.New("relay: bad UDP magic")
	ErrBadLength     = errors.New("relay: length mismatch")
	ErrBadType       = errors.New("relay: unknown type")
	ErrBadMAC        = errors.New("relay: MAC mismatch")
	ErrReplay        = errors.New("relay: ping counter not advancing")
	ErrTooManyCands  = errors.New("relay: too many candidates")
	ErrBadCandidate  = errors.New("relay: bad candidate encoding")
	ErrPayloadTooBig = errors.New("relay: payload too large")
	ErrBadTokenSize  = errors.New("relay: token must be 16 bytes")
	ErrBadSecret     = errors.New("relay: secret must be 32 bytes")
	ErrBadAuth       = errors.New("relay: authentication failed")
	ErrTooMany       = errors.New("relay: too many devices")
)

// pingMACKeyLabel is mixed into the HMAC so a token cannot be reused as a
// key for a different LWRP construction.
var pingMACKeyLabel = []byte("lwrp-v1-ping")

// UDPMessage is a decoded LWRP UDP datagram (without the magic header).
type UDPMessage struct {
	Type    uint8
	Payload []byte
}

// EncodeUDP appends one LWRP UDP datagram to dst.
func EncodeUDP(dst []byte, typ uint8, payload []byte) []byte {
	if len(payload) > 0xffff {
		panic("relay: UDP payload exceeds u16")
	}
	dst = append(dst, Magic...)
	dst = append(dst, typ)
	var le [2]byte
	binary.LittleEndian.PutUint16(le[:], uint16(len(payload)))
	dst = append(dst, le[:]...)
	dst = append(dst, payload...)
	return dst
}

// ParseUDP decodes one LWRP UDP datagram. The returned payload aliases msg.
func ParseUDP(msg []byte) (UDPMessage, error) {
	if len(msg) < headerUDPSize {
		return UDPMessage{}, ErrShort
	}
	if string(msg[:4]) != Magic {
		return UDPMessage{}, ErrBadMagic
	}
	typ := msg[4]
	n := int(binary.LittleEndian.Uint16(msg[5:7]))
	if len(msg) != headerUDPSize+n {
		return UDPMessage{}, ErrBadLength
	}
	return UDPMessage{Type: typ, Payload: msg[headerUDPSize:]}, nil
}

// EncodePING builds a UDP PING payload: nonce[8] | counter u64 LE | mac[16].
//
// The TLS-issued token is the HMAC key and is never placed on the UDP wire.
// A monotonic counter (and server-side tracking of the last accepted value)
// stops a captured PING from rebinding the registered UDP source.
func EncodePING(nonce [NonceSize]byte, counter uint64, token []byte) ([]byte, error) {
	if len(token) != TokenSize {
		return nil, ErrBadTokenSize
	}
	out := make([]byte, pingPayloadSize)
	copy(out[:NonceSize], nonce[:])
	binary.LittleEndian.PutUint64(out[NonceSize:NonceSize+CounterSize], counter)
	mac := pingMAC(token, nonce, counter)
	copy(out[NonceSize+CounterSize:], mac[:])
	return out, nil
}

// VerifyPING checks the MAC and, when lastCounter is non-nil, that the
// counter is strictly greater than *lastCounter. On success and when
// lastCounter is non-nil, *lastCounter is updated to the accepted counter.
func VerifyPING(payload, token []byte, lastCounter *uint64) (nonce [NonceSize]byte, counter uint64, err error) {
	if len(token) != TokenSize {
		return nonce, 0, ErrBadTokenSize
	}
	if len(payload) != pingPayloadSize {
		return nonce, 0, ErrBadLength
	}
	copy(nonce[:], payload[:NonceSize])
	counter = binary.LittleEndian.Uint64(payload[NonceSize : NonceSize+CounterSize])
	want := pingMAC(token, nonce, counter)
	if !hmac.Equal(payload[NonceSize+CounterSize:], want[:]) {
		return nonce, 0, ErrBadMAC
	}
	if lastCounter != nil {
		if counter <= *lastCounter {
			return nonce, counter, ErrReplay
		}
		*lastCounter = counter
	}
	return nonce, counter, nil
}

func pingMAC(token []byte, nonce [NonceSize]byte, counter uint64) [MACSize]byte {
	var ctr [CounterSize]byte
	binary.LittleEndian.PutUint64(ctr[:], counter)
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(pingMACKeyLabel)
	_, _ = mac.Write(nonce[:])
	_, _ = mac.Write(ctr[:])
	sum := mac.Sum(nil)
	var out [MACSize]byte
	copy(out[:], sum[:MACSize])
	return out
}

// EncodePONG builds a PONG payload: nonce[8] | mapped candidate.
func EncodePONG(nonce [NonceSize]byte, mapped netip.AddrPort) ([]byte, error) {
	var out []byte
	out = append(out, nonce[:]...)
	out, err := AppendCandidate(out, mapped)
	return out, err
}

// ParsePONG reads a PONG payload.
func ParsePONG(payload []byte) (nonce [NonceSize]byte, mapped netip.AddrPort, err error) {
	if len(payload) < NonceSize {
		return nonce, mapped, ErrShort
	}
	copy(nonce[:], payload[:NonceSize])
	mapped, _, err = ParseCandidate(payload[NonceSize:])
	return nonce, mapped, err
}

// punchMACKeyLabel separates PUNCH MACs from PING MACs made with the same token.
var punchMACKeyLabel = []byte("lwrp-v1-punch")

// EncodePUNCH builds a 64-byte PUNCH payload: mac[16] | nonce[8] | pad.
// mac = HMAC-SHA256(token, "lwrp-v1-punch" | nonce) truncated to 16 bytes.
// The TLS-issued token is the HMAC key and is never placed on the UDP wire:
// an observer of a PUNCH must not learn the key that authenticates PING.
// Punch datagrams open NAT mappings; the peer discards them.
func EncodePUNCH(token []byte, nonce [NonceSize]byte) ([]byte, error) {
	if len(token) != TokenSize {
		return nil, ErrBadTokenSize
	}
	out := make([]byte, punchPayloadSize)
	mac := punchMAC(token, nonce)
	copy(out[:MACSize], mac[:])
	copy(out[MACSize:MACSize+NonceSize], nonce[:])
	return out, nil
}

// VerifyPUNCH checks the MAC of a PUNCH payload and returns its nonce.
// Verification is optional: the peer discards punches either way.
func VerifyPUNCH(payload, token []byte) (nonce [NonceSize]byte, err error) {
	if len(token) != TokenSize {
		return nonce, ErrBadTokenSize
	}
	if len(payload) != punchPayloadSize {
		return nonce, ErrBadLength
	}
	copy(nonce[:], payload[MACSize:MACSize+NonceSize])
	want := punchMAC(token, nonce)
	if !hmac.Equal(payload[:MACSize], want[:]) {
		return nonce, ErrBadMAC
	}
	return nonce, nil
}

func punchMAC(token []byte, nonce [NonceSize]byte) [MACSize]byte {
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(punchMACKeyLabel)
	_, _ = mac.Write(nonce[:])
	var out [MACSize]byte
	copy(out[:], mac.Sum(nil)[:MACSize])
	return out
}

// Frame is a decoded TLS-stream frame. Payload aliases the input buffer
// when returned from ParseFrame.
type Frame struct {
	Type    uint8
	Flags   uint8
	Payload []byte
}

// EncodeFrame appends one TLS-stream frame to dst.
func EncodeFrame(dst []byte, typ, flags uint8, payload []byte) ([]byte, error) {
	if len(payload) > MaxFramePayload {
		return dst, ErrPayloadTooBig
	}
	dst = append(dst, typ, flags, 0, 0)
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], uint32(len(payload)))
	dst = append(dst, be[:]...)
	dst = append(dst, payload...)
	return dst, nil
}

// ParseFrame decodes one TLS-stream frame. The returned payload aliases msg.
func ParseFrame(msg []byte) (Frame, error) {
	if len(msg) < headerFrameSize {
		return Frame{}, ErrShort
	}
	typ := msg[0]
	flags := msg[1]
	// msg[2:4] reserved, ignored
	n := int(binary.BigEndian.Uint32(msg[4:8]))
	if n > MaxFramePayload {
		return Frame{}, ErrPayloadTooBig
	}
	if len(msg) != headerFrameSize+n {
		return Frame{}, ErrBadLength
	}
	return Frame{Type: typ, Flags: flags, Payload: msg[headerFrameSize:]}, nil
}

// NodeID is the 8-byte LWRP node identity in HELLO/PEER/DATA{node_id}.
type NodeID = [8]byte

// SecretSize is the HELLO shared secret length.
const SecretSize = 32

// secretHashLabel is mixed into the stored secret hash so the raw secret
// cannot be confused with other SHA-256 constructions.
var secretHashLabel = []byte("lwrp-v1 secret")

// HashSecret returns sha256("lwrp-v1 secret" || secret) for constant-time
// comparison against a stored hash. The raw secret is never logged.
func HashSecret(secret []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(secretHashLabel)
	_, _ = h.Write(secret)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Hello is a decoded HELLO payload.
type Hello struct {
	Version uint8
	Role    uint8
	NodeID  NodeID
	Secret  []byte // exactly SecretSize; aliases input when from ParseHello
}

// EncodeHello builds a HELLO payload.
func EncodeHello(role uint8, nodeID NodeID, secret []byte) ([]byte, error) {
	if len(secret) != SecretSize {
		return nil, fmt.Errorf("%w: secret must be %d bytes", ErrBadSecret, SecretSize)
	}
	out := make([]byte, 1+1+8+SecretSize)
	out[0] = Version
	out[1] = role
	copy(out[2:10], nodeID[:])
	copy(out[10:], secret)
	return out, nil
}

// ParseHello decodes a HELLO payload. Secret aliases the input buffer.
func ParseHello(payload []byte) (Hello, error) {
	if len(payload) != 1+1+8+SecretSize {
		return Hello{}, ErrBadLength
	}
	var id NodeID
	copy(id[:], payload[2:10])
	return Hello{
		Version: payload[0],
		Role:    payload[1],
		NodeID:  id,
		Secret:  payload[10:],
	}, nil
}

// Welcome is a decoded WELCOME payload.
type Welcome struct {
	Version uint8
	UDPA    netip.AddrPort
	UDPB    netip.AddrPort
	Token   []byte // exactly TokenSize; aliases input when from ParseWelcome
}

// EncodeWelcome builds a WELCOME payload.
func EncodeWelcome(udpA, udpB netip.AddrPort, token []byte) ([]byte, error) {
	if len(token) != TokenSize {
		return nil, ErrBadTokenSize
	}
	out := []byte{Version}
	var err error
	out, err = AppendCandidate(out, udpA)
	if err != nil {
		return nil, err
	}
	out, err = AppendCandidate(out, udpB)
	if err != nil {
		return nil, err
	}
	out = append(out, token...)
	return out, nil
}

// ParseWelcome decodes a WELCOME payload. Token aliases the input buffer.
func ParseWelcome(payload []byte) (Welcome, error) {
	if len(payload) < 1 {
		return Welcome{}, ErrShort
	}
	ver := payload[0]
	a, rest, err := ParseCandidate(payload[1:])
	if err != nil {
		return Welcome{}, err
	}
	b, rest, err := ParseCandidate(rest)
	if err != nil {
		return Welcome{}, err
	}
	if len(rest) != TokenSize {
		return Welcome{}, ErrBadLength
	}
	return Welcome{Version: ver, UDPA: a, UDPB: b, Token: rest}, nil
}

// EncodeLeg builds a LEG payload (one byte).
func EncodeLeg(leg uint8) []byte { return []byte{leg} }

// ParseLeg reads a LEG payload.
func ParseLeg(payload []byte) (uint8, error) {
	if len(payload) != 1 {
		return 0, ErrBadLength
	}
	switch payload[0] {
	case LegUDP, LegTLS:
		return payload[0], nil
	default:
		return 0, ErrBadType
	}
}

// EncodeDataWithNode prepends node_id to a WireGuard datagram for the
// hub TLS leg (relay ↔ hub when the hub leg is TLS).
func EncodeDataWithNode(nodeID NodeID, wg []byte) []byte {
	out := make([]byte, 8+len(wg))
	copy(out[:8], nodeID[:])
	copy(out[8:], wg)
	return out
}

// ParseDataWithNode splits a hub-TLS DATA payload into node_id and datagram.
func ParseDataWithNode(payload []byte) (NodeID, []byte, error) {
	if len(payload) < 8 {
		return NodeID{}, nil, ErrShort
	}
	var id NodeID
	copy(id[:], payload[:8])
	return id, payload[8:], nil
}

// AppendCandidate appends one address candidate: family u8 | ip | port u16 BE.
func AppendCandidate(dst []byte, ap netip.AddrPort) ([]byte, error) {
	if !ap.IsValid() {
		return dst, ErrBadCandidate
	}
	addr := ap.Addr().Unmap()
	if addr.Is4() {
		dst = append(dst, 4)
		b := addr.As4()
		dst = append(dst, b[:]...)
	} else if addr.Is6() {
		dst = append(dst, 6)
		b := addr.As16()
		dst = append(dst, b[:]...)
	} else {
		return dst, ErrBadCandidate
	}
	var be [2]byte
	binary.BigEndian.PutUint16(be[:], ap.Port())
	dst = append(dst, be[:]...)
	return dst, nil
}

// ParseCandidate reads one candidate and returns the remainder.
func ParseCandidate(b []byte) (netip.AddrPort, []byte, error) {
	if len(b) < 1 {
		return netip.AddrPort{}, nil, ErrShort
	}
	switch b[0] {
	case 4:
		if len(b) < 1+4+2 {
			return netip.AddrPort{}, nil, ErrShort
		}
		var ip [4]byte
		copy(ip[:], b[1:5])
		port := binary.BigEndian.Uint16(b[5:7])
		return netip.AddrPortFrom(netip.AddrFrom4(ip), port), b[7:], nil
	case 6:
		if len(b) < 1+16+2 {
			return netip.AddrPort{}, nil, ErrShort
		}
		var ip [16]byte
		copy(ip[:], b[1:17])
		port := binary.BigEndian.Uint16(b[17:19])
		return netip.AddrPortFrom(netip.AddrFrom16(ip), port), b[19:], nil
	default:
		return netip.AddrPort{}, nil, fmt.Errorf("%w: family %d", ErrBadCandidate, b[0])
	}
}

// AppendCandidates appends up to MaxCandidates addresses.
func AppendCandidates(dst []byte, cands []netip.AddrPort) ([]byte, error) {
	if len(cands) > MaxCandidates {
		return dst, ErrTooManyCands
	}
	var err error
	for _, c := range cands {
		dst, err = AppendCandidate(dst, c)
		if err != nil {
			return dst, err
		}
	}
	return dst, nil
}

// ParseCandidates reads all candidates from b (at most MaxCandidates).
func ParseCandidates(b []byte) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for len(b) > 0 {
		if len(out) >= MaxCandidates {
			return nil, ErrTooManyCands
		}
		ap, rest, err := ParseCandidate(b)
		if err != nil {
			return nil, err
		}
		out = append(out, ap)
		b = rest
	}
	return out, nil
}
