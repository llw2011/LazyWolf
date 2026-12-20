package relay

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestEncodeParseUDPRoundTrip(t *testing.T) {
	payload := []byte{1, 2, 3, 4}
	msg := EncodeUDP(nil, UDPPong, payload)
	got, err := ParseUDP(msg)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != UDPPong || !bytes.Equal(got.Payload, payload) {
		t.Fatalf("got type=%d payload=%v", got.Type, got.Payload)
	}
}

func TestParseUDPRejectsBadMagicAndLength(t *testing.T) {
	if _, err := ParseUDP([]byte("XXXX\x01\x00\x00")); err != ErrBadMagic {
		t.Fatalf("magic: %v", err)
	}
	bad := append([]byte(Magic), 1, 2, 0) // len=2 but no payload
	if _, err := ParseUDP(bad); err != ErrBadLength {
		t.Fatalf("length: %v", err)
	}
}

func TestPINGMACAndReplay(t *testing.T) {
	token := bytes.Repeat([]byte{0xab}, TokenSize)
	var nonce [NonceSize]byte
	copy(nonce[:], []byte("nonce-01"))

	p1, err := EncodePING(nonce, 1, token)
	if err != nil {
		t.Fatal(err)
	}
	msg := EncodeUDP(nil, UDPPing, p1)
	u, err := ParseUDP(msg)
	if err != nil {
		t.Fatal(err)
	}
	var last uint64
	n, c, err := VerifyPING(u.Payload, token, &last)
	if err != nil || c != 1 || n != nonce {
		t.Fatalf("verify1: n=%v c=%d err=%v", n, c, err)
	}
	// Exact replay of the same counter must fail.
	if _, _, err := VerifyPING(u.Payload, token, &last); err != ErrReplay {
		t.Fatalf("replay: %v", err)
	}
	// Wrong token fails the MAC.
	badTok := bytes.Repeat([]byte{0xcd}, TokenSize)
	if _, _, err := VerifyPING(u.Payload, badTok, nil); err != ErrBadMAC {
		t.Fatalf("bad mac: %v", err)
	}
	// Token must not appear in clear on the UDP wire.
	if bytes.Contains(msg, token) {
		t.Fatal("token appeared in UDP PING datagram")
	}
	p2, err := EncodePING(nonce, 2, token)
	if err != nil {
		t.Fatal(err)
	}
	if _, c, err := VerifyPING(p2, token, &last); err != nil || c != 2 || last != 2 {
		t.Fatalf("verify2: c=%d last=%d err=%v", c, last, err)
	}
}

func TestPONGCandidate(t *testing.T) {
	var nonce [NonceSize]byte
	copy(nonce[:], "abcdefgh")
	mapped := netip.MustParseAddrPort("127.0.0.1:51820")
	p, err := EncodePONG(nonce, mapped)
	if err != nil {
		t.Fatal(err)
	}
	n, ap, err := ParsePONG(p)
	if err != nil || n != nonce || ap != mapped {
		t.Fatalf("pong: n=%v ap=%v err=%v", n, ap, err)
	}
}

func TestPUNCHSize(t *testing.T) {
	token := bytes.Repeat([]byte{1}, TokenSize)
	var nonce [NonceSize]byte
	p, err := EncodePUNCH(token, nonce)
	if err != nil || len(p) != punchPayloadSize {
		t.Fatalf("len=%d err=%v", len(p), err)
	}
}

// TestPUNCHHidesToken checks that the TLS-issued token, which keys the PING
// MAC, never appears in a UDP PUNCH datagram, and that the PUNCH MAC verifies
// only with the right token and nonce.
func TestPUNCHHidesToken(t *testing.T) {
	token := make([]byte, TokenSize)
	for i := range token {
		token[i] = byte(0xa0 + i)
	}
	var nonce [NonceSize]byte
	copy(nonce[:], "punch-01")
	p, err := EncodePUNCH(token, nonce)
	if err != nil {
		t.Fatal(err)
	}
	msg := EncodeUDP(nil, UDPPunch, p)
	if len(p) != 64 {
		t.Fatalf("punch payload %d bytes, want 64", len(p))
	}
	if bytes.Contains(msg, token) {
		t.Fatal("token appeared in UDP PUNCH datagram")
	}
	got, err := VerifyPUNCH(p, token)
	if err != nil || got != nonce {
		t.Fatalf("verify: nonce=%x err=%v", got, err)
	}
	badTok := bytes.Repeat([]byte{0x5c}, TokenSize)
	if _, err := VerifyPUNCH(p, badTok); err != ErrBadMAC {
		t.Fatalf("wrong token: %v", err)
	}
	tampered := append([]byte(nil), p...)
	tampered[MACSize] ^= 0xff // change the nonce
	if _, err := VerifyPUNCH(tampered, token); err != ErrBadMAC {
		t.Fatalf("tampered nonce: %v", err)
	}
	// A PING MAC must not double as a PUNCH MAC (distinct labels).
	ping, err := EncodePING(nonce, 0, token)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ping[NonceSize+CounterSize:], p[:MACSize]) {
		t.Fatal("PUNCH MAC equals PING MAC for the same nonce")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte{9}, 100)
	msg, err := EncodeFrame(nil, FrameData, 0, payload)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseFrame(msg)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != FrameData || f.Flags != 0 || !bytes.Equal(f.Payload, payload) {
		t.Fatalf("frame=%+v", f)
	}
}

func TestFrameRejectsOversize(t *testing.T) {
	big := make([]byte, MaxFramePayload+1)
	if _, err := EncodeFrame(nil, FrameData, 0, big); err != ErrPayloadTooBig {
		t.Fatalf("encode: %v", err)
	}
}

func TestCandidatesIPv4IPv6(t *testing.T) {
	cands := []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:1"),
		netip.MustParseAddrPort("[::1]:2"),
	}
	b, err := AppendCandidates(nil, cands)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCandidates(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != cands[0] || got[1] != cands[1] {
		t.Fatalf("got %v", got)
	}
}

func TestCandidatesCap(t *testing.T) {
	var cands []netip.AddrPort
	for i := 0; i < MaxCandidates+1; i++ {
		cands = append(cands, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(i+1)))
	}
	if _, err := AppendCandidates(nil, cands); err != ErrTooManyCands {
		t.Fatalf("append: %v", err)
	}
}

func FuzzParseUDP(f *testing.F) {
	f.Add(EncodeUDP(nil, UDPPing, bytes.Repeat([]byte{1}, pingPayloadSize)))
	f.Add([]byte("LWRP"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, msg []byte) {
		_, _ = ParseUDP(msg)
	})
}

func FuzzParseFrame(f *testing.F) {
	msg, _ := EncodeFrame(nil, FrameData, 0, []byte("wg"))
	f.Add(msg)
	f.Add([]byte{0x20, 0, 0, 0, 0, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, msg []byte) {
		_, _ = ParseFrame(msg)
	})
}
