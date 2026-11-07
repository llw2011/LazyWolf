package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"

	"lazywolf/internal/keys"
	"lazywolf/internal/wgnet"
)

// Peers are configured exclusively through wireguard-go's in-process
// IpcSetOperation with the text protocol below; the UAPI socket / named
// pipe is never opened. The text holds hex keys, so it is built in a
// []byte that the caller zeroes right after use and it is never logged.

// peerState is what the engine believes wireguard-go currently has for one
// peer. The PSK itself is not kept, only a fingerprint to detect changes.
type peerState struct {
	ip    netip.Addr
	pskFP [32]byte
}

func pskFingerprint(psk *keys.PresharedKey) [32]byte { return sha256.Sum256(psk[:]) }

// desiredPeers derives the peer set from a snapshot and the PSKs of the
// same store view: one peer per active device, AllowedIPs = its /32.
func desiredPeers(s *snapshot, psks map[string]keys.PresharedKey) map[keys.PublicKey]peerState {
	out := make(map[keys.PublicKey]peerState, len(s.devices))
	for _, d := range s.devices {
		psk, ok := psks[d.id]
		if !ok {
			continue
		}
		out[d.pub] = peerState{ip: d.ip, pskFP: pskFingerprint(&psk)}
	}
	return out
}

// peerDiff returns the peers to remove and the peers to add or update so
// that cur becomes want.
func peerDiff(cur, want map[keys.PublicKey]peerState) (remove, upsert []keys.PublicKey) {
	for pub := range cur {
		if _, ok := want[pub]; !ok {
			remove = append(remove, pub)
		}
	}
	for pub, w := range want {
		if c, ok := cur[pub]; !ok || c != w {
			upsert = append(upsert, pub)
		}
	}
	less := func(a, b keys.PublicKey) int { return slices.Compare(a[:], b[:]) }
	slices.SortFunc(remove, less)
	slices.SortFunc(upsert, less)
	return remove, upsert
}

func appendHexKey(b []byte, k []byte) []byte { return hex.AppendEncode(b, k) }

// appendInterfaceConfig appends the device-level lines.
func appendInterfaceConfig(b []byte, priv *keys.PrivateKey, port uint16) []byte {
	b = append(b, "private_key="...)
	b = appendHexKey(b, priv[:])
	b = append(b, "\nlisten_port="...)
	b = strconv.AppendUint(b, uint64(port), 10)
	return append(b, '\n')
}

// appendPeerRemove appends the lines removing one peer.
func appendPeerRemove(b []byte, pub keys.PublicKey) []byte {
	b = append(b, "public_key="...)
	b = appendHexKey(b, pub[:])
	return append(b, "\nremove=true\n"...)
}

// appendPeerUpsert appends the lines creating or updating one peer. The
// allowed IPs are replaced, never merged, so a peer can only ever source
// traffic from its own tunnel address.
func appendPeerUpsert(b []byte, pub keys.PublicKey, psk *keys.PresharedKey, ip netip.Addr) []byte {
	b = append(b, "public_key="...)
	b = appendHexKey(b, pub[:])
	b = append(b, "\npreshared_key="...)
	b = appendHexKey(b, psk[:])
	b = append(b, "\nreplace_allowed_ips=true\nallowed_ip="...)
	b = netip.PrefixFrom(ip, 32).AppendTo(b)
	return append(b, '\n')
}

// buildPeerConfig renders the IpcSet text for a diff. psks maps device ID
// to PSK (same store view as s).
func buildPeerConfig(remove, upsert []keys.PublicKey, want map[keys.PublicKey]peerState, s *snapshot, psks map[string]keys.PresharedKey) []byte {
	var b []byte
	for _, pub := range remove {
		b = appendPeerRemove(b, pub)
	}
	for _, pub := range upsert {
		dev := s.byPub[pub]
		if dev == nil {
			continue
		}
		psk := psks[dev.id]
		b = appendPeerUpsert(b, pub, &psk, want[pub].ip)
		psk.Zero()
	}
	return b
}

// scrub removes anything that looks like a hex or base64 WireGuard key
// from an error message before it is returned or logged.
func scrub(err error) error {
	if err == nil {
		return nil
	}
	return scrubbedError{msg: wgnet.ScrubKeys(err.Error())}
}

type scrubbedError struct{ msg string }

func (e scrubbedError) Error() string { return e.msg }

// peerSummary is a log-safe description of a peer change.
func peerSummary(s *snapshot, pub keys.PublicKey) string {
	if d := s.byPub[pub]; d != nil {
		return d.name + " (" + d.ip.String() + ")"
	}
	return "peer " + pub.String()[:8] + "..."
}
