package tunnel

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"lazywolf/internal/keys"
	"lazywolf/internal/wglog"
)

// MeshPeer is another LazyWolf device configured as a WireGuard peer for
// device-to-device UDP (hole punch). AllowedIP should be that device's /32.
// Endpoint may be invalid when not yet known; keepalives still run once set.
type MeshPeer struct {
	PublicKey keys.PublicKey
	AllowedIP netip.Prefix // typically tunnel_ip/32; invalid clears allowed IPs
	Endpoint  netip.AddrPort
	Keepalive int // seconds; 0 leaves wireguard-go default (off)
	// ConfirmOnly changes routing after authentication. WireGuard may have
	// learned a newer NAT mapping since the controller read the endpoint.
	ConfirmOnly bool
}

// UpsertMeshPeer adds or updates one device peer without touching the server peer.
func (t *Tunnel) UpsertMeshPeer(p MeshPeer) error {
	if t == nil || t.dev == nil {
		return fmt.Errorf("client: tunnel not running")
	}
	if p.PublicKey.IsZero() || p.PublicKey == t.srvKey {
		return fmt.Errorf("client: invalid mesh peer key")
	}
	started := time.Now()
	replacing := !p.AllowedIP.IsValid() && t.dev.LookupPeer(device.NoisePublicKey(p.PublicKey)) != nil
	b := make([]byte, 0, 256)
	b = append(b, "public_key="...)
	b = hex.AppendEncode(b, p.PublicKey[:])
	if p.ConfirmOnly {
		b = append(b, "\nupdate_only=true"...)
	}
	b = append(b, "\nreplace_allowed_ips=true\n"...)
	if p.AllowedIP.IsValid() {
		b = fmt.Appendf(b, "allowed_ip=%s\n", p.AllowedIP.Masked())
	}
	if p.Endpoint.IsValid() && !p.ConfirmOnly {
		b = fmt.Appendf(b, "endpoint=%s\n", p.Endpoint)
	}
	if p.Keepalive > 0 {
		b = fmt.Appendf(b, "persistent_keepalive_interval=%d\n", p.Keepalive)
	}
	err := t.dev.IpcSet(string(b))
	clear(b)
	if err != nil {
		return fmt.Errorf("client: mesh peer: %s", wglog.ScrubKeys(err.Error()))
	}
	t.mesh.set(p.PublicKey, p.AllowedIP)
	if !p.AllowedIP.IsValid() && p.Endpoint.IsValid() {
		// A keepalive on an existing session does not force a new
		// handshake. A new candidate needs proof even during a rekey.
		if peer := t.dev.LookupPeer(device.NoisePublicKey(p.PublicKey)); peer != nil {
			_ = peer.SendHandshakeInitiation(false)
			if replacing {
				t.mesh.retryCandidate(p.PublicKey, p.Endpoint, started)
			}
		}
	}
	return nil
}

// ClearMeshPeerRoute removes AllowedIPs for a mesh peer so traffic to that
// IP falls through to the server peer (hub). The peer and endpoint stay so
// keepalives can still complete a hole punch.
func (t *Tunnel) ClearMeshPeerRoute(pub keys.PublicKey) error {
	if t == nil || t.dev == nil {
		return fmt.Errorf("client: tunnel not running")
	}
	if pub.IsZero() || pub == t.srvKey {
		return fmt.Errorf("client: invalid mesh peer key")
	}
	b := make([]byte, 0, 128)
	b = append(b, "public_key="...)
	b = hex.AppendEncode(b, pub[:])
	b = append(b, "\nupdate_only=true\nreplace_allowed_ips=true\n"...)
	err := t.dev.IpcSet(string(b))
	clear(b)
	if err != nil {
		return fmt.Errorf("client: clear mesh route: %s", wglog.ScrubKeys(err.Error()))
	}
	t.mesh.set(pub, netip.Prefix{})
	return nil
}

// SetMeshPeerEndpoint updates only the UDP endpoint used for hole punching.
func (t *Tunnel) SetMeshPeerEndpoint(pub keys.PublicKey, ep netip.AddrPort) error {
	if t == nil || t.dev == nil {
		return fmt.Errorf("client: tunnel not running")
	}
	if pub.IsZero() || pub == t.srvKey || !ep.IsValid() {
		return fmt.Errorf("client: invalid mesh endpoint")
	}
	b := make([]byte, 0, 160)
	b = append(b, "public_key="...)
	b = hex.AppendEncode(b, pub[:])
	b = fmt.Appendf(b, "\nupdate_only=true\nendpoint=%s\n", ep)
	err := t.dev.IpcSet(string(b))
	clear(b)
	if err != nil {
		return fmt.Errorf("client: mesh endpoint: %s", wglog.ScrubKeys(err.Error()))
	}
	return nil
}

// RemoveMeshPeer drops a device peer entirely.
func (t *Tunnel) RemoveMeshPeer(pub keys.PublicKey) error {
	if t == nil || t.dev == nil {
		return fmt.Errorf("client: tunnel not running")
	}
	if pub.IsZero() || pub == t.srvKey {
		return fmt.Errorf("client: invalid mesh peer key")
	}
	b := make([]byte, 0, 96)
	b = append(b, "public_key="...)
	b = hex.AppendEncode(b, pub[:])
	b = append(b, "\nremove=true\n"...)
	err := t.dev.IpcSet(string(b))
	clear(b)
	if err != nil {
		return fmt.Errorf("client: remove mesh peer: %s", wglog.ScrubKeys(err.Error()))
	}
	t.mesh.set(pub, netip.Prefix{})
	return nil
}

// MeshPeerLive reports the last handshake and current endpoint for a mesh peer.
func (t *Tunnel) MeshPeerLive(pub keys.PublicKey) (hs time.Time, ep netip.AddrPort, ok bool) {
	if t == nil || t.dev == nil || pub.IsZero() || pub == t.srvKey {
		return time.Time{}, netip.AddrPort{}, false
	}
	var buf bytes.Buffer
	buf.Grow(1024)
	if err := t.dev.IpcGetOperation(&buf); err != nil {
		clear(buf.Bytes()[:buf.Cap()])
		return time.Time{}, netip.AddrPort{}, false
	}
	defer clear(buf.Bytes()[:buf.Cap()])
	want := hex.EncodeToString(pub[:])
	var cur bool
	var hsSec, hsNsec int64
	rest := buf.Bytes()
	for len(rest) > 0 {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte{'\n'})
		kb, vb, _ := bytes.Cut(line, []byte{'='})
		switch string(kb) {
		case "public_key":
			if cur {
				if hsSec != 0 || hsNsec != 0 {
					hs = time.Unix(hsSec, hsNsec)
				}
				return hs, ep, true
			}
			cur = string(vb) == want
			hsSec, hsNsec = 0, 0
			ep = netip.AddrPort{}
		case "endpoint":
			if cur {
				if ap, err := netip.ParseAddrPort(string(vb)); err == nil {
					ep = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				}
			}
		case "last_handshake_time_sec":
			if cur {
				hsSec, _ = strconv.ParseInt(string(vb), 10, 64)
			}
		case "last_handshake_time_nsec":
			if cur {
				hsNsec, _ = strconv.ParseInt(string(vb), 10, 64)
			}
		}
	}
	if cur {
		if hsSec != 0 || hsNsec != 0 {
			hs = time.Unix(hsSec, hsNsec)
		}
		return hs, ep, true
	}
	return time.Time{}, netip.AddrPort{}, false
}

// NudgeMeshPeer sends a keepalive to trigger NAT hole punching toward the peer.
func (t *Tunnel) NudgeMeshPeer(pub keys.PublicKey) {
	if t == nil || t.dev == nil || pub.IsZero() || pub == t.srvKey {
		return
	}
	if peer := t.dev.LookupPeer(device.NoisePublicKey(pub)); peer != nil {
		peer.SendKeepalive()
	}
}
