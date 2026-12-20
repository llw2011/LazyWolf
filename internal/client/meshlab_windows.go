//go:build meshlab && windows

package client

import (
	"net/netip"

	"golang.zx2c4.com/wireguard/conn"

	"lazywolf/internal/keys"
)

// SetLabBindWrapper is available only in the standalone mesh lab.
func (o *RunOptions) SetLabBindWrapper(wrap func(conn.Bind) conn.Bind) {
	o.wrapBind = wrap
}

// LabEndpoint samples the authenticated peer after the data-path proof;
// endpoint roaming can happen after the initial route log was emitted.
func (t *Tunnel) LabEndpoint(pub keys.PublicKey) netip.AddrPort {
	t.mesh.mu.Lock()
	defer t.mesh.mu.Unlock()
	for _, st := range t.mesh.states {
		if st.pub != pub || !st.direct {
			continue
		}
		hs, ep, ok := t.core.Load().MeshPeerLive(pub)
		if ok && meshHandshakeConfirmsEndpoint(hs, st.addedAt) {
			return ep
		}
	}
	return netip.AddrPort{}
}
