// Package wgnet holds the WireGuard plumbing shared by LazyWolf's server
// engine and its client mode: a gVisor channel-endpoint TUN (NetTun) for
// an in-process netstack, a minimal IPv4 UDP conn.Bind (UDPBind) with an
// optional "new source" hint for handshake initiations and transport data
// of plausible size, and a wireguard-go logger adapter that scrubs key
// material. No adapter, driver, route or UAPI listener is involved.
package wgnet
