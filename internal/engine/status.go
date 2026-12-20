package engine

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

// PeerStatus is the public runtime view of one WireGuard peer.
type PeerStatus struct {
	DeviceID      string
	Name          string
	TunnelIP      netip.Addr
	LastHandshake time.Time      // zero if none yet
	Endpoint      netip.AddrPort // remote UDP address of the peer's last authenticated packet; invalid if none
	RxBytes       uint64
	TxBytes       uint64
	Flows         int
}

// Status is a point-in-time view of the running engine. It holds no key
// material.
type Status struct {
	ListenPort   uint16
	DNSUpstream  netip.AddrPort // invalid if in-tunnel DNS is disabled
	Peers        []PeerStatus   // sorted by tunnel IP
	Flows        int            // all live flows
	RateWarnings []RateWarning  // most recent first; process-local and bounded
}

// Status reads the peer counters from wireguard-go (in-process IpcGet).
// The IpcGet text also contains the private key and PSKs: only the
// public_key, endpoint, handshake and byte-counter lines are parsed, and
// the buffer is cleared before returning. A peer's first handshake in
// this run and later endpoint changes are logged as a side effect (see
// peerlog.go).
func (e *Engine) Status() Status {
	st, _ := e.status()
	return st
}

func (e *Engine) status() (Status, int) {
	st, ok := e.readStatus()
	if !ok {
		return st, 0
	}
	return st, e.observePeers(st.Peers)
}

func (e *Engine) readStatus() (Status, bool) {
	st := Status{ListenPort: e.ListenPort(), DNSUpstream: e.dns, Flows: e.flows.count(""), RateWarnings: e.warnings.snapshot()}
	s := e.snap.Load()
	if s == nil {
		return st, false
	}
	var buf bytes.Buffer
	buf.Grow(1024 + 512*len(s.byPub)) // sized up front: no regrowth leaving key copies behind
	err := e.dev.IpcGetOperation(&buf)
	defer clear(buf.Bytes()[:buf.Cap()])
	if err != nil {
		return st, false
	}
	var cur *PeerStatus
	var hsSec, hsNsec int64
	flush := func() {
		if cur != nil {
			if hsSec != 0 || hsNsec != 0 {
				cur.LastHandshake = time.Unix(hsSec, hsNsec)
			}
			st.Peers = append(st.Peers, *cur)
		}
		cur, hsSec, hsNsec = nil, 0, 0
	}
	// Lines are sliced in place (no copies, no strings): only values of the
	// public keys below are ever converted.
	rest := buf.Bytes()
	for len(rest) > 0 {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte{'\n'})
		kb, vb, _ := bytes.Cut(line, []byte{'='})
		k := ""
		switch string(kb) { // compiler-optimized comparison, no allocation
		case "public_key", "endpoint", "last_handshake_time_sec", "last_handshake_time_nsec", "rx_bytes", "tx_bytes":
			k = string(kb)
		default:
			continue
		}
		v := string(vb)
		switch k {
		case "public_key":
			flush()
			var pub keys.PublicKey
			if b, err := hex.DecodeString(v); err == nil && len(b) == len(pub) {
				copy(pub[:], b)
				if d := s.byPub[pub]; d != nil {
					cur = &PeerStatus{DeviceID: d.id, Name: d.name, TunnelIP: d.ip, Flows: e.flows.count(d.id)}
				}
			}
		case "endpoint":
			if cur != nil {
				if ap, err := netip.ParseAddrPort(v); err == nil {
					cur.Endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				}
			}
		case "last_handshake_time_sec":
			hsSec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			hsNsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		}
	}
	flush()
	sort.Slice(st.Peers, func(i, j int) bool { return st.Peers[i].TunnelIP.Less(st.Peers[j].TunnelIP) })
	return st, true
}

// RunningSettings returns the settings the engine was started with (the
// ones in effect until restart).
func (e *Engine) RunningSettings() store.Settings {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	return e.startSet
}
