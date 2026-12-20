// Package engine is LazyWolf's embedded WireGuard server in "service proxy"
// mode: wireguard-go terminates the tunnel inside the process
// and hands decrypted IP packets to a user-space gVisor netstack. Nothing
// is installed on the host: no wintun adapter, no IP forwarding, no routes,
// no UAPI listener.
//
// Addressing: the netstack NIC owns the server address (the
// first host of the device CIDR, 10.66.66.1) and every registered service
// virtual IP (service CIDR, 10.66.67.0/24). gVisor answers ICMP echo for
// those addresses natively; a ping only proves the tunnel and the netstack
// work, not that the real target is up. Clients' AllowedIPs only ever
// contain the service CIDR (plus the server address for DNS), never real
// LAN addresses. The NIC is promiscuous (with spoofing) so that TCP/UDP to
// an unused address of the service CIDR still reaches the forwarders: it
// is denied as "no service at this address" (TCP gets a RST, as for a
// wrong port, so clients fail fast instead of timing out; UDP is dropped),
// logged once per source, address and protocol per interval. A filter in
// front of the netstack (Engine.acceptInbound) admits only the server
// address, TCP/UDP to the service CIDR and other traffic to configured
// virtual IPs; everything else (no ping reply from unused addresses, other
// devices, LAN or internet addresses a full-tunnel client routes in) is
// dropped silently.
//
// Flows: gVisor TCP and UDP forwarders catch every new flow. Each one is
// authorized against an immutable snapshot (see snapshot) loaded with one
// atomic pointer read, no locks: source tunnel IP → active device →
// service at (virtual IP, port, proto) → grant. The source address is
// trustworthy because wireguard-go drops inbound packets whose source is
// not in the sending peer's AllowedIPs, and each peer's AllowedIPs is its
// own /32. Unauthorized TCP gets a RST, unauthorized UDP is dropped.
// Limits (all per device, refused with one warning per cooldown): new
// flows per login-type service (login_protect, or by default a target on
// this host whose target port is a login port; see Config.RateMax), DNS
// queries, and live flows in total.
// Authorized flows are dialed with net.Dial from this process (targets on
// this host via 127.0.0.1) and spliced both ways.
//
// DNS: TCP and UDP port 53 on the server address are forwarded to the
// configured upstream, or the first system resolver found at start; only
// active devices may use it. No caching, no rewriting.
//
// Local fallback: a TCP target on this host whose configured address is
// not 127.0.0.1/localhost (e.g. this host's LAN IP) is dialed at that
// address when 127.0.0.1 refuses, for services that listen only there.
//
// Changes: Sync rebuilds the snapshot from the store, applies peer
// additions/removals with in-process IpcSet, adds/removes service
// addresses on the NIC and closes every live flow that the new snapshot no
// longer authorizes (revoked device, removed grant or service). The store
// calls Sync after each change (store.OnChange), so it is event driven.
//
// Peers: Status reads each peer's endpoint (the remote UDP address its
// last authenticated packet came from), handshake time and counters from
// wireguard-go with in-process IpcGet on request. wireguard-go has no
// handshake event, so the UDP bind reports each source address it has not
// seen before, for handshake initiations and transport data only; that
// schedules a coalesced, delayed status read (and one re-check) which
// logs a peer's first handshake of this run and later endpoint changes
// (at most one change line per device per minute). No polling; keys are
// never logged.
//
// The netstack TUN, the UDP bind and the wireguard-go logger adapter live
// in internal/wgnet, shared with LazyWolf's client mode.
//
// Not in this package yet: client-side re-resolution of the
// Endpoint by matching wireguard-go's "Handshake did not complete" log line
// is for LazyWolf's own client in the public-network phase and is not part
// of the server engine. Optional bounded event delivery lets the host write
// JSONL audit and connection records without blocking the forwarding path;
// full queues and noncanonical legacy IDs are counted and must be surfaced.
package engine
