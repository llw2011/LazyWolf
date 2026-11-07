package engine

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

// snapshot is an immutable authorization view built from one
// store.EngineView. It is published through an atomic.Pointer and never
// modified afterwards, so the per-flow check takes no locks.
type snapshot struct {
	gen        uint64
	serverIP   netip.Addr
	devices    map[netip.Addr]*devEntry // active devices with a PSK, by tunnel IP
	byID       map[string]*devEntry
	byPub      map[keys.PublicKey]*devEntry
	services   map[svcKey]*svcEntry
	serviceIDs map[string]bool     // existing services, including those with no grants
	vips       map[netip.Addr]bool // every service virtual IP (added to the NIC)
	grants     map[grantKey]bool
}

type devEntry struct {
	id, name string
	ip       netip.Addr
	pub      keys.PublicKey
}

type svcEntry struct {
	id, name   string
	vip        netip.Addr
	port       uint16
	proto      store.Proto
	dial       string // host:port actually dialed
	local      bool   // target is this host, dialed via 127.0.0.1
	strict     bool   // login-type: strict new-flow rate limit (store.Service.LoginProtected)
	httpCompat bool   // explicitly enabled HTTP authority/origin translation
	// fallback is the configured host:port of a local target whose host
	// is not 127.0.0.1/localhost (e.g. this host's LAN IP); it is dialed
	// when 127.0.0.1 refuses, for services bound only to that address.
	fallback string
}

type svcKey struct {
	vip   netip.Addr
	port  uint16
	proto store.Proto
}

type grantKey struct{ dev, svc string }

// Deny reasons (also used in logs).
const (
	denyUnknownSource = "unknown source (no active device with this tunnel IP)"
	denyNoService     = "no service at this address/port/proto"
	denyNoAddress     = "no service at this address" // unused virtual IP in the service range
	denyNotGranted    = "service not granted to this device"
)

type decision struct {
	dev    *devEntry
	svc    *svcEntry
	reason string // empty when allowed
}

func (d decision) ok() bool { return d.reason == "" }

// authorize is the per-flow check: source tunnel IP → active device →
// service at (dst, port, proto) → grant.
func (s *snapshot) authorize(src, dst netip.Addr, port uint16, proto store.Proto) decision {
	dev := s.devices[src.Unmap()]
	if dev == nil {
		return decision{reason: denyUnknownSource}
	}
	svc := s.services[svcKey{dst.Unmap(), port, proto}]
	if svc == nil {
		if !s.vips[dst.Unmap()] && dst.Unmap() != s.serverIP {
			return decision{dev: dev, reason: denyNoAddress}
		}
		return decision{dev: dev, reason: denyNoService}
	}
	if !s.grants[grantKey{dev.id, svc.id}] {
		return decision{dev: dev, svc: svc, reason: denyNotGranted}
	}
	return decision{dev: dev, svc: svc}
}

// buildSnapshot derives a snapshot from v. Pending and revoked devices,
// and active devices without a PSK, are not peers and are never
// authorized. isLocal decides which targets are this host.
func buildSnapshot(v *store.EngineView, serverIP netip.Addr, isLocal func(string) bool) *snapshot {
	s := &snapshot{
		gen:        v.Generation,
		serverIP:   serverIP,
		devices:    map[netip.Addr]*devEntry{},
		byID:       map[string]*devEntry{},
		byPub:      map[keys.PublicKey]*devEntry{},
		services:   map[svcKey]*svcEntry{},
		serviceIDs: map[string]bool{},
		vips:       map[netip.Addr]bool{},
		grants:     map[grantKey]bool{},
	}
	for _, d := range v.Devices {
		if d.Status != store.StatusActive {
			continue
		}
		if _, ok := v.PSKs[d.ID]; !ok {
			continue
		}
		pub, err := keys.ParsePublicKey(d.PublicKey)
		if err != nil || pub.IsZero() {
			continue // validated by the store; defensive
		}
		e := &devEntry{id: d.ID, name: d.Name, ip: d.TunnelIP.Addr(), pub: pub}
		s.devices[e.ip] = e
		s.byID[e.id] = e
		s.byPub[pub] = e
	}
	for _, sv := range v.Services {
		s.serviceIDs[sv.ID] = true
		e := &svcEntry{id: sv.ID, name: sv.Name, vip: sv.VirtualIP, port: sv.Port, proto: sv.Proto, httpCompat: sv.HTTPCompat}
		host, port := sv.TargetHost, strconv.Itoa(int(sv.TargetPort))
		if sv.HTTPCompat {
			host = strings.Trim(host, "[]")
		}
		if isLocal(host) {
			if !plainLoopback(host) {
				e.fallback = net.JoinHostPort(strings.Trim(host, "[]"), port)
			}
			host, e.local = "127.0.0.1", true
		}
		e.dial = net.JoinHostPort(host, port)
		e.strict, _ = sv.LoginProtected(e.local) // by TargetPort, not the exposed port
		s.services[svcKey{sv.VirtualIP, sv.Port, sv.Proto}] = e
		s.vips[sv.VirtualIP] = true
	}
	for _, g := range v.Grants {
		s.grants[grantKey{g.DeviceID, g.ServiceID}] = true
	}
	return s
}

// plainLoopback reports whether a local target host already means
// 127.0.0.1 (or cannot be dialed itself), so no fallback is needed.
func plainLoopback(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil {
		return false // host name of this computer: worth a fallback
	}
	a = a.Unmap()
	return a == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || a.IsUnspecified()
}

// localDetector reports whether a service target host is this machine:
// "localhost", a loopback address, an address of a local interface, or
// this computer's host name. Such targets are dialed via 127.0.0.1 so that
// server-side login protection never bans the host's LAN address. Interface addresses
// are read once per Sync (store change), not polled.
// LocalTargetDetector returns the check the engine uses to decide whether
// a service target host is this machine (for doctor).
func LocalTargetDetector() func(host string) bool { return localDetector() }

func localDetector() func(string) bool {
	ips := map[netip.Addr]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				ips[p.Addr().Unmap()] = true
			}
		}
	}
	hostname, _ := os.Hostname()
	hostname = strings.ToLower(hostname)
	return func(host string) bool {
		h := strings.ToLower(strings.TrimSuffix(host, "."))
		if h == "localhost" || (hostname != "" && (h == hostname || strings.HasPrefix(h, hostname+"."))) {
			return true
		}
		a, err := netip.ParseAddr(strings.Trim(h, "[]"))
		if err != nil {
			return false
		}
		a = a.Unmap()
		return a.IsLoopback() || a.IsUnspecified() || ips[a]
	}
}
