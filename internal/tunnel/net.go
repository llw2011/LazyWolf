package tunnel

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// NetSource reports the local network: Watch calls changed (from any
// goroutine; the tunnel only arms a one-shot debounce timer, it never
// blocks) whenever the local address set may have changed, until stop is
// called; Addrs reads the current set. The tunnel keeps IPv4 only
// (NormalizeAddrs). A plain NetSource acts only on address-set changes;
// VersionedNetSource can also report meaningful same-address changes.
type NetSource interface {
	Watch(changed func()) (stop func(), err error)
	Addrs() ([]netip.Addr, error)
}

// VersionedNetSource marks meaningful platform network events, including
// changes whose IPv4 address set stays the same. Snapshot returns the set and
// event revision together; implementations must advance it on each event.
type VersionedNetSource interface {
	NetSource
	Snapshot() ([]netip.Addr, uint64, error)
}

// PushNet is a NetSource fed by the platform instead of read from the OS:
// Android's NetworkCallback passes available non-VPN network addresses with
// Set (netlink is restricted to apps there). Set with no address means
// "no network".
type PushNet struct {
	mu       sync.Mutex
	addrs    []netip.Addr
	changed  func()
	gen      uint64
	revision uint64
}

// NewPushNet starts with addrs (normalized).
func NewPushNet(addrs []netip.Addr) *PushNet {
	return &PushNet{addrs: NormalizeAddrs(addrs)}
}

// Set replaces the address set and signals a change to the watcher.
func (p *PushNet) Set(addrs []netip.Addr) {
	p.mu.Lock()
	p.addrs = NormalizeAddrs(addrs)
	p.revision++
	f := p.changed
	p.mu.Unlock()
	if f != nil {
		f()
	}
}

// Snapshot returns an atomic copy of the addresses and event revision.
func (p *PushNet) Snapshot() ([]netip.Addr, uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.addrs), p.revision, nil
}

// Addrs returns a copy of the current set.
func (p *PushNet) Addrs() ([]netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.addrs), nil
}

// Watch registers the one watcher (a later Watch replaces it). stop is
// idempotent and does not remove a later watcher.
func (p *PushNet) Watch(changed func()) (func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gen++
	g := p.gen
	p.changed = changed
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.gen == g {
			p.changed = nil
		}
	}, nil
}

// maxAddrList bounds ParseAddrList input (a phone has a handful).
const maxAddrList = 4096

// ParseAddrList parses a comma-separated address list as Android passes
// it ("" = none). Spaces around entries are ignored; any invalid entry
// fails the whole list, and so does an empty item ("a,,b", a trailing
// comma): Kotlin must build it with joinToString(","). IPv6 entries parse
// but NormalizeAddrs drops them.
func ParseAddrList(s string) ([]netip.Addr, error) {
	if len(s) > maxAddrList {
		return nil, fmt.Errorf("client: address list too long (%d bytes)", len(s))
	}
	out := []netip.Addr{}
	if strings.TrimSpace(s) == "" {
		return out, nil
	}
	for _, f := range strings.Split(s, ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(f))
		if err != nil {
			return nil, fmt.Errorf("client: address list: %v", err)
		}
		out = append(out, a)
	}
	return out, nil
}
