package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/devicecatalog"
)

// LaunchService contains only the fields needed by the user's launcher.
// IDs are bound to the target identity, never to a reusable listener port.
type LaunchService struct {
	ID, Name, Kind, Protocol, LocalAddress string
}

// IsWindowKind identifies grants that carry images, never a local endpoint.
func IsWindowKind(kind string) bool { return kind == "browser" || kind == "dashboard" }

// EnableCatalogServices gives the interactive desktop the same live set
// of explicitly granted applications as the Windows service.
func (o *RunOptions) EnableCatalogServices(r devicecatalog.Reply) {
	o.launchCatalog = &r
}

// Physical endpoints and device addresses are for the transport, never
// user-supplied launch targets on a catalog connection. Filter a copy only:
// do not rewrite a previously sealed service or imported user profile.
func listedForwards(forwards []Forward, catalog devicecatalog.Reply) []Forward {
	if len(forwards) == 0 || catalog.Validate() != nil {
		return nil
	}
	var out []Forward
	for _, fw := range forwards {
		if slices.ContainsFunc(catalog.Services, func(sv devicecatalog.Service) bool {
			return !sv.Browser && fw.Proto == sv.Proto && int(fw.Target.Port()) == sv.Port && fw.Target.Addr().String() == sv.VirtualIP
		}) {
			out = append(out, fw)
		}
	}
	return out
}

type launchTarget struct {
	id, name, proto string
	addr            netip.AddrPort
}

func (x launchTarget) key(purpose string) string {
	// Approval starts a new grant scope, even when the same app is granted
	// again. Keep historical identifiers stable for older servers.
	id := x.id
	if devicecatalog.ValidTarget(purpose) {
		id = purpose + "\x00" + id
	}
	h := sha256.Sum256([]byte(id + "\x00" + x.proto + "\x00" + x.addr.String()))
	return hex.EncodeToString(h[:16])
}

// ServiceKind is shared by the manual and background desktop launchers.
func ServiceKind(proto string, port uint16) string {
	if proto == "udp" {
		return "udp"
	}
	switch port {
	case 22:
		return "ssh"
	case 3389:
		return "rdp"
	case 443, 8443:
		return "https"
	case 80, 8000, 8080, 8081, 3000, 7860, 7861:
		return "http"
	}
	return "tcp"
}

func (t *Tunnel) launchTargets(r devicecatalog.Reply) []launchTarget {
	var out []launchTarget
	if t.profile.CatalogVersion == 0 {
		for i, fw := range t.fwds {
			n := strconv.Itoa(i + 1)
			out = append(out, launchTarget{"local:" + n, "本地服务 " + n, fw.Proto, fw.Target})
		}
		return out
	}
	if r.Validate() != nil {
		return nil
	}
	// Peers are for transport only. A device never implies a service,
	// including when a matching old manual forward still exists.
	for _, sv := range r.Services {
		ip, _ := netip.ParseAddr(sv.VirtualIP)
		proto := sv.Proto
		if sv.Browser {
			if t.opt.windowToken == nil {
				continue
			}
			proto = "window"
			if sv.Dashboard {
				// Bind the launch ID to the presentation and input policy too.
				proto = "dashboard"
			}
		}
		out = append(out, launchTarget{sv.ID, sv.Name, proto, netip.AddrPortFrom(ip, uint16(sv.Port))})
	}
	return out
}

type launchRow struct {
	service  LaunchService
	fw       *forwarder
	cancel   context.CancelFunc // nil for an existing, explicitly configured listener
	window   context.Context    // lifetime of this particular window grant
	windowID string
}

type launchSet struct {
	mu         sync.Mutex
	rows       []launchRow
	closed     bool
	generation uint64 // local ordering, independent of a server restart
}

func (l *launchSet) snapshot(fixed []*forwarder) ([]*forwarder, []LaunchService) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var items []LaunchService
	listeners := fixed[:len(fixed):len(fixed)]
	for _, row := range l.rows {
		if row.cancel != nil && row.fw != nil {
			listeners = append(listeners, row.fw)
		}
		items = append(items, row.service)
	}
	return listeners, items
}

func retireLaunch(rows []launchRow) {
	for _, row := range rows {
		if row.cancel == nil {
			continue
		}
		row.cancel()
		if row.window != nil {
			continue
		}
		if row.fw.udp != nil {
			row.fw.udp.close()
		} else {
			_ = row.fw.ln.Close()
		}
	}
}

func (l *launchSet) close() {
	l.mu.Lock()
	old := l.rows
	l.rows, l.closed = nil, true
	l.mu.Unlock()
	retireLaunch(old)
}

// CatalogReceiver captures the launch list before a one-shot, authenticated
// read for this tunnel. Any intervening push, newer read or close wins. A
// foreground refresh never changes routes, peers or the sharing policy.
func (t *Tunnel) CatalogReceiver() func(devicecatalog.Reply) {
	l := &t.launch
	l.mu.Lock()
	l.generation++
	current := l.generation
	l.mu.Unlock()
	return func(r devicecatalog.Reply) {
		if t.opt.launchCatalog == nil || t.profile.CatalogVersion != devicecatalog.Version || r.Validate() != nil {
			return
		}
		t.syncLaunchAt(r, &current)
	}
}

// Reconcile only on validated snapshots. Endpoint churn must not renumber a
// service or disconnect a running desktop. The sealed forwards remain owned
// by the original tunnel, even if a grant disappears from the launcher.
func (t *Tunnel) syncLaunch(r devicecatalog.Reply) {
	t.syncLaunchAt(r, nil)
}

func (t *Tunnel) syncLaunchAt(r devicecatalog.Reply, expected *uint64) {
	targets := t.launchTargets(r)
	l := &t.launch
	l.mu.Lock()
	if l.closed || t.ctx.Err() != nil || (expected != nil && l.generation != *expected) {
		l.mu.Unlock()
		return
	}
	l.generation++
	old := l.rows
	var rows []launchRow
	used := make(map[*forwarder]bool)
	windows := make(map[string]bool)
	available := MaxForwards - len(t.fwds)
	for _, x := range targets {
		if claimuri.LooksLikeClaim(x.name) || strings.Contains(x.name, "://") || strings.ContainsFunc(x.name, func(c rune) bool { return !unicode.IsPrint(c) }) {
			continue
		}
		f := Forward{Proto: x.proto, Target: x.addr, Listen: netip.MustParseAddrPort("127.0.0.1:1")}
		window := x.proto == "window" || x.proto == "dashboard"
		if window {
			f.Proto = "tcp" // check the reserved virtual target, never bind a listener
		}
		if t.profile.CheckForward(f, false) != nil {
			continue
		}
		key := x.key(r.Purpose)
		if window {
			row := launchRow{windowID: x.id}
			if i := slices.IndexFunc(old, func(prev launchRow) bool { return prev.window != nil && prev.service.ID == key }); i >= 0 {
				row = old[i]
			} else {
				row.window, row.cancel = context.WithCancel(t.ctx)
			}
			kind := "browser"
			if x.proto == "dashboard" {
				kind = "dashboard"
			}
			row.service = LaunchService{key, x.name, kind, "window", ""}
			rows = append(rows, row)
			windows[key] = true
			continue
		}
		kind := ServiceKind(x.proto, x.addr.Port())
		row := launchRow{}
		for _, fw := range t.fwds {
			// Never hand a browser a raw listener for a catalog HTTP grant:
			// it would share cookies with unrelated localhost applications.
			if kind == "http" && !fw.http {
				continue
			}
			if !used[fw] && fw.Listen.Addr() == f.Listen.Addr() && fw.Target == x.addr && fw.Proto == x.proto {
				row.fw = fw
				break
			}
		}
		if row.fw == nil {
			if available == 0 || (t.profile.CatalogVersion == 0 && kind != "http") {
				continue
			}
			if i := slices.IndexFunc(old, func(prev launchRow) bool { return prev.cancel != nil && prev.service.ID == key }); i >= 0 {
				row = old[i]
			} else {
				f.Listen = netip.MustParseAddrPort("127.0.0.1:0")
				fw, err := t.bindForward(f, kind == "http")
				if err != nil {
					continue
				}
				fw.lifetime, row.cancel = context.WithCancel(t.ctx)
				row.fw = fw
				t.runForward(fw)
			}
			available--
		}
		row.service = LaunchService{key, x.name, kind, x.proto, row.fw.Listen.String()}
		used[row.fw] = true
		rows = append(rows, row)
	}
	changed := !slices.EqualFunc(old, rows, func(a, b launchRow) bool { return a.service == b.service })
	l.rows = rows
	l.mu.Unlock()
	// Do not hold the launch lock while a UDP session synchronously notifies
	// the status writer, whose snapshots also take that lock.
	retireLaunch(slices.DeleteFunc(old, func(row launchRow) bool { return used[row.fw] || windows[row.service.ID] }))
	if changed {
		t.status.changed()
	}
}
