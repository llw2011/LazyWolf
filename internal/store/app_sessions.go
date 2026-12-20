package store

import (
	"net/netip"
	"slices"
	"sync"
)

// BeginAppSession is called after device authentication and stream
// upgrade. Session presence is a compatibility gate, never a grant. A
// reconnect can overlap the old socket until its read deadline expires.
func (s *Store) BeginAppSession(id string) func() {
	s.changeAppSession(id, 1)
	return sync.OnceFunc(func() { s.changeAppSession(id, -1) })
}

func (s *Store) changeAppSession(id string, delta int) {
	s.mu.Lock()
	if s.appSessions == nil {
		s.appSessions = make(map[string]int)
	}
	old := s.appSessions[id]
	next := old + delta
	if next > 0 {
		s.appSessions[id] = next
	} else {
		delete(s.appSessions, id)
	}
	if (old > 0) == (next > 0) {
		s.mu.Unlock()
		return
	}
	s.gen++
	s.refreshAppGenerationsLocked()
	hooks := slices.Clone(s.onChange)
	s.mu.Unlock()
	for _, fn := range hooks {
		fn()
	}
}

// Names, public endpoints and other devices do not identify a grant.
// Device tunnel addresses cannot be reassigned.
type appBinding struct {
	viewerPurpose, providerPurpose string
	vip                            netip.AddrPort
	host                           string
	targetPort                     uint16
	proto                          Proto
	httpCompat                     bool
	browserHTTPS                   bool
	browserCertSHA256              string
	browserAllowExpired            bool
}

type appGeneration struct {
	binding    appBinding
	since      uint64 // direct lease, requires both policy streams
	proxySince uint64 // VIP lease, also available to ordinary viewers
}

// WatchAppGrant subscribes only if the grant observed during admission is
// still current. Pass GrantGenerations[g] from the same EngineView used to
// select the application, never a fresh snapshot on behalf of an old session.
// Callers still authenticate the device and authorize the application type.
func (s *Store) WatchAppGrant(deviceID, serviceID string, expectedGeneration uint64) (revoked <-chan struct{}, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.watchGrantLocked(Grant{DeviceID: deviceID, ServiceID: serviceID}, expectedGeneration)
}

func (s *Store) watchGrantLocked(g Grant, expectedGeneration uint64) (<-chan struct{}, bool) {
	if expectedGeneration == 0 || s.appGenerations[g].proxySince != expectedGeneration || !s.activeViewerLocked(g.DeviceID) {
		return nil, false
	}
	if s.appWatches == nil {
		s.appWatches = make(map[Grant]chan struct{})
	}
	if s.appWatches[g] == nil {
		s.appWatches[g] = make(chan struct{})
	}
	return s.appWatches[g], true
}

// A host application can have a preassigned grant before device activation
// and retain the grant record after revocation. Neither allows a session.
func (s *Store) activeViewerLocked(id string) bool {
	i := s.st.deviceIndex(id)
	if s.stateUncertain || i < 0 || s.st.Devices[i].Status != StatusActive ||
		s.st.Devices[i].PublicKey == "" || s.broken[id] {
		return false
	}
	psk, ok := s.sec.psks[id]
	defer psk.Zero()
	return ok && !psk.IsZero()
}

// Close retired generations before publishing the next view. In particular
// a revoke followed immediately by a regrant cannot revive an old observer.
func (s *Store) replaceAppGenerationsLocked(next map[Grant]appGeneration) {
	for g, ch := range s.appWatches {
		if gen := next[g].proxySince; gen == 0 || gen != s.appGenerations[g].proxySince || !s.activeViewerLocked(g.DeviceID) {
			close(ch)
			delete(s.appWatches, g)
		}
	}
	s.appGenerations = next
}

// Update on every committed change, before notifying subscribers. A slow
// subscriber may see only the final snapshot of a revoke/regrant pair.
// Reuse the original generation only for grants continuously in force.
// A proxy can outlive a viewer's policy stream but not its provider's.
func (s *Store) refreshAppGenerationsLocked() {
	if s.stateUncertain || len(s.st.Grants) == 0 {
		s.replaceAppGenerationsLocked(nil)
		return
	}
	viewers, providers := s.appDevicesLocked()
	purposes := map[string]string{}
	for _, d := range s.st.Devices {
		purposes[d.ID] = d.Purpose
	}
	type candidate struct {
		binding  appBinding
		provider string
		direct   bool
	}
	apps := map[string]candidate{}
	for _, sv := range s.st.Services {
		if sv.IsFolder() {
			continue
		}
		app := candidate{binding: appBinding{
			vip: netip.AddrPortFrom(sv.VirtualIP, sv.Port), host: sv.TargetHost,
			targetPort: sv.TargetPort, proto: sv.Proto, httpCompat: sv.HTTPCompat,
			browserHTTPS: sv.BrowserHTTPS, browserCertSHA256: sv.BrowserCertSHA256,
			browserAllowExpired: sv.BrowserAllowExpired,
		}}
		if ip := TargetIP(sv.TargetHost); s.st.Settings.DeviceCIDR.Contains(ip) {
			app.provider = providers[ip] // empty in direct mode or when unavailable
			if app.provider == "" || s.appSessions[app.provider] == 0 || sv.Proto != TCP || !IsBridgePort(sv.TargetPort) {
				continue
			}
			app.binding.host = ip.String()
			app.binding.providerPurpose = purposes[app.provider]
			app.direct = sv.CanMesh()
		}
		apps[sv.ID] = app
	}
	epoch := s.gen + 1 // generation zero is reserved for an absent lease
	next := map[Grant]appGeneration{}
	for _, g := range s.st.Grants {
		app, ok := apps[g.ServiceID]
		viewer := viewers[g.DeviceID]
		if !ok || g.DeviceID == app.provider || app.provider != "" && !viewer.active {
			continue
		}
		app.binding.viewerPurpose = purposes[g.DeviceID]
		v := appGeneration{binding: app.binding, proxySince: epoch}
		prev, exists := s.appGenerations[g]
		continuous := exists && prev.binding == app.binding
		if continuous {
			v.proxySince = prev.proxySince
		}
		if app.direct && viewer.mesh && s.appSessions[g.DeviceID] > 0 {
			v.since = epoch
			if continuous && prev.since != 0 {
				v.since = prev.since
			}
		}
		next[g] = v
	}
	s.replaceAppGenerationsLocked(next)
}

func (s *Store) CanPublish(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := s.st.deviceIndex(id)
	return !s.stateUncertain && i >= 0 && s.st.Devices[i].Status == StatusActive && s.st.Devices[i].mayShare() && !s.broken[id] && s.appSessions[id] > 0
}
