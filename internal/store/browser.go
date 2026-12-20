package store

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
)

// KindBrowser is a dedicated, window-only publication. Its virtual address
// reserves a unique catalog slot, never an IP endpoint in the tunnel.
const KindBrowser = "browser"

const KindDynamicBrowser = "browser_dynamic"

// KindDashboard always uses the live renderer with scroll-only input.
// It cannot be converted into a raw website by changing a grant or URL.
const KindDashboard = "dashboard"

var (
	ErrBrowserCapabilityUnknown = fmt.Errorf("%w: browser support not yet confirmed", ErrInvalid)
	ErrBrowserUnsupported       = fmt.Errorf("%w: client does not support browser windows", ErrInvalid)
	ErrBrowserDynamicRequired   = fmt.Errorf("%w: client does not support dynamic browser windows", ErrInvalid)
	ErrDashboardRequired        = fmt.Errorf("%w: client does not support dashboards", ErrInvalid)
	ErrBrowserSiteChanged       = fmt.Errorf("%w: browser or recipients changed", ErrInvalid)
	ErrBrowserSiteDuplicate     = fmt.Errorf("%w: browser site already shared", ErrInvalid)
)

// OnBrowserCapability receives changes outside the store lock. Capability
// declarations do not modify state.json, rebuild routes or invalidate grants.
func (s *Store) OnBrowserCapability(fn func(string, devicecatalog.BrowserLevel)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onBrowser = append(s.onBrowser, fn)
}

// ObserveBrowserCapability records explicit declarations only. The caller
// distinguishes a known unsupported client from a headerless request. An old
// session cannot reassert support on a sync or after device revocation.
func (s *Store) ObserveBrowserCapability(id string, token [32]byte, level devicecatalog.BrowserLevel) {
	defer clear(token[:])
	s.mu.Lock()
	if old, ok := s.browserLevels[id]; ok && old == level {
		s.mu.Unlock()
		return
	}
	if level > devicecatalog.DashboardWindows || s.catalogIndexLocked(id, token) < 0 {
		s.mu.Unlock()
		return
	}
	if s.browserLevels == nil {
		s.browserLevels = make(map[string]devicecatalog.BrowserLevel)
	}
	s.browserLevels[id] = level
	hooks := slices.Clone(s.onBrowser)
	s.mu.Unlock()
	for _, notify := range hooks {
		notify(id, level)
	}
}

// BrowserCapability remembers support across reconnects in this process.
// It is a compatibility hint, never a substitute for a grant or window token.
func (s *Store) BrowserCapability(id string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	level, known := s.browserLevels[id]
	switch {
	case !known:
		return "unknown"
	case level == devicecatalog.DashboardWindows:
		return "dashboard"
	case level == devicecatalog.DynamicWindows:
		return "dynamic"
	case level == devicecatalog.StaticWindows:
		return "static"
	default:
		return "unsupported"
	}
}

// Check additions only. Earlier grants remain reviewable and removable even
// if a client loses support or the server has not seen it since a restart.
func (s *Store) checkWindowGrantLocked(id string, sv Service) error {
	if !sv.IsBrowser() {
		return nil
	}
	level, known := s.browserLevels[id]
	if !known || !s.activeViewerLocked(id) {
		return ErrBrowserCapabilityUnknown
	}
	if level == devicecatalog.NoWindows {
		return ErrBrowserUnsupported
	}
	if !sv.visibleWindow(level) {
		if sv.Kind == KindDashboard {
			return ErrDashboardRequired
		}
		return ErrBrowserDynamicRequired
	}
	return nil
}

func (sv Service) IsBrowser() bool {
	return sv.Kind == KindBrowser || sv.Kind == KindDynamicBrowser || sv.Kind == KindDashboard
}

// BrowserURL is shared by the admin check and the authenticated viewer.
func (sv Service) BrowserURL(set Settings) (string, error) {
	if !sv.IsBrowser() || !sv.validBrowser(set) {
		return "", ErrInvalid
	}
	scheme := "http://"
	if sv.BrowserHTTPS {
		scheme = "https://"
	}
	return scheme + netip.AddrPortFrom(TargetIP(sv.TargetHost), sv.TargetPort).String() + "/", nil
}

func (sv Service) visibleWindow(level devicecatalog.BrowserLevel) bool {
	return level <= devicecatalog.DashboardWindows && (sv.Kind == KindBrowser && level >= devicecatalog.StaticWindows ||
		sv.Kind == KindDynamicBrowser && level >= devicecatalog.DynamicWindows ||
		sv.Kind == KindDashboard && level == devicecatalog.DashboardWindows)
}

func (sv Service) hasBrowserTLS() bool {
	return sv.BrowserHTTPS || sv.BrowserCertSHA256 != "" || sv.BrowserAllowExpired
}

func (sv Service) validBrowser(set Settings) bool {
	if sv.BrowserAllowExpired && sv.BrowserCertSHA256 == "" {
		return false
	}
	if pin := sv.BrowserCertSHA256; pin != "" {
		if !sv.BrowserHTTPS || len(pin) != 2*sha256.Size || strings.ToLower(pin) != pin {
			return false
		}
		var fingerprint [sha256.Size]byte
		if _, err := hex.Decode(fingerprint[:], []byte(pin)); err != nil || fingerprint == [sha256.Size]byte{} {
			return false
		}
	}
	ip, err := netip.ParseAddr(sv.TargetHost)
	return err == nil && ip.Is4() && (ip.IsPrivate() || ip.IsLoopback()) &&
		!set.DeviceCIDR.Contains(ip) && !set.ServiceCIDR.Contains(ip) &&
		sv.TargetPort != 0 && sv.Port == 80 && sv.Proto == TCP &&
		!sv.HTTPCompat && sv.LoginProtect == nil && sv.FolderDeviceID == "" && sv.FolderRoot == ""
}

// BrowserSiteChange deliberately cannot change the publication type, device
// grants or virtual address. DeviceIDs is a precondition, not an assignment.
type BrowserSiteChange struct {
	TargetHost          string   `json:"target_host"`
	TargetPort          uint16   `json:"target_port"`
	BrowserHTTPS        bool     `json:"browser_https,omitempty"`
	BrowserCertSHA256   string   `json:"browser_cert_sha256,omitempty"`
	BrowserAllowExpired bool     `json:"browser_allow_expired,omitempty"`
	ApprovalKey         string   `json:"approval_key"`
	DeviceIDs           []string `json:"device_ids"`
}

func (st *State) checkBrowserSite(sv Service) error {
	if !sv.IsBrowser() || !sv.validBrowser(st.Settings) {
		return ErrInvalid
	}
	for _, other := range st.Services {
		if other.ID != sv.ID && other.IsBrowser() && other.TargetHost == sv.TargetHost && other.TargetPort == sv.TargetPort {
			return ErrBrowserSiteDuplicate
		}
	}
	return nil
}

func (st *State) reviewedBrowserSite(id string, change BrowserSiteChange) (Service, error) {
	i := st.serviceIndex(id)
	if i < 0 {
		return Service{}, ErrNotFound
	}
	sv := st.Services[i]
	if !sv.IsBrowser() {
		return Service{}, ErrInvalid
	}
	if change.ApprovalKey == "" || sv.ApprovalKey() != change.ApprovalKey || change.DeviceIDs == nil {
		return Service{}, ErrBrowserSiteChanged
	}
	var actual []string
	for _, grant := range st.Grants {
		if grant.ServiceID == id {
			actual = append(actual, grant.DeviceID)
		}
	}
	reviewed := slices.Clone(change.DeviceIDs)
	slices.Sort(reviewed)
	slices.Sort(actual)
	if !slices.Equal(actual, reviewed) {
		return Service{}, ErrBrowserSiteChanged
	}
	sv.TargetHost, sv.TargetPort = change.TargetHost, change.TargetPort
	// Never inherit an earlier address's certificate when the pin is omitted.
	sv.BrowserHTTPS, sv.BrowserCertSHA256 = change.BrowserHTTPS, change.BrowserCertSHA256
	sv.BrowserAllowExpired = change.BrowserAllowExpired
	return sv, st.checkBrowserSite(sv)
}

// Check before dialing, and revalidate under the write lock after the
// potentially slow network operation. Never hold the store lock for I/O.
func (s *Store) ReviewBrowserSite(id string, change BrowserSiteChange) (Service, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.reviewedBrowserSite(id, change)
}

func (s *Store) UpdateBrowserSite(id string, change BrowserSiteChange) (Service, error) {
	var updated Service
	err := s.mutate(func(st *State, _ *vault) error {
		sv, err := st.reviewedBrowserSite(id, change)
		if err != nil {
			return err
		}
		// A scheme or certificate change also closes old window leases.
		if sv.Kind == KindDashboard && sv.ApprovalKey() != change.ApprovalKey {
			st.retireDashboard(id)
		}
		st.Services[st.serviceIndex(id)] = sv
		updated = sv
		return nil
	})
	if err != nil {
		return Service{}, err
	}
	return updated.clone(), nil
}

// BrowserSiteGrant is a snapshot for one admitted surface. The client can
// declare support for a feature, never choose the policy for a shared site.
type BrowserSiteGrant struct {
	Start, Kind, CertificateSHA256 string
	AllowExpired                   bool
	Revoked                        <-chan struct{}
}

// OpenBrowserSiteGrant binds authentication, site, certificate and grant
// under one lock. Never look up a replacement certificate for an old lease.
func (s *Store) OpenBrowserSiteGrant(deviceID, serviceID string, token [32]byte, level devicecatalog.BrowserLevel) (BrowserSiteGrant, error) {
	defer clear(token[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.activeViewerLocked(deviceID) {
		return BrowserSiteGrant{}, ErrCatalogUnauthorized
	}
	server, err := keys.ParsePublicKey(s.st.ServerPublicKey)
	if err != nil {
		return BrowserSiteGrant{}, ErrCatalogUnauthorized
	}
	psk := s.sec.psks[deviceID]
	defer psk.Zero()
	want, err := devicecatalog.DeriveWindowToken(psk, server, deviceID, serviceID)
	defer clear(want[:])
	if err != nil || subtle.ConstantTimeCompare(want[:], token[:]) != 1 {
		return BrowserSiteGrant{}, ErrCatalogUnauthorized
	}
	i := s.st.serviceIndex(serviceID)
	if i < 0 || !s.st.Services[i].visibleWindow(level) {
		return BrowserSiteGrant{}, ErrCatalogUnauthorized
	}
	sv := s.st.Services[i]
	start, err := sv.BrowserURL(s.st.Settings)
	if err != nil {
		return BrowserSiteGrant{}, ErrCatalogUnauthorized
	}
	g := Grant{DeviceID: deviceID, ServiceID: serviceID}
	ch, ok := s.watchGrantLocked(g, s.appGenerations[g].proxySince)
	if !ok {
		return BrowserSiteGrant{}, ErrCatalogUnauthorized
	}
	return BrowserSiteGrant{
		Start: start, Kind: sv.Kind, CertificateSHA256: sv.BrowserCertSHA256,
		AllowExpired: sv.BrowserAllowExpired, Revoked: ch,
	}, nil
}
