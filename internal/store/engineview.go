package store

import (
	"slices"

	"lazywolf/internal/keys"
)

// EngineView is a consistent copy of everything the WireGuard engine needs,
// taken under one read lock: the public state plus the PSKs of the devices
// that may be peers (active and not missing their PSK). It holds secret
// key material: the caller must call Wipe when done and must never log it.
type EngineView struct {
	AppSessions map[string]bool
	Generation  uint64
	Settings    Settings
	Devices     []Device
	Services    []Service
	Grants      []Grant
	// GrantGenerations identifies continuous VIP authorizations. It is
	// populated from the same locked state as Grants, never from disk.
	GrantGenerations map[Grant]uint64 `json:"-"`
	// NativeDatagrams is set only by isolated in-memory echo fixtures.
	// The production Store never derives it from saved services or grants.
	NativeDatagrams map[string]bool `json:"-"`
	// PSKs holds the PSK of every active device that has one, by device ID.
	PSKs map[string]keys.PresharedKey
}

// Wipe clears the PSK copies.
func (v *EngineView) Wipe() {
	for id := range v.PSKs {
		v.PSKs[id] = keys.PresharedKey{} // overwrite the map slot, then drop it
	}
	clear(v.PSKs)
}

// EngineView returns a snapshot for the engine (see EngineView).
func (s *Store) EngineView() EngineView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := EngineView{
		AppSessions: map[string]bool{}, Generation: s.gen,
		Settings:         s.st.Settings,
		Devices:          slices.Clone(s.st.Devices),
		Services:         cloneServices(s.st.Services),
		Grants:           slices.Clone(s.st.Grants),
		GrantGenerations: make(map[Grant]uint64, len(s.appGenerations)),
		PSKs:             map[string]keys.PresharedKey{},
	}
	if s.stateUncertain {
		v.Devices = nil
		v.Grants = nil
		return v
	}
	for grant, lease := range s.appGenerations {
		v.GrantGenerations[grant] = lease.proxySince
	}
	for _, d := range s.st.Devices {
		if d.Status != StatusActive || s.broken[d.ID] {
			continue
		}
		if psk, ok := s.sec.psks[d.ID]; ok {
			v.PSKs[d.ID] = psk
			if d.mayShare() && s.appSessions[d.ID] > 0 {
				v.AppSessions[d.ID] = true
			}
		}
	}
	return v
}

// Generation increases with every published change. Two equal values mean
// the state did not change in between.
func (s *Store) Generation() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gen
}

// OnChange registers fn to run after every published change (device,
// service, grant or settings). Callbacks run synchronously on the
// mutating goroutine after the store lock is released, in registration
// order, so when e.g. RevokeDevice returns, the engine has already applied
// the revocation. fn must not block for long; it may read the store.
// Concurrent mutations may run callbacks concurrently; a callback should
// read the latest state (EngineView) rather than assume an order.
func (s *Store) OnChange(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = append(s.onChange, fn)
}
