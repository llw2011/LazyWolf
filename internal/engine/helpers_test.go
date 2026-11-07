package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"lazywolf/internal/keys"
	"lazywolf/internal/store"
)

// fakeSource is an in-memory Source (the real store needs DPAPI, which
// only exists on Windows; its EngineView is tested in package store).
type fakeSource struct {
	mu sync.Mutex
	v  store.EngineView
}

func newFakeSource() *fakeSource {
	return &fakeSource{v: store.EngineView{Settings: store.DefaultSettings(), PSKs: map[string]keys.PresharedKey{}}}
}

func (f *fakeSource) EngineView() store.EngineView {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.v
	v.Devices = slices.Clone(f.v.Devices)
	v.Services = slices.Clone(f.v.Services)
	v.Grants = slices.Clone(f.v.Grants)
	v.PSKs = map[string]keys.PresharedKey{}
	for id, k := range f.v.PSKs {
		if i := slices.IndexFunc(v.Devices, func(d store.Device) bool { return d.ID == id }); i >= 0 && v.Devices[i].Status == store.StatusActive {
			v.PSKs[id] = k
		}
	}
	return v
}

func (f *fakeSource) update(fn func(v *store.EngineView)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.v)
	f.v.Generation++
}

func (f *fakeSource) addDevice(id, name, ip string, pub keys.PublicKey, psk keys.PresharedKey, status store.DeviceStatus) {
	f.update(func(v *store.EngineView) {
		d := store.Device{ID: id, Name: name, TunnelIP: netip.PrefixFrom(netip.MustParseAddr(ip), 32), Status: status}
		if status != store.StatusPending {
			d.PublicKey = pub.String()
		}
		v.Devices = append(v.Devices, d)
		v.PSKs[id] = psk
	})
}

func (f *fakeSource) setStatus(id string, st store.DeviceStatus) {
	f.update(func(v *store.EngineView) {
		for i := range v.Devices {
			if v.Devices[i].ID == id {
				v.Devices[i].Status = st
			}
		}
		if st == store.StatusRevoked {
			delete(v.PSKs, id)
		}
	})
}

func (f *fakeSource) addService(sv store.Service) {
	f.update(func(v *store.EngineView) { v.Services = append(v.Services, sv) })
}

func (f *fakeSource) deleteService(id string) {
	f.update(func(v *store.EngineView) {
		v.Services = slices.DeleteFunc(v.Services, func(s store.Service) bool { return s.ID == id })
		v.Grants = slices.DeleteFunc(v.Grants, func(g store.Grant) bool { return g.ServiceID == id })
	})
}

func (f *fakeSource) grant(dev, svc string) {
	f.update(func(v *store.EngineView) { v.Grants = append(v.Grants, store.Grant{DeviceID: dev, ServiceID: svc}) })
}

func (f *fakeSource) revokeGrant(dev, svc string) {
	f.update(func(v *store.EngineView) {
		v.Grants = slices.DeleteFunc(v.Grants, func(g store.Grant) bool { return g.DeviceID == dev && g.ServiceID == svc })
	})
}

func mustKeyPair(t *testing.T) (keys.PrivateKey, keys.PublicKey) {
	t.Helper()
	priv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func mustPSK(t *testing.T) keys.PresharedKey {
	t.Helper()
	k, err := keys.NewPresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// logSink collects engine log lines for assertions.
type logSink struct {
	mu    sync.Mutex
	lines []string
	t     *testing.T
}

func (l *logSink) logf(format string, args ...any) {
	s := fmt.Sprintf(format, args...)
	l.mu.Lock()
	l.lines = append(l.lines, s)
	l.mu.Unlock()
	if testing.Verbose() {
		l.t.Log(s)
	}
}

func (l *logSink) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// assertNoSecrets fails if any form of the given secrets appears in s.
func assertNoSecrets(t *testing.T, s string, secrets ...[]byte) {
	t.Helper()
	for _, k := range secrets {
		for _, form := range secretForms(k) {
			if strings.Contains(s, form) {
				t.Fatalf("secret material leaked into output")
			}
		}
	}
}
