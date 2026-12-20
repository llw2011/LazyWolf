package store

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestPublishServiceAtomicGrants(t *testing.T) {
	s, dir := open(t)
	defer s.Close()
	a := mustDevice(t, s, "laptop", true)
	b := mustDevice(t, s, "phone", false)
	c := mustDevice(t, s, "old", true)
	if err := s.RevokeDevice(c.ID); err != nil {
		t.Fatal(err)
	}
	sv := Service{Name: "SSH", Proto: TCP, Port: 22, TargetHost: "127.0.0.1", TargetPort: 22}
	gen := s.Generation()
	changes := 0
	s.OnChange(func() {
		changes++
		if len(s.Services()) != 1 || len(s.Grants()) != 2 {
			t.Error("subscriber saw a partial service or recipient list")
		}
	})
	for _, bad := range [][]string{{a.ID, b.ID, c.ID}, {a.ID, ""}, {b.ID, b.ID}, {"missing"}} {
		if _, err := s.AddServiceWithGrants(sv, "", bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid recipient list returned %v", err)
		}
	}
	badSvc := sv
	badSvc.TargetPort = 0
	if _, err := s.AddServiceWithGrants(badSvc, "", []string{a.ID}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid service returned %v", err)
	}
	if st := diskState(t, dir); changes != 0 || gen != s.Generation() || len(st.Grants)+len(st.Services)+len(s.Grants())+len(s.Services()) != 0 {
		t.Fatal("rejected publication had side effects")
	}
	got, err := s.AddServiceWithGrants(sv, "", []string{a.ID, b.ID})
	if err != nil {
		t.Fatal(err)
	}
	want := []Grant{{DeviceID: a.ID, ServiceID: got.ID}, {DeviceID: b.ID, ServiceID: got.ID}}
	st := diskState(t, dir)
	if changes != 1 || s.Generation() != gen+1 || len(st.Services) != 1 || !slices.Equal(st.Grants, want) || !slices.Equal(s.Grants(), want) {
		t.Fatal("publication was not committed and announced as one change")
	}
}

func TestPublishDeviceProvider(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	set := s.Settings()
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	provider := mustOfficeDevice(t, s, "workstation", true)
	recipient := mustOfficeDevice(t, s, "tablet", true)
	pending := mustOfficeDevice(t, s, "unclaimed", false)
	set.ConnectPath = ConnectPathDirect
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	ip := provider.TunnelIP.Addr().String()
	rdp := Service{Name: "desktop", Port: 3389, Proto: TCP, TargetPort: 3389}
	reject := func(id, host string, proto Proto, port uint16, grantee string) {
		t.Helper()
		test := rdp
		test.Name, test.TargetHost, test.Proto, test.TargetPort = "different name", host, proto, port
		before := s.Generation()
		if _, err := s.AddServiceWithGrants(test, id, []string{grantee}); !errors.Is(err, ErrInvalid) || s.Generation() != before {
			t.Fatalf("provider id=%q host=%q port=%d proto=%s should have failed, got %v", id, host, port, proto, err)
		}
	}
	reject(provider.ID, "", TCP, 3389, recipient.ID)
	reject("", ip, TCP, 3389, recipient.ID)
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	reject(provider.ID, "", TCP, 3389, recipient.ID)
	defer s.BeginAppSession(provider.ID)()
	reject("missing", ip, TCP, 22, recipient.ID)
	reject(pending.ID, "", TCP, 22, recipient.ID)
	reject("", ServerIP(set.DeviceCIDR).String(), TCP, 22, recipient.ID)
	reject(provider.ID, "127.0.0.1", TCP, 22, recipient.ID)
	reject(provider.ID, "", UDP, 22, recipient.ID)
	reject(provider.ID, "", TCP, 9999, recipient.ID)
	reject(provider.ID, "", TCP, 3389, provider.ID)
	reject("", ip, TCP, 3389, provider.ID)
	sv, err := s.AddServiceWithGrants(rdp, provider.ID, []string{recipient.ID})
	if err != nil || sv.TargetHost != ip {
		t.Fatalf("server did not resolve provider: %v", err)
	}
	if err := s.AddGrant(provider.ID, sv.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unexpected self grant result: %v", err)
	}
	reject("", "[::ffff:"+ip+"].", TCP, 3389, recipient.ID)
	reject(provider.ID, "", TCP, 3389, recipient.ID)
	sv.TargetPort = 8080
	sv.TargetHost = recipient.TunnelIP.Addr().String()
	if _, err := s.UpdateService(sv); !errors.Is(err, ErrInvalid) {
		t.Fatal("provider reassignment ignored existing grant")
	}
	sv.TargetHost, sv.TargetPort = ip, 1234
	if _, err := s.UpdateService(sv); !errors.Is(err, ErrInvalid) {
		t.Fatal("update bypassed bridge policy")
	}
	if err := s.RevokeDevice(provider.ID); err != nil {
		t.Fatal(err)
	}
	reject(provider.ID, "", TCP, 22, recipient.ID)
	reject("", ip, TCP, 22, recipient.ID)
}

func TestPublishChangesCannotReinterpretLANTarget(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	_, err := s.AddService(Service{Name: "LAN", Port: 22, Proto: TCP, TargetHost: "10.66.65.2", TargetPort: 22})
	if err != nil {
		t.Fatal(err)
	}
	set := s.Settings()
	set.DeviceCIDR = netip.MustParsePrefix("10.66.65.0/24")
	if err := s.UpdateSettings(set); !errors.Is(err, ErrInvalid) {
		t.Fatalf("service target would change meaning: %v", err)
	}
}

func TestPublishUncertainCommitStillAllOrNothing(t *testing.T) {
	s, dir := open(t)
	defer s.Close()
	d := mustDevice(t, s, "viewer", true)
	failAfterStateReplacement(t)
	sv := Service{Name: "web", Port: 80, TargetHost: "127.0.0.1", TargetPort: 80, Proto: TCP}
	_, err := s.AddServiceWithGrants(sv, "", []string{d.ID})
	var uncertain *StateWriteUncertainError
	if !errors.As(err, &uncertain) || len(s.Grants())+len(s.Services()) != 0 || !s.StateUncertain() {
		t.Fatal("ambiguous write exposed unconfirmed state")
	}
	st := diskState(t, dir)
	if len(st.Services) != 1 || len(st.Grants) != 1 || st.Services[0].ID != st.Grants[0].ServiceID || st.Grants[0].DeviceID != d.ID {
		t.Fatal("interrupted publication left a partial on-disk share")
	}
}
