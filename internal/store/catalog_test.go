package store

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"lazywolf/internal/devicecatalog"
)

func catalogToken(t *testing.T, s *Store, id string) [32]byte {
	t.Helper()
	psk, err := s.DevicePSK(id)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	token, err := devicecatalog.DeriveToken(psk, s.ServerPublicKey(), id)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestDeviceCatalogFollowsCurrentAuthorization(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	d := mustDevice(t, s, "catalog device", true)
	other := mustDevice(t, s, "other device", true)
	sv := mustService(t, s, "authorized", 22)
	hidden := mustService(t, s, "other device only", 3389)
	if err := s.AddGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGrant(other.ID, hidden.ID); err != nil {
		t.Fatal(err)
	}
	token := catalogToken(t, s, d.ID)
	defer clear(token[:])
	got, err := s.DeviceCatalog(d.ID, token)
	if err != nil || len(got) != 1 || got[0].ID != sv.ID || got[0].VirtualIP != sv.VirtualIP.String() || got[0].Port != 22 || got[0].Proto != "tcp" {
		t.Fatalf("authorized catalog: count=%d err=%v", len(got), err)
	}
	if got, err := s.DeviceCatalog(other.ID, token); !errors.Is(err, ErrCatalogUnauthorized) || got != nil {
		t.Fatal("device credential accepted for another device")
	}
	if err := s.RemoveGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.DeviceCatalog(d.ID, token); err != nil || got == nil || len(got) != 0 {
		t.Fatal("removed grant remained in catalog or empty list was null")
	}
	if err := s.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.DeviceCatalog(d.ID, token); !errors.Is(err, ErrCatalogUnauthorized) || got != nil {
		t.Fatal("revoked device still received a catalog")
	}
	if _, err := s.DeleteDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeviceCatalog(d.ID, token); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal("deleted device did not get the same authorization error")
	}
}

func TestDeviceCatalogIncludesServiceDescription(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	d := mustDevice(t, s, "described device", true)
	sv := mustService(t, s, "described", 22)
	if _, err := s.SetServiceDescription(sv.ID, "家里的远程电脑"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGrant(d.ID, sv.ID); err != nil {
		t.Fatal(err)
	}
	token := catalogToken(t, s, d.ID)
	defer clear(token[:])
	got, err := s.DeviceCatalog(d.ID, token)
	if err != nil || len(got) != 1 || got[0].Description != "家里的远程电脑" {
		t.Fatalf("catalog description: %+v err=%v", got, err)
	}
	for _, bad := range []string{" 前导空格", "尾随空格 ", "换\n行", strings.Repeat("长", 121)} {
		if _, err := s.SetServiceDescription(sv.ID, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("invalid description accepted: %q", bad)
		}
	}
	if _, err := s.SetServiceDescription(sv.ID, ""); err != nil {
		t.Fatal(err)
	}
	if sv, _ := s.Service(sv.ID); sv.Description != "" {
		t.Fatalf("description was not cleared: %q", sv.Description)
	}
}

func TestDeviceCatalogRejectsPendingBrokenAndMissingSecrets(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	pending := mustDevice(t, s, "pending", false)
	token := catalogToken(t, s, pending.ID)
	defer clear(token[:])
	if _, err := s.DeviceCatalog(pending.ID, token); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal("pending device was authorized")
	}
	d := mustDevice(t, s, "active", true)
	activeToken := catalogToken(t, s, d.ID)
	defer clear(activeToken[:])
	wrong := activeToken
	wrong[0] ^= 1
	if _, err := s.DeviceCatalog(d.ID, wrong); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal("wrong token was accepted")
	}
	s.mu.Lock()
	s.broken[d.ID] = true
	s.mu.Unlock()
	if _, err := s.DeviceCatalog(d.ID, activeToken); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal("broken secret state was authorized")
	}
	s.mu.Lock()
	delete(s.broken, d.ID)
	s.sec.del(d.ID)
	s.mu.Unlock()
	if _, err := s.DeviceCatalog(d.ID, activeToken); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal("device with missing PSK was authorized")
	}
	if _, err := s.DeviceCatalog("dev_0000000000000000", activeToken); !errors.Is(err, ErrCatalogUnauthorized) {
		t.Fatal("unknown device did not get the same authorization error")
	}
}

func TestDeviceCatalogLimitRejectsRatherThanTruncates(t *testing.T) {
	s, _ := open(t)
	defer s.Close()
	d := mustDevice(t, s, "large catalog", true)
	token := catalogToken(t, s, d.ID)
	defer clear(token[:])
	// Populate a read-only fixture directly to isolate the response bound from
	// disk writes and the default /24 allocator's separate address limit.
	s.mu.Lock()
	for i := 0; i < devicecatalog.MaxServices; i++ {
		id := fmt.Sprintf("svc_%016x", i)
		s.st.Services = append(s.st.Services, Service{ID: id, Name: "service", VirtualIP: netip.AddrFrom4([4]byte{10, 66, byte(i / 254), byte(i%254 + 1)}), Port: 22, Proto: TCP})
		s.st.Grants = append(s.st.Grants, Grant{DeviceID: d.ID, ServiceID: id})
	}
	s.mu.Unlock()
	if got, err := s.DeviceCatalog(d.ID, token); err != nil || len(got) != devicecatalog.MaxServices {
		t.Fatalf("maximum valid catalog: count=%d err=%v", len(got), err)
	}
	s.mu.Lock()
	s.st.Services = append(s.st.Services, Service{ID: "overflow", Name: "overflow"})
	s.st.Grants = append(s.st.Grants, Grant{DeviceID: d.ID, ServiceID: "overflow"})
	s.mu.Unlock()
	if got, err := s.DeviceCatalog(d.ID, token); !errors.Is(err, ErrCatalogTooLarge) || got != nil {
		t.Fatal("overlarge catalog was silently truncated or returned partial data")
	}
}
