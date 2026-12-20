package client

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
)

func TestManagedProfileGuardsManualAccess(t *testing.T) {
	data := t.TempDir()
	p, _ := testProfile(t)
	dir, _ := Dir(data, p.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Save(data, p); err != nil {
		t.Fatal(err)
	}
	original := serviceManaged
	t.Cleanup(func() { serviceManaged = original })
	checkLock := true
	serviceManaged = func(d, n string) bool {
		if d != data || n != p.Name {
			return false
		}
		if checkLock {
			if held, err := Running(dir); err != nil || !held {
				t.Fatal("service ownership checked outside the activation lock")
			}
		}
		return true
	}
	opt := RunOptions{BindAddr: netip.MustParseAddr("127.0.0.1"), DisableInboundBridge: true}
	if err := Run(context.Background(), data, p.Name, opt); !errors.Is(err, ErrServiceManaged) {
		t.Fatalf("manual run: %v", err)
	}
	if err := Remove(data, p.Name); !errors.Is(err, ErrServiceManaged) {
		t.Fatalf("remove: %v", err)
	}
	if held, err := Running(dir); err != nil || held {
		t.Fatal("guard did not release the manual profile lock")
	}
	checkLock = false
	p.MTU = 1300
	if err := Save(data, p); !errors.Is(err, ErrServiceManaged) {
		t.Fatalf("save: %v", err)
	}
	if err := SaveSecrets(dir, &Secrets{}); !errors.Is(err, ErrServiceManaged) {
		t.Fatalf("key replacement: %v", err)
	}
	if err := SaveRelaySecret(dir, make([]byte, 32)); !errors.Is(err, ErrServiceManaged) {
		t.Fatalf("relay key replacement: %v", err)
	}
	if stored, err := Load(data, p.Name); err != nil || stored.MTU == p.MTU {
		t.Fatal("guard modified the original profile")
	}
	serviceManaged = original
	if err := Save(data, p); err != nil {
		t.Fatalf("save after rollback: %v", err)
	}
}
