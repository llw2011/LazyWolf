package desktop

import (
	"context"
	"errors"
	"testing"

	"lazywolf/internal/client"
)

func TestManagedProfileBlocksDesktopStartAndEditsUnderLock(t *testing.T) {
	c, p := fixture(t, false)
	dir, _ := client.Dir(c.dataDir, p.Name)
	c.managed = func(data, name string) bool {
		if data != c.dataDir || name != p.Name {
			t.Fatal("incorrect managed profile lookup")
		}
		if held, err := client.Running(dir); err != nil || !held {
			t.Fatal("ownership must be checked under the profile lock")
		}
		return true
	}
	if err := c.Connect(context.Background()); !errors.Is(err, ErrManagedConnect) {
		t.Fatalf("connect: %v", err)
	}
	if s := c.Snapshot(); s.Busy || s.Active != "" || s.Message != ErrManagedConnect.Error() {
		t.Fatal("desktop did not surface the service management action")
	}
	if err := c.SaveManualForwards(p.Name, nil); !errors.Is(err, ErrManagedEdit) {
		t.Fatalf("edit: %v", err)
	}
	if s := c.Snapshot(); s.Busy || s.Message != ErrManagedEdit.Error() {
		t.Fatal("desktop did not explain how to edit the managed profile")
	}
	if held, err := client.Running(dir); err != nil || held {
		t.Fatal("blocked desktop operation left a lock behind")
	}
	if stored, err := client.Load(c.dataDir, p.Name); err != nil || len(stored.Forwards) != len(p.Forwards) {
		t.Fatal("managed forwards changed")
	}
}
