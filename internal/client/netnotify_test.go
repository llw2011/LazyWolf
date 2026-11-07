package client

import "testing"

func TestNetNotifierStopUnregisters(t *testing.T) {
	before := netNotifyHandlers()
	stop, err := startNetNotify(func() {})
	if err != nil {
		t.Skipf("no notifier here: %v", err)
	}
	if after := netNotifyHandlers(); after != before+1 && after != 0 {
		t.Fatalf("handlers %d -> %d", before, after)
	}
	stop()
	stop() // idempotent
	if n := netNotifyHandlers(); n != before {
		t.Fatalf("handlers after stop %d, want %d", n, before)
	}
}
