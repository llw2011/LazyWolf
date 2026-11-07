package lwmobile

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"lazywolf/internal/tunnel"
)

// Opt-in characterization of a known recovery limit, not an acceptance test:
// the core owns and closes the TUN on startup failure, even if the network
// changed while it was starting. Remove or update this expectation when the
// host can recover; a passing characterization is not a passing recovery.
func TestCharacterizeCoreStartFailureAfterNetworkChange(t *testing.T) {
	if os.Getenv("LAZYWOLF_RUN_RECOVERY_CHARACTERIZATION") != "1" {
		t.Skip("opt-in characterization of a known recovery gap, not an acceptance test")
	}
	r := newRig(t)
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	entered, release := make(chan struct{}), make(chan struct{})
	r.e.d.start = func(ctx context.Context, cfg tunnel.Config) (core, error) {
		defer cfg.TUN.Close()
		close(entered)
		select {
		case <-release:
			return nil, errors.New("simulated UDP bind failure")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	t.Cleanup(func() { r.e.stop() })
	if err := r.e.networkChanged("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := r.e.start(901, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("core start was not reached")
	}
	if err := r.e.networkChanged("192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	close(release)
	r.settle()
	if got := r.state(); got["state"] != stateFailed || got["error_code"] != CodeStart {
		t.Fatalf("expected current terminal startup failure, got %v", got)
	}
	// A later usable-network notification cannot retry a terminal session.
	if err := r.e.networkChanged("192.0.2.3"); err != nil {
		t.Fatal(err)
	}
	r.settle()
	if got := r.state(); got["state"] != stateFailed || got["error_code"] != CodeStart {
		t.Fatalf("unexpected recovery from terminal session: %v", got)
	}
}
