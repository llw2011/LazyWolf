package lwmobile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/tunnel"
)

// These tests inject a core result. They do not claim that a real Android
// device will produce the matching errno or that host-side recovery has run.
func TestStartupNetworkErrorKeepsStableBoundedCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"recognized transient UDP error", tunnel.ErrTransientUDPListen, CodeStartNetwork},
		{"other core failure", errors.New("unclassified startup failure"), CodeStart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.answer("vpn.example.com:51820", "203.0.113.5:51820")
			r.e.d.start = func(_ context.Context, cfg tunnel.Config) (core, error) {
				cfg.TUN.Close()
				return nil, tc.err
			}
			t.Cleanup(func() { r.e.stop() })
			if err := r.e.networkChanged("192.0.2.1"); err != nil {
				t.Fatal(err)
			}
			if err := r.e.start(901, profileJSON(t, nil), newKey(t), nil); err != nil {
				t.Fatal(err)
			}
			r.settle()
			got := r.state()
			if got["state"] != stateFailed || got["error_code"] != tc.code {
				t.Fatalf("got status %v, want failed/%s", got, tc.code)
			}
			if tc.code == CodeStartNetwork && strings.Contains(got["error"].(string), "203.0.113.5") {
				t.Fatal("network error leaked endpoint")
			}
		})
	}
}

func TestNetworkStartupFailureExposesAttemptAndCurrentRevisions(t *testing.T) {
	r := newRig(t)
	r.answer("vpn.example.com:51820", "203.0.113.5:51820")
	entered, release := make(chan struct{}), make(chan struct{})
	r.e.d.start = func(ctx context.Context, cfg tunnel.Config) (core, error) {
		defer cfg.TUN.Close()
		close(entered)
		select {
		case <-release:
			return nil, tunnel.ErrTransientUDPListen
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
	got := r.state()
	if got["state"] != stateFailed || got["error_code"] != CodeStartNetwork ||
		got["attempt_network_revision"] != float64(1) || got["network_revision"] != float64(2) || got["no_network"] != false {
		t.Fatalf("unexpected failed status: %v", got)
	}
	if err := r.e.networkChanged(""); err != nil {
		t.Fatal(err)
	}
	got = r.state()
	if got["attempt_network_revision"] != float64(1) || got["network_revision"] != float64(3) || got["no_network"] != true {
		t.Fatalf("unexpected status after network loss: %v", got)
	}
}
