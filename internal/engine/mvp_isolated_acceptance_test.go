package engine

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/store"
)

// This exercises real WireGuard/netstack traffic over loopback, not server-side login protection or
// a production service. A protected service is throttled by device and service
// without interrupting an established connection or an unrelated service.
func TestMVPIsolatedRateLimitRecoveryAndIsolation(t *testing.T) {
	r := mappedRig(t, "127.0.0.1", 13389, 3389, nil, func(c *Config) {
		c.RateMax = 2
		c.RateWindow = time.Minute
		c.RateCooldown = 2 * time.Second
	})
	// Use the same isolated echo target through a distinct service ID, so the
	// test exercises per-service accounting without touching any real target.
	r.src.addService(store.Service{ID: "other", Name: "Other", VirtualIP: vip1, Port: 23389, Proto: store.TCP, TargetHost: "127.0.0.1", TargetPort: 3389})
	r.src.grant("dev1", "other")
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	first, err := r.dial(13389, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if err := echoOnce(first, "established-before-throttle"); err != nil {
		t.Fatal(err)
	}
	second, err := r.dial(13389, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoOnce(second, "second"); err != nil {
		t.Fatal(err)
	}
	second.Close()

	for i := range 2 {
		c, err := r.dial(13389, 5*time.Second)
		if err == nil {
			err = echoOnce(c, "refused-"+strconv.Itoa(i))
			c.Close()
		}
		if err == nil {
			t.Fatalf("connection %d during cooldown unexpectedly passed", i+3)
		}
	}
	if err := echoOnce(first, "still-open"); err != nil {
		t.Fatalf("existing flow interrupted by rate limit: %v", err)
	}
	unrelated, err := r.dial(23389, 5*time.Second)
	if err != nil {
		t.Fatalf("unrelated authorized service blocked: %v", err)
	}
	if err := echoOnce(unrelated, "unrelated-service"); err != nil {
		t.Fatal(err)
	}
	unrelated.Close()
	if got := strings.Count(r.logs.text(), "engine: WARNING device"); got != 1 {
		t.Fatalf("got %d warnings during one cooldown, want 1", got)
	}

	// Poll within a strict bound: the limiter uses real time and advances only
	// upon a subsequent connection, so no artificial clock is substituted.
	deadline := time.Now().Add(6 * time.Second)
	for {
		c, err := r.dial(13389, 2*time.Second)
		if err == nil {
			err = echoOnce(c, "after-cooldown")
			c.Close()
		}
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("protected service did not recover after cooldown")
		}
		time.Sleep(150 * time.Millisecond)
	}
}
