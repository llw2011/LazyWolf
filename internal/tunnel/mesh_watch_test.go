package tunnel

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"lazywolf/internal/keys"
)

func TestMeshWatchQuietAndReplacedPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var core Tunnel
		w := &core.mesh
		w.init(&core)
		defer w.close()
		key := keys.PublicKey{1}
		network := netip.MustParsePrefix("10.66.66.7/32")
		ip := network.Addr()
		w.set(key, network)
		first := w.paths[ip]
		w.traffic(netip.MustParseAddr("10.66.67.2"), true)
		w.traffic(ip, false)
		if first.timer != nil {
			t.Fatal("unrelated or incoming traffic armed a challenge")
		}
		w.traffic(ip, true)
		deadline := first.timer
		for range 50 {
			w.traffic(ip, true)
		}
		if deadline == nil || first.timer != deadline {
			t.Fatal("burst moved the response deadline")
		}
		w.traffic(ip, false)
		time.Sleep(meshQuiet + time.Millisecond)
		synctest.Wait()
		if first.timer != nil || !first.failed.IsZero() {
			t.Fatal("reply left a path check armed")
		}
		w.traffic(ip, true)
		w.set(key, network)
		time.Sleep(meshQuiet + meshReplyWait)
		synctest.Wait()
		p := w.paths[ip]
		if p == first || p.timer != nil || !p.failed.IsZero() {
			t.Fatal("late callback affected replacement lease")
		}
		p.failed = time.Now()
		if !core.MeshFailure(keys.PublicKey{2}, ip, time.Time{}).IsZero() {
			t.Fatal("failure leaked across keys")
		}
		if core.MeshFailure(key, ip, p.failed.Add(-time.Second)).IsZero() {
			t.Fatal("old handshake suppressed a timeout")
		}
		if !core.MeshFailure(key, ip, p.failed.Add(time.Millisecond)).IsZero() {
			t.Fatal("late failure beat a new handshake")
		}
		w.set(key, netip.Prefix{})
		if w.active.Load() || len(w.paths) != 0 {
			t.Fatal("route withdrawal retained wakeups")
		}
	})
}

func TestCandidateRetryIsBoundedAndCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var core Tunnel
		w := &core.mesh
		w.init(&core)
		key := keys.PublicKey{8}
		target := netip.MustParseAddrPort("10.2.3.4:45772")
		w.retryCandidate(key, target, time.Now())
		first := w.probes[key]
		w.retryCandidate(key, target, time.Now())
		if first == nil || first != w.probes[key] {
			t.Fatal("duplicate retry changed the deadline")
		}
		w.set(key, netip.MustParsePrefix("10.66.66.6/32"))
		if w.probes[key] != nil {
			t.Fatal("promotion retained a retry")
		}
		w.set(key, netip.Prefix{})
		w.retryCandidate(key, target, time.Now())
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if w.probes[key] != nil {
			t.Fatal("retry rearmed itself")
		}
		w.retryCandidate(key, target, time.Now())
		w.close()
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if w.probes != nil {
			t.Fatal("retry outlived tunnel")
		}
	})
}
