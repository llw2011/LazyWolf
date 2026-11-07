package engine

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"lazywolf/internal/store"
)

// No sockets or engine startup are required: these tests exercise the same
// atomic snapshot and limiter used for real flow admission.
func limiterSnapshot(services ...string) *snapshot {
	s := &snapshot{byID: map[string]*devEntry{"device": {id: "device"}}, serviceIDs: map[string]bool{}}
	for _, service := range services {
		s.serviceIDs[service] = true
	}
	return s
}

func pruneStrict(e *Engine, s *snapshot) {
	e.rl.forgetKeys(func(dev, svc string) bool { return s.byID[dev] != nil && s.serviceIDs[svc] })
}

func TestStrictLimiterPrunesDeletedServicesAndKeepsCooldown(t *testing.T) {
	now := time.Unix(1000, 0)
	e := &Engine{rl: newLimiter(time.Minute, 1, 5*time.Minute)}
	e.rl.now = func() time.Time { return now }
	s := limiterSnapshot("kept", "removed")
	s.grants = map[grantKey]bool{{"device", "kept"}: true, {"device", "removed"}: true}
	e.snap.Store(s)
	for _, service := range []string{"kept", "removed"} {
		if ok, _ := e.allowStrict(target{devID: "device", svcID: service}); !ok {
			t.Fatalf("first admission to %s was refused", service)
		}
	}
	if ok, tripped := e.allowStrict(target{devID: "device", svcID: "kept"}); ok || !tripped {
		t.Fatal("expected kept service to enter cooldown")
	}
	// A removed grant does not remove the service: retain its cooldown.
	s = limiterSnapshot("kept")
	s.grants = map[grantKey]bool{} // grant revoked, but service remains
	e.snap.Store(s)
	pruneStrict(e, s)
	if _, exists := e.rl.m[grantKey{"device", "removed"}]; exists {
		t.Fatal("deleted service retained limiter state")
	}
	if ok, tripped := e.allowStrict(target{devID: "device", svcID: "kept"}); ok || tripped {
		t.Fatal("existing service cooldown was reset by pruning")
	}
	s = limiterSnapshot("kept")
	s.grants = map[grantKey]bool{{"device", "kept"}: true} // grant restored
	e.snap.Store(s)
	pruneStrict(e, s)
	if ok, tripped := e.allowStrict(target{devID: "device", svcID: "kept"}); ok || tripped {
		t.Fatal("restoring the grant reset the active cooldown")
	}
	// Service churn cannot accumulate one counter per former service.
	for i := 0; i < 100; i++ {
		name := fmt.Sprintf("temporary-%d", i)
		s = limiterSnapshot("kept", name)
		e.snap.Store(s)
		if ok, _ := e.allowStrict(target{devID: "device", svcID: name}); !ok {
			t.Fatalf("new service %s was refused", name)
		}
		pruneStrict(e, s)
		if len(e.rl.m) != 2 {
			t.Fatalf("limiter grew after service churn: %d entries", len(e.rl.m))
		}
	}
}

func TestStrictLimiterRejectsStaleAdmissionAfterSnapshotChange(t *testing.T) {
	e := &Engine{rl: newLimiter(time.Minute, 3, time.Minute)}
	e.snap.Store(limiterSnapshot("old"))
	// An admission can already hold a target derived from an old snapshot
	// while waiting on the limiter lock. Sync publishes the new snapshot first.
	e.rl.mu.Lock()
	started := make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		close(started)
		ok, _ := e.allowStrict(target{devID: "device", svcID: "old"})
		result <- ok
	}()
	<-started
	s := limiterSnapshot("new")
	e.snap.Store(s)
	e.rl.mu.Unlock()
	pruneStrict(e, s)
	if <-result {
		t.Fatal("stale admission was allowed after service deletion")
	}
	if _, exists := e.rl.m[grantKey{"device", "old"}]; exists {
		t.Fatal("stale admission reintroduced deleted service state")
	}
	// A handler can resume even later, after Sync has finished pruning.
	if ok, _ := e.allowStrict(target{devID: "device", svcID: "old"}); ok {
		t.Fatal("late stale admission was accepted after pruning")
	}
	if _, exists := e.rl.m[grantKey{"device", "old"}]; exists {
		t.Fatal("late stale admission recreated deleted service state")
	}
	if ok, _ := e.allowStrict(target{devID: "device", svcID: "new"}); !ok {
		t.Fatal("current service was refused")
	}
}

func TestDNSLimiterRejectsStaleQueryAfterDeviceRemoval(t *testing.T) {
	e := &Engine{dnsRL: newLimiter(time.Minute, 1, 5*time.Minute)}
	e.snap.Store(limiterSnapshot())
	if !e.allowDNSQuery(target{devID: "device"}) || e.allowDNSQuery(target{devID: "device"}) {
		t.Fatal("expected first DNS query allowed and second in cooldown")
	}
	// Changes to services or grants must not reset a retained device's DNS limit.
	s := limiterSnapshot("service")
	e.snap.Store(s)
	e.dnsRL.forget(func(dev string) bool { return s.byID[dev] != nil })
	if e.allowDNSQuery(target{devID: "device"}) {
		t.Fatal("active device's DNS cooldown was reset")
	}
	// A UDP handler may already hold the old target while Sync removes the
	// device. It must not reinsert that device after the pruning completes.
	e.dnsRL.mu.Lock()
	started := make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		close(started)
		result <- e.allowDNSQuery(target{devID: "device"})
	}()
	<-started
	s = &snapshot{byID: map[string]*devEntry{}}
	e.snap.Store(s)
	e.dnsRL.mu.Unlock()
	e.dnsRL.forget(func(dev string) bool { return s.byID[dev] != nil })
	if <-result {
		t.Fatal("stale DNS query from removed device was allowed")
	}
	if _, exists := e.dnsRL.m[grantKey{"device", ""}]; exists {
		t.Fatal("stale DNS query recreated removed device state")
	}
	if e.allowDNSQuery(target{devID: "device"}) {
		t.Fatal("late stale DNS query was accepted after pruning")
	}
	if _, exists := e.dnsRL.m[grantKey{"device", ""}]; exists {
		t.Fatal("late stale DNS query recreated removed device state")
	}
}

// Exercise the actual Sync integration without opening a listener, UDP socket,
// system VPN or netstack. The removed service shares its VIP with retained
// services, so the test deliberately needs no NIC address changes.
func TestSyncPrunesDeletedServiceRateState(t *testing.T) {
	src := testSnapshotSource(t)
	initial := src.EngineView()
	defer initial.Wipe()
	s := buildSnapshot(&initial, srv, allLocal)
	now := time.Unix(1000, 0)
	e := &Engine{
		cfg:      DefaultConfig(initial.Settings),
		serverIP: srv,
		src:      src,
		isLocal:  allLocal,
		flows:    newFlowTable(),
		peers:    desiredPeers(s, initial.PSKs),
		nicAddrs: map[netip.Addr]bool{},
		rl:       newLimiter(time.Minute, 1, 5*time.Minute),
		dnsRL:    newLimiter(time.Minute, 1, 5*time.Minute),
	}
	e.rl.now = func() time.Time { return now }
	e.dnsRL.now = func() time.Time { return now }
	for vip := range s.vips {
		e.nicAddrs[vip] = true
	}
	e.snap.Store(s)
	if ok, _ := e.allowStrict(target{devID: "a", svcID: "dnsish"}); !ok {
		t.Fatal("initial rate state for removed service was refused")
	}
	if ok, _ := e.allowStrict(target{devID: "a", svcID: "rdp"}); !ok {
		t.Fatal("initial retained service admission was refused")
	}
	if ok, tripped := e.allowStrict(target{devID: "a", svcID: "rdp"}); ok || !tripped {
		t.Fatal("retained service did not enter cooldown")
	}
	if !e.allowDNSQuery(target{devID: "a"}) || e.allowDNSQuery(target{devID: "a"}) {
		t.Fatal("device DNS did not enter cooldown")
	}
	src.update(func(v *store.EngineView) {
		kept := v.Services[:0]
		for _, service := range v.Services {
			if service.ID != "dnsish" {
				kept = append(kept, service)
			}
		}
		v.Services = kept
	})
	if err := e.Sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if _, exists := e.rl.m[grantKey{"a", "dnsish"}]; exists {
		t.Fatal("Sync retained rate state for a deleted service")
	}
	if ok, _ := e.allowStrict(target{devID: "a", svcID: "dnsish"}); ok {
		t.Fatal("stale target reintroduced the removed service")
	}
	if ok, tripped := e.allowStrict(target{devID: "a", svcID: "rdp"}); ok || tripped {
		t.Fatal("Sync reset the retained service's cooldown")
	}
	if e.allowDNSQuery(target{devID: "a"}) {
		t.Fatal("Sync reset the retained device's DNS cooldown")
	}
}

// Exercise the actual admission-to-warning path without opening a socket,
// using a device and RDP service from the in-memory snapshot fixture.
func TestStrictAdmissionEmitsOneWarningAndAudit(t *testing.T) {
	src := testSnapshotSource(t)
	view := src.EngineView()
	defer view.Wipe()
	const deviceID = "dev_0000000000000001"
	const serviceID = "svc_0000000000000001"
	for i := range view.Devices {
		if view.Devices[i].ID == "a" {
			view.Devices[i].ID = deviceID
		}
	}
	view.PSKs[deviceID] = view.PSKs["a"]
	delete(view.PSKs, "a")
	for i := range view.Services {
		if view.Services[i].ID == "rdp" {
			view.Services[i].ID = serviceID
		}
	}
	for i := range view.Grants {
		if view.Grants[i].DeviceID == "a" {
			view.Grants[i].DeviceID = deviceID
		}
		if view.Grants[i].ServiceID == "rdp" {
			view.Grants[i].ServiceID = serviceID
		}
	}
	s := buildSnapshot(&view, srv, allLocal)
	now := time.Unix(1000, 0)
	events := make(chan AuditEvent, 4)
	cfg := DefaultConfig(view.Settings)
	cfg.AuditEvents = events
	cfg.RateCooldown = 5 * time.Minute
	e := &Engine{
		cfg:      cfg,
		serverIP: srv,
		flows:    newFlowTable(),
		rl:       newLimiter(time.Minute, 1, cfg.RateCooldown),
	}
	e.rl.now = func() time.Time { return now }
	e.snap.Store(s)
	id := stack.TransportEndpointID{
		RemoteAddress: tcpip.AddrFrom4([4]byte{10, 66, 66, 2}),
		LocalAddress:  tcpip.AddrFrom4(vip1.As4()),
		LocalPort:     3389,
	}
	if _, ok := e.admit(id, store.TCP); !ok {
		t.Fatal("first authorized connection was refused")
	}
	if _, ok := e.admit(id, store.TCP); ok {
		t.Fatal("connection over the limit was admitted")
	}
	if _, ok := e.admit(id, store.TCP); ok {
		t.Fatal("connection during cooldown was admitted")
	}
	warnings := e.RateWarnings()
	if len(warnings) != 1 || warnings[0].DeviceName != "alice" || warnings[0].ServiceName != "RDP" || warnings[0].Cooldown != cfg.RateCooldown {
		t.Fatalf("unexpected rate warning: %+v", warnings)
	}
	select {
	case event := <-events:
		if event.Kind != AuditRateLimited || event.DeviceID != deviceID || event.ServiceID != serviceID {
			t.Fatalf("unexpected audit event: %+v", event)
		}
	default:
		t.Fatal("no rate-limit audit event")
	}
	select {
	case event := <-events:
		t.Fatalf("duplicate audit event during cooldown: %+v", event)
	default:
	}
}
