package client

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"lazywolf/internal/tunnel"
	"lazywolf/internal/wgnet"
)

func TestMeshStatusSinkNeverWaitsForConsumerLocks(t *testing.T) {
	client := &Tunnel{opt: RunOptions{Enhanced: true}, status: &statusWriter{paused: true}, bind: &wgnet.UDPBind{}}
	client.ctx, client.cancel = context.WithCancel(context.Background())
	sink := client.initStatusSink()
	defer client.Close()
	client.core.Store(&tunnel.Tunnel{})
	defer client.core.Store(nil)
	client.status.mu.Lock()
	defer client.status.mu.Unlock()
	client.mesh.mu.Lock()
	defer client.mesh.mu.Unlock()
	client.punchMu.Lock()
	defer client.punchMu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			sink.Changed()
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WireGuard callback blocked while consumers were busy")
	}
	if len(client.statusEvents) != 1 || len(client.punchEvents) != 1 {
		t.Fatal("expected one pending notification per consumer")
	}
}

func TestMeshStartupEventAndLateCloseCallbacks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &Tunnel{opt: RunOptions{Enhanced: true}, status: &statusWriter{paused: true}, bind: &wgnet.UDPBind{}}
		client.ctx, client.cancel = context.WithCancel(context.Background())
		sink := client.initStatusSink()
		// A log can arrive before tunnel.Start returns a core.
		sink.Changed()
		// No real sockets or device: an empty peer list only needs a non-nil core.
		client.core.Store(&tunnel.Tunnel{})
		client.startStatusWorkers()
		synctest.Wait()
		if client.mesh.settle == nil {
			t.Error("lost startup event before the core was ready")
		}
		st := &meshPeerState{}
		client.mesh.mu.Lock()
		client.mesh.states["peer"] = st
		client.armMeshTimerLocked(st, time.Minute)
		client.mesh.mu.Unlock()
		client.core.Store(nil)
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		sink.Changed()
		if len(client.statusEvents) != 0 || len(client.punchEvents) != 0 {
			t.Error("closed tunnel accepted a late callback")
		}
		if !client.mesh.closed || client.mesh.settle != nil || st.demote != nil {
			t.Error("Close left a mesh timer active")
		}
	})
}

func TestStatusSinkDeliversSingleChangeWithoutMesh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &Tunnel{status: &statusWriter{delay: time.Second, build: func() LiveStatus { return LiveStatus{} }}}
		client.ctx, client.cancel = context.WithCancel(context.Background())
		defer client.Close()
		sink := client.initStatusSink()
		client.startStatusWorkers()
		sink.Changed()
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if client.status.writes != 1 || client.mesh != nil || client.punchEvents != nil {
			t.Error("standard mode should publish a single update without enhanced workers")
		}
	})
}
