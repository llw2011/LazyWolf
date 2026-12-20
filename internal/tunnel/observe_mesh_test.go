package tunnel

import (
	"testing"

	"lazywolf/internal/keys"
)

func TestObserveIgnoresMeshPeerHandshakeRetry(t *testing.T) {
	sink := &countSink{}
	srv, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	mesh, err := keys.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	srvPub, err := srv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	meshPub, err := mesh.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	tn := &Tunnel{
		ep:     newEPManager([]string{"wolf:1"}, newFakeClock(), nil, 0),
		logf:   func(string, ...any) {},
		status: sink,
		srvKey: srvPub,
	}
	defer tn.Close()
	tn.observe(wgFmtHandshakeResponse, serverPeerLogLabel(srvPub))
	if !tn.Connected() {
		t.Fatal("server handshake response ignored")
	}
	before := sink.n.Load()
	tn.observe(wgFmtHandshakeRetry, serverPeerLogLabel(meshPub))
	if !tn.Connected() {
		t.Fatal("mesh peer retry cleared server connected")
	}
	if s := tn.State(); s.Retries != 0 {
		t.Fatalf("mesh retry counted as server retry: %+v", s)
	}
	if sink.n.Load() <= before {
		t.Fatal("mesh retry should still notify status for mesh reconcile")
	}
}
