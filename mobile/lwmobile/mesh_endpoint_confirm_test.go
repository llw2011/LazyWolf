package lwmobile

import (
	"testing"
	"time"
)

func TestMeshHandshakeConfirmsEndpointRejectsPriorSession(t *testing.T) {
	added := time.Now()
	prior := added.Add(-time.Minute)
	if meshHandshakeConfirmsEndpoint(prior, added) {
		t.Fatal("handshake from before candidate switch must not confirm")
	}
	live := added.Add(50 * time.Millisecond)
	if !meshHandshakeConfirmsEndpoint(live, added) {
		t.Fatal("handshake after candidate switch must confirm")
	}
	if meshHandshakeConfirmsEndpoint(added.Add(-time.Nanosecond), added) {
		t.Fatal("a handshake just before the candidate was installed must not confirm it")
	}
	if !meshHandshakeConfirmsEndpoint(added, added) {
		t.Fatal("a handshake at the candidate timestamp should confirm it")
	}
	if meshHandshakeConfirmsEndpoint(time.Time{}, added) || meshHandshakeConfirmsEndpoint(live, time.Time{}) {
		t.Fatal("zero times must not confirm")
	}
}
