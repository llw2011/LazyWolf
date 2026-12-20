package client

import (
	"testing"
	"time"
)

func TestMeshHandshakeFreshExceedsWireGuardRekey(t *testing.T) {
	// wireguard-go REKEY_AFTER_TIME is 120s. Freshness at exactly 2m demoted
	// the mesh /32 on every rekey boundary (hub log, then immediate promote).
	if meshHandshakeFresh <= 2*time.Minute {
		t.Fatalf("meshHandshakeFresh=%v; want > 2m so rekey does not demote", meshHandshakeFresh)
	}
}
