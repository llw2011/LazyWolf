package tunnel

import (
	"context"
	"testing"
)

func TestRelayEndpointPrepared(t *testing.T) {
	l := &Ladder{RelayTLS: "127.0.0.1:9443", Force: PathForceRelayTLS}
	p, err := l.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.Endpoint != "relay-tls://127.0.0.1:9443" || p.Path != PathForceRelayTLS {
		t.Fatalf("%+v", p)
	}
	// Without force, Prepare is a no-op (normal endpoints keep working).
	l2 := &Ladder{RelayTLS: "127.0.0.1:9443"}
	p, err = l2.Prepare(context.Background())
	if err != nil || p.Endpoint != "" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestRelayEndpointFailureStep(t *testing.T) {
	l := &Ladder{RelayTLS: "127.0.0.1:9443"}
	if _, ok := l.FailureStep(0); ok {
		t.Fatal("step 0 must not escalate in M2")
	}
	if _, ok := l.FailureStep(1); ok {
		t.Fatal("step 1 (relay-udp) is M3")
	}
	p, ok := l.FailureStep(2)
	if !ok || p.Endpoint != "relay-tls://127.0.0.1:9443" {
		t.Fatalf("%+v ok=%v", p, ok)
	}
	// Forced path does not stack another FailureStep.
	l.Force = PathForceRelayTLS
	if _, ok := l.FailureStep(2); ok {
		t.Fatal("forced path must not re-enter FailureStep")
	}
}
