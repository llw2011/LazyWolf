package endpoint

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestCheckRelayScheme(t *testing.T) {
	for _, ep := range []string{
		"relay://vpn.example.com:9443",
		"relay-tls://192.0.2.10:9443",
		"192.0.2.10:51888",
	} {
		if err := Check(ep); err != nil {
			t.Fatalf("Check(%q): %v", ep, err)
		}
	}
	if err := Check("relay://[::1]:9443"); !errors.Is(err, ErrIPv6) {
		t.Fatalf("IPv6 relay: %v", err)
	}
	if err := Check("relay://bad"); err == nil {
		t.Fatal("expected invalid relay hostport")
	}
}

func TestResolveSkipsRelayScheme(t *testing.T) {
	_, err := ResolveWithLookup(context.Background(), "relay://192.0.2.10:9443", func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("lookup must not run for relay endpoints")
		return nil, nil
	})
	if !errors.Is(err, ErrRelayNotDirect) {
		t.Fatalf("got %v, want ErrRelayNotDirect", err)
	}
	_, err = ResolveWithLookup(context.Background(), "relay-tls://192.0.2.10:9443", func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("lookup must not run")
		return nil, nil
	})
	if !errors.Is(err, ErrRelayNotDirect) {
		t.Fatalf("got %v, want ErrRelayNotDirect", err)
	}
}

func TestStripRelayScheme(t *testing.T) {
	hp, ok := StripRelayScheme("relay-tls://a.b:1")
	if !ok || hp != "a.b:1" {
		t.Fatalf("got %q %v", hp, ok)
	}
	if _, ok := StripRelayScheme("a.b:1"); ok {
		t.Fatal("plain endpoint reported as relay")
	}
}
