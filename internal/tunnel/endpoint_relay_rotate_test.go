package tunnel

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/keys"
	"lazywolf/internal/wgnet"
)

// Rotating direct -> relay-tls -> direct must program the endpoint that is
// being applied. idx is committed only after apply, so using the previous
// index left relay-tls:// on the server peer after returning to direct UDP
// (248 stopped sending to :51888 while status still said endpoint #1).
func TestRotateBackFromRelayTLSRestoresDirectEndpoint(t *testing.T) {
	priv, _ := keys.NewPrivateKey()
	srvPriv, _ := keys.NewPrivateKey()
	srv, _ := srvPriv.PublicKey()
	clk := newFakeClock()
	bind := &wgnet.PathBind{Inner: loopbackBind().(*wgnet.UDPBind)}
	tn, err := Start(context.Background(), Config{
		PrivateKey: &priv, ServerPublicKey: srv,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.66.1/32")},
		Endpoints:  []string{"127.0.0.1:51888", "relay-tls://127.0.0.1:8443"},
		TUN:        newFakeTUN(), Bind: bind, Clock: clk,
		Backoff: []time.Duration{10 * time.Second},
		Resolve: func(_ context.Context, ep string) (netip.AddrPort, error) {
			ep = strings.TrimPrefix(ep, "relay-tls://")
			return netip.ParseAddrPort(ep)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()

	ipcEndpoint := func() string {
		var buf bytes.Buffer
		if err := tn.dev.IpcGetOperation(&buf); err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(buf.String(), "\n") {
			if strings.HasPrefix(line, "endpoint=") {
				return strings.TrimPrefix(line, "endpoint=")
			}
		}
		return ""
	}
	if got := ipcEndpoint(); got != "127.0.0.1:51888" {
		t.Fatalf("initial endpoint %q", got)
	}

	// Handshake failure arms backoff; when it fires the client rotates.
	tn.ep.failure()
	clk.Advance(10 * time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for tn.State().Index != 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tn.State().Index != 2 {
		t.Fatalf("did not rotate to relay: %+v", tn.State())
	}
	if got := ipcEndpoint(); got != "relay-tls://127.0.0.1:8443" {
		t.Fatalf("relay rotation programmed %q, want relay-tls marker", got)
	}

	tn.ep.failure()
	clk.Advance(10 * time.Second)
	deadline = time.Now().Add(2 * time.Second)
	for tn.State().Index != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tn.State().Index != 1 {
		t.Fatalf("did not rotate back to direct: %+v", tn.State())
	}
	if got := ipcEndpoint(); got != "127.0.0.1:51888" {
		t.Fatalf("direct rotation programmed %q, want 127.0.0.1:51888", got)
	}
}
