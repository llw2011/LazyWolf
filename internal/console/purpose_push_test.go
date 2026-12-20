package console

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/store"
	"lazywolf/internal/tlspin"
)

// Use the desktop subscriber and real HTTPS handlers together. The old
// catalog stream alone cannot report rejection or cancellation.
func TestPurposePagePush(t *testing.T) {
	for _, outcome := range []string{"approved", "rejected", "cancelled", "reconnected", "already-decided"} {
		t.Run(outcome, func(t *testing.T) {
			ts, d, _ := catalogFixtureForPurpose(t, devicecatalog.PurposeOffice)
			defer ts.srv.Close()
			ts.login()
			psk, err := ts.st.DevicePSK(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer psk.Zero()
			var reads, writes, upgrades atomic.Int32
			type connKey struct{}
			sockets := make(chan net.Conn, 2)
			handler := ts.srv.Handler()
			h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case consoleMount + devicecatalog.PurposePath:
					if r.Method == http.MethodGet {
						reads.Add(1)
					} else {
						writes.Add(1)
					}
				case consoleMount + devicecatalog.StreamPath:
					upgrades.Add(1)
					select {
					case sockets <- r.Context().Value(connKey{}).(net.Conn):
					default:
						t.Error("unexpected extra subscription")
					}
				}
				handler.ServeHTTP(w, r)
			}))
			h.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
				return context.WithValue(ctx, connKey{}, c)
			}
			ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), true)] = true
			h.StartTLS()
			defer h.Close()
			src, err := devicecatalog.NewPurposeSource(h.URL, consoleMount, d.ID, tlspin.Of(h.Certificate()).String(), ts.st.ServerPublicKey(), psk)
			if err != nil {
				t.Fatal(err)
			}
			defer src.Clear()
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			state, err := devicecatalog.ChangePurpose(ctx, src, "home", "")
			if err != nil || state.Request == nil {
				t.Fatal("submission failed", err)
			}
			decide := func() {
				t.Helper()
				if outcome == "cancelled" {
					_, err := ts.st.AddServiceWithGrants(store.Service{
						Name: "shelf", TargetHost: "127.0.0.1", Port: 80, TargetPort: 8080, Proto: store.TCP,
					}, "", []string{d.ID})
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				body := map[string]any{"request_id": state.Request.ID, "decision": "reject"}
				if outcome != "rejected" {
					body["decision"], body["service_ids"] = "approve", []string{}
				}
				want(t, ts.req("POST", "/api/devices/"+d.ID+"/purpose-decision", body), 204, "")
			}
			if outcome == "already-decided" {
				decide()
			}
			states := make(chan devicecatalog.PurposeState, 4)
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = devicecatalog.WatchPurpose(ctx, src, func(s devicecatalog.PurposeState) {
					select {
					case states <- s:
					case <-ctx.Done():
					}
				})
			}()
			defer func() { cancel(); <-done }()
			next := func() devicecatalog.PurposeState {
				t.Helper()
				select {
				case s := <-states:
					return s
				case <-ctx.Done():
					t.Fatal("no purpose update without a manual refresh")
					return devicecatalog.PurposeState{}
				}
			}
			// The purpose watch stays subscribed even with no pending request,
			// so every case opens one live stream before any decision.
			wantStreams := int32(1)
			if outcome != "already-decided" {
				first := next()
				if first.Request == nil || first.Request.ID != state.Request.ID {
					t.Fatal("missing pending snapshot")
				}
				if outcome == "reconnected" {
					// Drop only this loopback stream just before approval.
					_ = (<-sockets).Close()
					wantStreams++
				}
				decide()
			}
			result := next()
			wanted, purpose := outcome, "office"
			if outcome != "rejected" && outcome != "cancelled" {
				wanted, purpose = "approved", "home"
			}
			if result.Request != nil || result.Result != wanted || result.Purpose != purpose {
				t.Fatalf("unexpected result %q, purpose %q", result.Result, result.Purpose)
			}
			if reads.Load() != 1 || writes.Load() != 1 || upgrades.Load() != wantStreams {
				t.Fatalf("reads=%d submissions=%d streams=%d", reads.Load(), writes.Load(), upgrades.Load())
			}
		})
	}
}
