package lwmobile

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/tlspin"
)

type testWindowListener chan string

func (f testWindowListener) OnUpdate([]byte)   { f <- "update" }
func (f testWindowListener) OnFrame([]byte)    { f <- "frame" }
func (f testWindowListener) OnClosed(c string) { f <- c }

func TestHomeWindowMobilePinAndGuard(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	profile := func(pin string) string {
		return profileJSON(t, func(m map[string]any) {
			m["catalog_version"] = 1
			m["console_origin"] = server.URL
			m["console_spki_sha256"] = pin
			m["device_id"] = "dev_0123456789abcdef"
			m["preshared_key"] = true
		})
	}
	const svc = "svc_1234567890abcdef"
	pin := tlspin.Of(server.Certificate()).String()
	l := make(testWindowListener, 1)
	for _, tc := range []struct {
		id    string
		width int32
	}{
		{"../invalid", 390}, {svc, 0}, {svc, 1921},
	} {
		key := newKey(t)
		if w, err := OpenHomeWindow(profile(pin), key, tc.id, tc.width, 780, l); err == nil || w != nil || !isZero(key) {
			t.Fatal("accepted malformed input or retained key")
		}
	}
	for _, tc := range []struct {
		pin, code string
		calls     int32
	}{
		{strings.Repeat("1", 64), "pin_mismatch", 0},
		{pin, "unavailable", 1},
	} {
		key := newKey(t)
		w, err := OpenHomeWindow(profile(tc.pin), key, svc, 390, 780, l)
		if err != nil || !isZero(key) {
			t.Fatal("failed to start or retained key")
		}
		defer w.Close()
		select {
		case code := <-l:
			if code != tc.code || requests.Load() != tc.calls {
				t.Fatalf("bad close %q or requests %d", code, requests.Load())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("unexpected timeout")
		}
		if w.Send(`{"kind":"backspace"}`) == nil {
			t.Fatal("accepted a gesture after closure")
		}
	}
}
