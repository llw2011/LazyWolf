package console

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/ota"
	"lazywolf/internal/tlspin"
)

const (
	networkFeedURL = "https://updates.example.com/client/"
	networkSyncAPI = "/lazywolf/api/updates/sync"
)

type networkBundle struct {
	data   []byte
	signed ota.Signed
}

type networkTransport func(*http.Request) (*http.Response, error)

func (f networkTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Both installations trust one publisher. Only the transport knows that
// the public-looking URL actually points to the local test TLS listener.
type networkFeed struct {
	client *http.Client
	hits   atomic.Int32
	old    atomic.Bool
}

func newNetworkFeed(t *testing.T, releases, previous map[string]networkBundle) *networkFeed {
	t.Helper()
	feed := &networkFeed{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feed.hits.Add(1)
		if r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" ||
			r.Header.Get(devicecatalog.DeviceHeader) != "" || r.Header.Get(CSRFHeader) != "" {
			t.Error("unexpected method or private headers sent to publisher")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		current := releases
		if feed.old.Load() {
			current = previous
		}
		for product, bundle := range current {
			if r.RequestURI == "/client/"+product+".lwupdate" {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", strconv.Itoa(len(bundle.data)))
				_, _ = w.Write(bundle.data)
				return
			}
		}
		t.Error("unexpected publisher path")
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	feed.client = &http.Client{Transport: networkTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "updates.example.com" || r.URL.User != nil {
			return nil, errors.New("unexpected publisher origin")
		}
		local := r.Clone(r.Context())
		local.URL.Host = server.Listener.Addr().String()
		return server.Client().Transport.RoundTrip(local)
	})}
	return feed
}

type networkHome struct {
	*tsrv
	device, token string
}

func (h networkHome) sync(t *testing.T, action string) {
	t.Helper()
	req := map[string]string{"action": action}
	if action == "enable" {
		req["source"] = networkFeedURL
	}
	want(t, h.req("POST", networkSyncAPI, req), 200, "")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := h.srv.official.waitIdle(ctx); err != nil {
		t.Fatal(err)
	}
	w := h.req("GET", networkSyncAPI, nil)
	want(t, w, 200, "")
	status := body[struct{ Enabled, Running bool }](t, w)
	if status.Enabled != (action != "disable") || status.Running {
		t.Fatalf("unexpected state after %s", action)
	}
}

func (h networkHome) notOffered(t *testing.T, signed ota.Signed) {
	t.Helper()
	path := "/lazywolf" + deviceUpdatesPath + signed.Manifest.Product
	want(t, publishedDeviceReq(h.tsrv, h.device, h.token, path), 204, "")
	if w := publishedDeviceReq(h.tsrv, h.device, h.token, path+"/"+signed.Manifest.SHA256); w.Code != 404 {
		t.Fatalf("direct download of unpublished payload returned %d", w.Code)
	}
}

func (h networkHome) offered(t *testing.T, signed ota.Signed) {
	t.Helper()
	path := "/lazywolf" + deviceUpdatesPath + signed.Manifest.Product
	w := publishedDeviceReq(h.tsrv, h.device, h.token, path)
	want(t, w, 200, "")
	if body[ota.Signed](t, w) != signed {
		t.Fatal("approved manifest changed")
	}
	w = publishedDeviceReq(h.tsrv, h.device, h.token, path+"/"+signed.Manifest.SHA256)
	if w.Code != 200 || int64(w.Body.Len()) != signed.Manifest.Size ||
		fmt.Sprintf("%x", sha256.Sum256(w.Body.Bytes())) != signed.Manifest.SHA256 {
		t.Fatal("approved download does not match the signed payload")
	}
}

func exerciseNetworkApprovals(t *testing.T, key ed25519.PublicKey, releases, previous map[string]networkBundle) {
	t.Helper()
	feed := newNetworkFeed(t, releases, previous)
	newHome := func() networkHome {
		ts, id, token, _ := testUpdates(t)
		ts.srv.official.client = feed.client
		ts.srv.official.key = key
		ts.srv.updates.inspect = func(f *os.File, product string) (ota.Signed, int64, error) {
			return ota.InspectWithKey(f, product, key)
		}
		w := ts.req("GET", networkSyncAPI, nil)
		want(t, w, 200, "")
		if body[struct{ Enabled bool }](t, w).Enabled {
			t.Fatal("automatic sync enabled without consent")
		}
		return networkHome{ts, id, token}
	}
	a, b := newHome(), newHome()
	if feed.hits.Load() != 0 {
		t.Fatal("contacted publisher before opt-in")
	}
	for _, home := range []networkHome{a, b} {
		home.sync(t, "enable")
		w := home.req("GET", adminUpdatesPath, nil)
		want(t, w, 200, "")
		views := body[[]updateView](t, w)
		if len(views) != len(releases) {
			t.Fatal("missing platform")
		}
		for i, product := range []string{ota.Windows, ota.Android} {
			view, s := views[i], releases[product].signed
			if view.Product != product || view.Current != nil || view.Candidate == nil || *view.Candidate != s.Manifest || view.ID != releaseID(s) {
				t.Fatal("expected an unpublished verified candidate")
			}
			home.notOffered(t, s)
		}
	}
	if feed.hits.Load() != 4 {
		t.Fatal("each family should independently fetch both platforms")
	}
	win, android := releases[ota.Windows].signed, releases[ota.Android].signed
	post := func(home networkHome, s ota.Signed, action string, status int) {
		t.Helper()
		path := adminUpdatesPath + "/" + s.Manifest.Product + "/" + action
		want(t, home.req("POST", path, map[string]string{"id": releaseID(s)}), status, "")
	}
	post(a, win, "publish", 200)
	a.offered(t, win)
	a.notOffered(t, android)
	b.notOffered(t, win)
	post(b, android, "publish", 200)
	b.offered(t, android)
	b.notOffered(t, win)
	a.notOffered(t, android)
	if previous == nil {
		verifyNetworkClient(t, a, win)
		verifyNetworkClient(t, b, android)
	}
	post(a, win, "stop", 204)
	a.notOffered(t, win)
	if previous != nil {
		before := feed.hits.Load()
		feed.old.Store(true)
		a.sync(t, "check")
		b.sync(t, "check")
		if feed.hits.Load() != before+4 {
			t.Fatal("both families must actually check the replayed releases")
		}
	}
	checkApprovals := func() {
		for _, check := range []struct {
			home      networkHome
			published string
			stopped   bool
		}{{a, ota.Windows, true}, {b, ota.Android, false}} {
			w := check.home.req("GET", adminUpdatesPath, nil)
			want(t, w, 200, "")
			views := body[[]updateView](t, w)
			if len(views) != len(releases) {
				t.Fatal("missing platform after replay")
			}
			for _, item := range views {
				s := releases[item.Product].signed
				if item.Product == check.published {
					if item.CurrentID != releaseID(s) || item.Candidate != nil || item.Stopped != check.stopped {
						t.Fatal("committed release or withdrawal changed")
					}
				} else if item.ID != releaseID(s) || item.Current != nil {
					t.Fatal("pending approval changed")
				}
			}
		}
		a.notOffered(t, win)
		a.notOffered(t, android)
		b.notOffered(t, win)
		b.offered(t, android)
	}
	checkApprovals()
	before := feed.hits.Load()
	for _, home := range []networkHome{a, b} {
		home.sync(t, "disable")
		want(t, home.req("POST", networkSyncAPI, map[string]string{"action": "check"}), 409, "update_sync_disabled")
		// Reopen the actual stores with empty in-memory publication caches.
		// With release fixtures use New's unmodified embedded verification key.
		inspect := home.srv.updates.inspect
		home.restartConsole()
		t.Cleanup(home.srv.Close)
		if previous != nil {
			home.srv.updates.inspect = inspect
		}
		home.login()
		if state := home.srv.official.snapshot(); state.Enabled || state.Running || state.Source != networkFeedURL {
			t.Fatal("disabled settings lost on restart")
		}
	}
	checkApprovals()
	if feed.hits.Load() != before {
		t.Fatal("disabled server contacted publisher")
	}
}

func TestOfficialNetworksIndependentApprovals(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	bundles := func(version string) map[string]networkBundle {
		m := make(map[string]networkBundle)
		for _, p := range []string{ota.Windows, ota.Android} {
			data, s := updateBundle(t, key, p, version, false, p+" test payload "+version)
			m[p] = networkBundle{data, s}
		}
		return m
	}
	exerciseNetworkApprovals(t, pub, bundles("0.1.28"), bundles("0.1.27"))
}

// Read only the signed release bundles. The installed-package path and the
// two family stores are never used as download destinations.
func TestOfficialNetworksReleaseFixtures(t *testing.T) {
	run := flag.Lookup("test.run")
	if os.Getenv("LAZYWOLF_OTA_FIXTURES") != "1" || run == nil || run.Value.String() == "" {
		t.Skip("requires a focused, explicitly enabled release test")
	}
	releases := make(map[string]networkBundle)
	for p, parent := range map[string]string{ota.Windows: "desktop", ota.Android: "android"} {
		matches, err := filepath.Glob(filepath.Join("..", "..", "artifacts", "releases", parent, "*", p+".lwupdate"))
		if err != nil || len(matches) != 1 {
			t.Fatalf("want one signed %s package, found %d", parent, len(matches))
		}
		f, err := os.Open(matches[0])
		if err != nil {
			t.Fatal(err)
		}
		s, _, err := ota.Inspect(f, p)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(matches[0])
		if err != nil {
			t.Fatal(err)
		}
		releases[p] = networkBundle{data, s}
	}
	exerciseNetworkApprovals(t, ota.ReleaseKey(), releases, nil)
}

func verifyNetworkClient(t *testing.T, home networkHome, s ota.Signed) {
	t.Helper()
	srv := httptest.NewUnstartedServer(home.srv.Handler())
	home.srv.hosts[srv.Listener.Addr().String()] = true
	srv.StartTLS()
	defer srv.Close()
	psk, err := home.st.DevicePSK(home.device)
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Zero()
	src, err := ota.NewSource(srv.URL, "/lazywolf", home.device, tlspin.Of(srv.Certificate()).String(), home.st.ServerPublicKey(), psk)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Clear()
	offer, err := ota.Check(t.Context(), src, s.Manifest.Product)
	if err != nil || offer != s {
		t.Fatalf("client received wrong offer: %v", err)
	}
	last, events := int64(-1), 0
	path, err := ota.Download(t.Context(), src, offer, t.TempDir(), func(received, total int64) {
		if total != s.Manifest.Size || received <= last || received > total {
			t.Error("invalid client byte progress")
		}
		last = received
		events++
	})
	if err != nil || last != s.Manifest.Size || events < 3 {
		t.Fatalf("client download: %v, %d events", err, events)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := ota.VerifyFile(f, offer, s.Manifest.Product); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s %s approved in own network, %d verified bytes, %d progress events", s.Manifest.Product, s.Manifest.Version, last, events)
}
