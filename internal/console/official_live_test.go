package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lazywolf/internal/ota"
)

// Only the two public HTTPS downloads leave the test. The admin, approvals,
// device and its delivery endpoints belong to a disposable local home.
func TestLiveOfficialFeed(t *testing.T) {
	run := flag.Lookup("test.run")
	if run == nil || run.Value.String() != "^TestLiveOfficialFeed$" || os.Getenv("LAZYWOLF_CHECK_OFFICIAL_FEED") != "1" {
		t.Skip("requires explicit live verification")
	}
	source, err := normalizeOfficialSource(os.Getenv("LAZYWOLF_OFFICIAL_FEED_URL"))
	if err != nil {
		t.Fatal("set a valid public HTTPS update directory")
	}
	ts, id, token, _ := testUpdates(t)
	ts.srv.updates.inspect = ota.Inspect // Use the release key, not the fixture key.
	home := networkHome{ts, id, token}
	if ts.srv.official.snapshot().Enabled {
		t.Fatal("unexpected automatic sync")
	}
	want(t, home.req("POST", networkSyncAPI, map[string]string{"action": "enable", "source": source}), 200, "")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	if err := ts.srv.official.waitIdle(ctx); err != nil {
		t.Fatal("public feed check timed out")
	}
	results := ts.srv.official.snapshot().Results
	list := home.req("GET", adminUpdatesPath, nil)
	want(t, list, 200, "")
	views := body[[]updateView](t, list)
	releases := make(map[string]ota.Signed)
	for product, folder := range map[string]string{ota.Windows: "desktop", ota.Android: "android"} {
		t.Run(product, func(t *testing.T) {
			paths, err := filepath.Glob(filepath.Join("..", "..", "artifacts", "releases", folder, "*", product+".lwupdate"))
			if err != nil || len(paths) != 1 {
				t.Fatal("need a single signed local candidate")
			}
			local, err := os.Open(paths[0])
			if err != nil {
				t.Fatal("cannot open local candidate")
			}
			defer local.Close()
			want, offset, err := ota.Inspect(local, product)
			if err != nil || want.Manifest.Rollback {
				t.Fatal("invalid local candidate")
			}
			size := offset + want.Manifest.Size
			if results[product] != "ready" {
				t.Fatalf("sync result: %s", results[product])
			}
			dst, err := os.Open(filepath.Join(ts.srv.cfg.UpdateDir, product+".official"))
			if err != nil {
				t.Fatal("cannot open verified download")
			}
			defer dst.Close()
			// Compare the exact on-disk package including its signed header.
			digest := func(f *os.File) []byte {
				h := sha256.New()
				if n, err := io.Copy(h, io.NewSectionReader(f, 0, size+1)); err != nil || n != size {
					t.Fatal("cannot read complete package")
				}
				return h.Sum(nil)
			}
			sum := digest(dst)
			if !bytes.Equal(sum, digest(local)) {
				t.Fatal("official package digest mismatch")
			}
			for _, item := range views {
				if item.Product == product && item.Current == nil && item.Candidate != nil &&
					*item.Candidate == want.Manifest && item.ID == releaseID(want) {
					home.notOffered(t, want)
					releases[product] = want
					t.Logf("pending %s %s (%d bytes), SHA-256 %X", product, want.Manifest.Version, size, sum)
					return
				}
			}
			t.Fatal("expected a matching pending release")
		})
	}
	if t.Failed() {
		return
	}
	for _, product := range []string{ota.Windows, ota.Android} {
		s := releases[product]
		path := adminUpdatesPath + "/" + product
		request := map[string]string{"id": releaseID(s)}
		want(t, home.req("POST", path+"/publish", request), 200, "")
		if product == ota.Windows {
			home.notOffered(t, releases[ota.Android])
		}
		verifyNetworkClient(t, home, s)
		want(t, home.req("POST", path+"/stop", request), 204, "")
		home.notOffered(t, s)
	}
	home.sync(t, "disable")
}
