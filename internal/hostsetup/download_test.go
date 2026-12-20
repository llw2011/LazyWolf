package hostsetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func quiet(Phase, int) {}

func TestGenericBuildNeverDownloads(t *testing.T) {
	if officialURL != "" || CanDownload() || IsOfficialURL("https://example.com/"+Filename) {
		t.Fatal("generic build must have no download origin")
	}
	if err := download(context.Background(), io.Discard, func(Phase, int) { t.Fatal("started download") }); !errors.Is(err, ErrDownload) {
		t.Fatal(err)
	}
}

func TestSetupDownloadTLS(t *testing.T) {
	image := bytes.Repeat([]byte("12345678"), 32768)
	const count = 262144
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
			t.Error("unexpected download metadata")
		}
		switch r.URL.Path {
		case "/setup":
			w.Write(image)
		case "/redirect":
			http.Redirect(w, r, "/setup", http.StatusFound)
		case "/short":
			w.Write([]byte("short"))
		case "/compressed":
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(image)
		default:
			http.NotFound(w, r)
		}
	}))
	defer source.Close()
	transport := source.Client().Transport
	var buf bytes.Buffer
	var progress []int
	err := fetch(context.Background(), transport, source.URL+"/setup", &buf, count, func(phase Phase, percent int) {
		if phase != Downloading || percent < 0 || percent > 100 || len(progress) > 0 && percent <= progress[len(progress)-1] || buf.Len()*100/count != percent {
			t.Fatalf("incorrect progress %d at %d bytes", percent, buf.Len())
		}
		progress = append(progress, percent)
	})
	if err != nil || !bytes.Equal(buf.Bytes(), image) || len(progress) < 3 || progress[0] != 0 || progress[len(progress)-1] != 100 {
		t.Fatalf("download %v, %v", err, progress)
	}
	for _, u := range []string{source.URL + "/redirect", source.URL + "/missing", source.URL + "/short", source.URL + "/compressed", strings.Replace(source.URL, "https:", "http:", 1) + "/setup", strings.Replace(source.URL, "https://", "https://user@", 1) + "/setup"} {
		if err := fetch(context.Background(), transport, u, io.Discard, count, quiet); err == nil {
			t.Fatalf("accepted %s", u)
		}
	}
}

func TestSetupRequiresExactImage(t *testing.T) {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("good")))
	for _, in := range []string{"good", "Good", "good-extra", "goo", ""} {
		err := transfer(context.Background(), strings.NewReader(in), io.Discard, 4, quiet)
		if (err == nil) != (len(in) == 4) || matches(strings.NewReader(in), 4, digest) != (in == "good") {
			t.Fatal(in, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	err := transfer(ctx, bytes.NewReader(make([]byte, 128<<10)), io.Discard, 128<<10, func(_ Phase, p int) { n = p; cancel() })
	if !errors.Is(err, context.Canceled) || n != 50 {
		t.Fatal(n, err)
	}
}
