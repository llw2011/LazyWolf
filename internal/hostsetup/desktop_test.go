package hostsetup

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/ota"
)

func TestOfficialDesktopRequiresPinnedBuild(t *testing.T) {
	old := officialURL
	defer func() { officialURL = old }()
	for _, value := range []string{"", "https://example.com/lazywolf/" + Filename} {
		officialURL = value
		if CanDownload() {
			t.Fatal("unapproved installer URL")
		}
		if _, err := CheckOfficial(t.Context()); !errors.Is(err, ota.ErrUnavailable) {
			t.Fatal("generic build used a network source")
		}
		if _, _, err := openOfficialDesktop(t.Context(), false); !errors.Is(err, ota.ErrUnavailable) {
			t.Fatal("download did not require a pinned source")
		}
	}
}

func TestDesktopBundleDirectHTTPS(t *testing.T) {
	data := bytes.Repeat([]byte("fixture"), 3000)
	for _, mode := range []string{"range", "ignore range", "whole", "redirect", "missing", "compressed", "partial download"} {
		t.Run(mode, func(t *testing.T) {
			check := mode != "whole" && mode != "partial download"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.RequestURI != "/lazywolf/updates/v1/windows-amd64.lwupdate" ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" ||
					r.Header.Get("User-Agent") != "" || r.Header.Get("Accept-Encoding") != "identity" {
					t.Error("incorrect path or unexpected request metadata")
				}
				if check && r.Header.Get("Range") != "bytes=0-8203" || !check && r.Header.Get("Range") != "" {
					t.Error("unexpected range")
				}
				switch mode {
				case "redirect":
					http.Redirect(w, r, "/forbidden", http.StatusFound)
					return
				case "missing":
					http.NotFound(w, r)
					return
				case "compressed":
					w.Header().Set("Content-Encoding", "gzip")
				case "ignore range":
					r.Header.Del("Range")
				case "partial download":
					r.Header.Set("Range", "bytes=0-8203")
				}
				http.ServeContent(w, r, "bundle", time.Time{}, bytes.NewReader(data))
			}))
			defer server.Close()
			setup := server.URL + "/lazywolf/artifacts/releases/installer/current/" + Filename
			body, size, err := requestDesktopBundle(t.Context(), server.Client().Transport, setup, check)
			if want := map[string]error{"redirect": ota.ErrUnavailable, "missing": ota.ErrNoUpdate,
				"compressed": ota.ErrInvalid, "partial download": ota.ErrInvalid}[mode]; want != nil {
				if !errors.Is(err, want) || body != nil {
					t.Fatal("unexpected response accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer body.Close()
			want := data
			if mode == "range" {
				want = data[:desktopHeaderLimit]
			}
			if got, err := io.ReadAll(body); err != nil || !bytes.Equal(got, want) || size != int64(len(data)) {
				t.Fatalf("unexpected response, body=%d total=%d", len(got), size)
			}
		})
	}
}

func TestDesktopBundleRejectsAmbiguousSourceOrFraming(t *testing.T) {
	const base = "https://example.com/lazywolf/"
	for _, source := range []string{
		"http://example.com/lazywolf/" + Filename, "https://user@example.com/lazywolf/" + Filename,
		"https://example.com/" + Filename, base + Filename + "?query", base + Filename + "#fragment",
		base + "../" + Filename, base + "another.exe",
	} {
		if _, _, err := requestDesktopBundle(t.Context(), nil, source, true); !errors.Is(err, ota.ErrInvalid) {
			t.Fatal("accepted malformed source")
		}
	}
	for _, v := range []string{"", "bytes 0-99/*", "bytes 1-100/140", "bytes 0-98/140",
		"bytes 0-99/99", "bytes 0-99/+140", "bytes 0-99/000140", "bytes 0-99/140,bytes 100-119/140",
		"bytes 0-99/" + strconv.FormatInt(ota.MaxPayload+desktopHeaderLimit+1, 10)} {
		res := &http.Response{StatusCode: http.StatusPartialContent, Header: make(http.Header), ContentLength: 100}
		res.Header.Set("Content-Range", v)
		if _, err := desktopBundleSize(res, true); !errors.Is(err, ota.ErrInvalid) {
			t.Errorf("accepted %q", v)
		}
	}
}

// The fixed, explicitly enabled release check never launches a process or
// installs an update. The supplied pin is not printed, even on failure.
func TestLiveOfficialDesktop(t *testing.T) {
	run := flag.Lookup("test.run")
	source := os.Getenv("LAZYWOLF_CHECK_DESKTOP_SOURCE")
	if run == nil || run.Value.String() != "^TestLiveOfficialDesktop$" || source == "" {
		t.Skip("requires focused live verification")
	}
	if !IsOfficialURL(source) {
		t.Fatal("unrecognized official setup source")
	}
	old := officialURL
	officialURL = source
	defer func() { officialURL = old }()
	files, err := filepath.Glob(filepath.Join("..", "..", "artifacts", "releases", "desktop", "*", ota.Windows+".lwupdate"))
	if err != nil || len(files) != 1 {
		t.Fatal("expected one local signed desktop release")
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatal("local release unavailable")
	}
	defer f.Close()
	want, _, err := ota.Inspect(f, ota.Windows)
	if err != nil || filepath.Base(filepath.Dir(files[0])) != want.Manifest.Version {
		t.Fatal("invalid local release")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	s, err := CheckOfficial(ctx)
	if err != nil || s != want {
		t.Fatalf("official header does not match local release, error %v", err)
	}
	var count int
	last := int64(-1)
	name, err := DownloadOfficial(ctx, s, t.TempDir(), func(n, total int64) {
		if total != s.Manifest.Size || n > total || n <= last || count == 0 && n != 0 {
			t.Fatal("invalid byte progress")
		}
		count++
		last = n
	})
	if err != nil || count < 3 || last != s.Manifest.Size || !strings.HasSuffix(name, ".part") {
		t.Fatalf("official download failed, error %v, progress events %d", err, count)
	}
	payload, err := os.Open(name)
	if err != nil {
		t.Fatal("downloaded payload unavailable")
	}
	defer payload.Close()
	if ota.VerifyFile(payload, want, ota.Windows) != nil {
		t.Fatal("download does not match the local signed payload")
	}
	t.Logf("official Windows %s matched local release, %d verified bytes, %d progress events", s.Manifest.Version, last, count)
}
