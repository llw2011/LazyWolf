package console

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"lazywolf/internal/ota"
)

const feedArchive = "lazywolf-official-feed.zip"

// The publisher exports exactly two regular files, never a release tree.
func validFeedEntries(files []*zip.File) bool {
	if len(files) != 2 {
		return false
	}
	for i, product := range []string{ota.Windows, ota.Android} {
		f := files[i]
		if f.Name != product+".lwupdate" || !f.Mode().IsRegular() || f.Method != zip.Store ||
			f.UncompressedSize64 != f.CompressedSize64 || f.UncompressedSize64 < 13 ||
			f.UncompressedSize64 > uint64(maxUpdateFile) {
			return false
		}
	}
	return true
}

func TestOfficialFeedLayout(t *testing.T) {
	file := func(name string) *zip.File {
		return &zip.File{FileHeader: zip.FileHeader{Name: name, CompressedSize64: 99, UncompressedSize64: 99}}
	}
	w, a := file("windows-amd64.lwupdate"), file("android-arm64.lwupdate")
	if !validFeedEntries([]*zip.File{w, a}) {
		t.Fatal("valid layout rejected")
	}
	link := file(a.Name)
	link.SetMode(os.ModeSymlink)
	compressed := file(a.Name)
	compressed.Method = zip.Deflate
	for name, entries := range map[string][]*zip.File{
		"missing":    {w},
		"duplicate":  {w, w},
		"extra":      {w, a, file("build-info.json")},
		"nested":     {file("releases/" + w.Name), a},
		"wrong-case": {file(strings.ToUpper(w.Name)), a},
		"traversal":  {w, file("../" + a.Name)},
		"symlink":    {w, link},
		"compressed": {w, compressed},
	} {
		if validFeedEntries(entries) {
			t.Errorf("accepted %s", name)
		}
	}
}

// Run only through build.ps1 -Target official-feed. The production URL
// validation and reader stay intact; the test maps one fake origin to TLS
// loopback and streams the staged ZIP entries without extracting anything.
func TestOfficialFeedStaged(t *testing.T) {
	id := os.Getenv("LAZYWOLF_FEED_STAGE")
	if id == "" || flag.Lookup("test.run").Value.String() == "" {
		t.Skip("requires an explicitly staged release")
	}
	if b, err := hex.DecodeString(id); err != nil || len(b) != 16 {
		t.Fatal("invalid stage ID")
	}
	stage := filepath.Join("..", "..", "artifacts", "releases", "official-feed", ".stage-"+id)
	meta, err := os.ReadFile(filepath.Join(stage, "build-info.json"))
	var info struct {
		Packages []struct {
			File, Version, SHA256 string
			Payload               string `json:"payload_sha256"`
			Code                  int64  `json:"version_code"`
		}
	}
	if err != nil || json.Unmarshal(meta, &info) != nil || len(info.Packages) != 2 {
		t.Fatal("missing release metadata")
	}
	z, err := zip.OpenReader(filepath.Join(stage, feedArchive))
	if err != nil {
		t.Fatal("cannot read feed archive")
	}
	defer z.Close()
	if !validFeedEntries(z.File) {
		t.Fatal("unexpected archive layout")
	}
	for _, prefix := range []string{"/", "/mirror/v1/"} {
		t.Run(prefix, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, f := range z.File {
					if r.Method != http.MethodGet || r.RequestURI != prefix+f.Name {
						continue
					}
					rd, err := f.Open()
					if err != nil {
						t.Error("could not read staged package")
						http.Error(w, "invalid archive", http.StatusInternalServerError)
						return
					}
					defer rd.Close()
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("Content-Length", strconv.FormatUint(f.UncompressedSize64, 10))
					if _, err := io.Copy(w, rd); err != nil {
						t.Error("archive streaming failed")
					}
					return
				}
				http.NotFound(w, r)
			}))
			defer srv.Close()
			const host = "updates.example.com:8443"
			client := &http.Client{Transport: networkTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Scheme != "https" || r.URL.Host != host {
					return nil, errOfficialSource
				}
				local := r.Clone(r.Context())
				local.URL.Host = srv.Listener.Addr().String()
				return srv.Client().Transport.RoundTrip(local)
			})}
			source, err := normalizeOfficialSource("https://" + host + strings.TrimSuffix(prefix, "/"))
			if err != nil {
				t.Fatal(err)
			}
			for i, product := range []string{ota.Windows, ota.Android} {
				p := info.Packages[i]
				h := sha256.New()
				s, err := fetchOfficial(t.Context(), client, source, product, ota.ReleaseKey(),
					func(ota.Signed) (io.Writer, error) { return h, nil }, nil)
				if err != nil || p.File != z.File[i].Name || s.Manifest.Version != p.Version ||
					product == ota.Android && s.Manifest.Code != p.Code ||
					!strings.EqualFold(s.Manifest.SHA256, p.Payload) || fmt.Sprintf("%X", h.Sum(nil)) != p.SHA256 {
					t.Fatalf("%s failed signed release or byte comparison: %v", product, err)
				}
				t.Logf("verified %s%s %s (%d bytes)", prefix, p.File, p.Version, z.File[i].UncompressedSize64)
			}
		})
	}
}
