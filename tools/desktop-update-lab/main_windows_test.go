//go:build windows

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/client"
	"lazywolf/internal/ota"
)

func TestDesktopUpdateLabRejectsUnsignedInput(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ota.Windows+".lwupdate"), []byte("unsigned"), 0600); err != nil {
		t.Fatal(err)
	}
	if run(t.Context(), dir) == nil {
		t.Fatal("accepted an unsigned update")
	}
	if _, err := os.Lstat(filepath.Join(dir, "mock")); !os.IsNotExist(err) {
		t.Fatal("created a profile before verifying the signature")
	}
}

func TestDesktopUpdateLabIsolatedProfile(t *testing.T) {
	data := t.TempDir()
	cert, pin, err := labCert()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{host: "127.0.0.1:19001", log: json.NewEncoder(io.Discard), rechecked: make(chan struct{})}
	if len(cert.Certificate) != 1 || pin.IsZero() || f.createProfile(data, pin) != nil {
		t.Fatal("could not create pinned test profile")
	}
	if f.createProfile(data, pin) == nil {
		t.Fatal("reused an existing test profile")
	}
	p, err := client.Load(data, profileName)
	if err != nil || len(p.Endpoints)+len(p.DNS)+len(p.Forwards) != 0 || p.RelayURL != "" || p.ConsoleOrigin != "https://"+f.host {
		t.Fatal("unexpected profile")
	}
	src, err := client.DesktopUpdateSource(data, profileName)
	if err != nil {
		t.Fatal("could not derive test update source")
	}
	src.Clear()
	for _, path := range []string{updatePath, updatePath + "/bad", "/api/session", "/api/device/catalog", "/"} {
		w := httptest.NewRecorder()
		f.ServeHTTP(w, httptest.NewRequest("GET", "https://"+f.host+path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("unexpected status %d", w.Code)
		}
	}
}

func signedReleaseFixture(t *testing.T) *fixture {
	t.Helper()
	if os.Getenv("LAZYWOLF_OTA_FIXTURES") != "1" || flag.Lookup("test.run").Value.String() == "" {
		t.Skip("requires a focused, explicitly enabled release test")
	}
	matches, err := filepath.Glob(filepath.Join("..", "..", "artifacts", "releases", "desktop", "*", ota.Windows+".lwupdate"))
	if err != nil || len(matches) != 1 {
		t.Fatal("expected one signed Windows update")
	}
	dir, err := filepath.Abs(filepath.Dir(matches[0]))
	if err != nil {
		t.Fatal(err)
	}
	file, err := openBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	s, offset, err := ota.Inspect(file, ota.Windows)
	if err != nil || s.Manifest.Rollback {
		t.Fatal("invalid Windows release")
	}
	return &fixture{
		rechecked: make(chan struct{}),
		release:   s, payload: io.NewSectionReader(file, offset, s.Manifest.Size),
	}
}

func TestDesktopUpdateLabSignedRelease(t *testing.T) {
	f := signedReleaseFixture(t)
	s := f.release
	var events bytes.Buffer
	f.log = json.NewEncoder(&events)
	srv := httptest.NewUnstartedServer(f)
	defer srv.Close()
	f.host = srv.Listener.Addr().String()
	cert, pin, err := labCert()
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	data := t.TempDir()
	if f.createProfile(data, pin) != nil {
		t.Fatal("could not create profile")
	}
	src, err := client.DesktopUpdateSource(data, profileName)
	if err != nil {
		t.Fatal("could not open test source")
	}
	defer src.Clear()
	if got, err := ota.Check(t.Context(), src, ota.Windows); err != nil || got != s {
		t.Fatal("signed check failed")
	}
	var sent int64
	name, err := ota.Download(t.Context(), src, s, t.TempDir(), func(done, total int64) {
		if done < sent || done > total || total != s.Manifest.Size {
			t.Error("invalid byte progress")
		}
		sent = done
	})
	if err != nil || sent != s.Manifest.Size || os.Remove(name) != nil {
		t.Fatal("test payload did not verify or clean up")
	}
	select {
	case <-f.rechecked:
		t.Fatal("fixture stopped before the updated desktop could check again")
	default:
	}
	if second, err := ota.Download(t.Context(), src, s, t.TempDir(), nil); err == nil || second != "" {
		t.Fatal("fixture served the payload twice")
	}
	reopened, err := client.DesktopUpdateSource(data, profileName)
	if err != nil {
		t.Fatal("could not reopen saved update source")
	}
	defer reopened.Clear()
	for i := 0; i < 3; i++ {
		if got, err := ota.Check(t.Context(), reopened, ota.Windows); err != nil || got != s || ota.Newer(got, s.Manifest.Version) {
			t.Fatalf("installed release not recognized on check %d", i+1)
		}
	}
	if second, err := ota.Download(t.Context(), reopened, s, t.TempDir(), nil); err == nil || second != "" {
		t.Fatal("rechecking allowed another download")
	}
	srv.Close()
	select {
	case <-f.rechecked:
	default:
		t.Fatal("fixture did not start the recheck window")
	}
	if !strings.Contains(events.String(), `"event":"download"`) || strings.Count(events.String(), `"event":"recheck"`) != 3 || strings.Contains(events.String(), f.id) {
		t.Fatal("missing or sensitive event")
	}
	t.Logf("Windows %s: %d verified bytes via isolated profile", s.Manifest.Version, sent)
}
