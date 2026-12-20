//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/paths"
)

// All tests use synthetic tokens and pixels. None creates a window, calls the
// message loop, changes clipboard contents, contacts a fixture or uses a device.
func syntheticClaim(t *testing.T, host string) []byte {
	t.Helper()
	s, err := claimuri.Build("https://"+host+"/claim/"+strings.Repeat("A", 43), strings.Repeat("1", 64))
	if err != nil {
		t.Fatal("synthetic fixture generation failed")
	}
	return []byte(s)
}

func syntheticMarker(t *testing.T, root string, closed bool) []byte {
	t.Helper()
	b, err := json.Marshal(fixtureMarker{Format: "lazywolf-desktop-acceptance/1", Root: root, RunID: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)), Closed: closed})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOnlyFixedClaimEndpoint(t *testing.T) {
	if validateClaim(syntheticClaim(t, "127.0.0.1:17861")) != nil {
		t.Fatal("normal fixture refused")
	}
	for _, host := range []string{"127.0.0.1:17862", "127.0.0.2:17861", "localhost:17861", "192.0.2.1:17861", "example.test:17861"} {
		if validateClaim(syntheticClaim(t, host)) == nil {
			t.Fatal("non-fixture endpoint accepted")
		}
	}
	for _, b := range [][]byte{nil, []byte("invalid"), bytes.Repeat([]byte{'x'}, 513), append(syntheticClaim(t, "127.0.0.1:17861"), '\n')} {
		if validateClaim(b) == nil {
			t.Fatal("invalid or overlong claim accepted")
		}
	}
}

func TestMarkerIdentityAndFreshness(t *testing.T) {
	root := `C:\Temp\desktop-acceptance-synthetic`
	now := time.Now()
	good := syntheticMarker(t, root, false)
	if validateMarker(good, root, now, now) != nil {
		t.Fatal("matching marker refused")
	}
	for _, tc := range []struct {
		data     []byte
		root     string
		modified time.Time
	}{
		{good, root + "-other", now},
		{syntheticMarker(t, root, true), root, now},
		{good, root, now.Add(-31 * time.Minute)},
		{good, root, now.Add(2 * time.Minute)},
		{append(append([]byte{}, good...), []byte("{}")...), root, now},
		{[]byte(`{"format":"other"}`), root, now},
	} {
		if validateMarker(tc.data, tc.root, tc.modified, now) == nil {
			t.Fatal("invalid marker accepted")
		}
	}
}

func TestPathBoundary(t *testing.T) {
	for _, p := range []string{`C:\Temp\desktop-acceptance-synthetic`, `C:\Temp\desktop-live-synthetic\session`} {
		if validateRoot(p) != nil {
			t.Fatal("valid scratch naming form refused")
		}
	}
	for _, p := range []string{"", `desktop-acceptance-relative`, `C:\Temp\config`, `\\server\share\desktop-acceptance-x`, `\\?\C:\Temp\desktop-acceptance-x`,
		`C:\Temp\desktop-acceptance-x:stream`, `C:\Temp\desktop-acceptance-x.`, `C:\Temp\desktop-acceptance-x `, `C:\Temp\..\desktop-acceptance-x`, `C:/Temp/desktop-acceptance-x`} {
		if validateRoot(p) == nil {
			t.Fatal("ambiguous or unrelated path accepted")
		}
	}
}

func writeSynthetic(t *testing.T, path string, data []byte) {
	t.Helper()
	if os.WriteFile(path, data, 0600) != nil || paths.Restrict(path) != nil {
		t.Fatal("synthetic file write failed")
	}
}

func TestPrivateFixtureReadAndRefusals(t *testing.T) {
	root := filepath.Join(t.TempDir(), "desktop-acceptance-synthetic")
	if os.Mkdir(root, 0700) != nil || paths.Restrict(root) != nil {
		t.Fatal("fixture directory failed")
	}
	marker := filepath.Join(root, "fixture-marker.json")
	claim := filepath.Join(root, "claim-uri-private.txt")
	want := syntheticClaim(t, "127.0.0.1:17861")
	writeSynthetic(t, marker, syntheticMarker(t, root, false))
	writeSynthetic(t, claim, want)
	got, err := loadClaim(root)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("private fixture read failed")
	}
	clear(got)
	writeSynthetic(t, marker, syntheticMarker(t, root, true))
	if _, err = loadClaim(root); err == nil {
		t.Fatal("closed fixture accepted")
	}
	writeSynthetic(t, marker, syntheticMarker(t, root, false))
	writeSynthetic(t, claim, bytes.Repeat([]byte{'a'}, 513))
	if _, err = loadClaim(root); err == nil {
		t.Fatal("oversized file accepted")
	}
	writeSynthetic(t, claim, want)
	alias := filepath.Join(root, "claim-hardlink")
	if os.Link(claim, alias) != nil {
		t.Fatal("cannot establish hardlink test")
	}
	if _, err = loadClaim(root); err == nil {
		t.Fatal("hardlinked claim accepted")
	}
	if os.Remove(alias) != nil {
		t.Fatal("cannot remove synthetic hardlink")
	}
	// Pinned file handles must block replacement and mutation while data is read.
	f, err := openPinned(claim, false)
	if err != nil {
		t.Fatal("pin failed")
	}
	if err = os.WriteFile(claim, []byte("replace"), 0600); err == nil {
		f.Close()
		t.Fatal("pinned file was writable")
	}
	if err = os.Rename(claim, claim+".moved"); err == nil {
		f.Close()
		t.Fatal("pinned file was replaceable")
	}
	f.Close()
}

func TestPixelsHaveQuietZoneAndFinder(t *testing.T) {
	pixels, n, err := makePixels(syntheticClaim(t, "127.0.0.1:17861"))
	if err != nil || n%6 != 0 || len(pixels) != n*n*4 {
		t.Fatal("invalid QR pixel geometry")
	}
	defer clear(pixels)
	black := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			i := (y*n + x) * 4
			v := pixels[i]
			if pixels[i+1] != v || pixels[i+2] != v || pixels[i+3] != 255 || (v != 0 && v != 255) {
				t.Fatal("non-binary pixel")
			}
			if v == 0 {
				black++
			}
			if (x < 24 || y < 24 || x >= n-24 || y >= n-24) && v != 255 {
				t.Fatal("quiet zone is not white")
			}
		}
	}
	if black < 100 || black > n*n/2 {
		t.Fatal("QR contrast absent")
	}
	for y := 0; y < 7; y++ {
		for x := 0; x < 7; x++ {
			wantBlack := x == 0 || y == 0 || x == 6 || y == 6 || (x >= 2 && x <= 4 && y >= 2 && y <= 4)
			gotBlack := pixels[((y+4)*6+3)*n*4+((x+4)*6+3)*4] == 0
			if gotBlack != wantBlack {
				t.Fatal("QR finder pixel orientation wrong")
			}
		}
	}
}
