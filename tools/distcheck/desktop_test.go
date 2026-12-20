package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupURLExceptionIsExact(t *testing.T) {
	const source = "https://download." + "dy" + "nu.net:443/lazywolf/artifacts/releases/installer/1.2.3/LazyWolf-Setup-1.2.3.exe"
	const linked = "\x00" + source + "\x00"
	const flags = "-X lazywolf/internal/hostsetup.officialURL=" + source + " "
	allowed := func(s string) bool { return s == source }
	host := strings.Replace(source, "Setup-", "Setup-Host-", 1)
	if maskSetupURL([]byte("\x00"+host+"\x00"), allowed) ||
		!maskSetupURL([]byte("\x00"+host+"\x00"), func(s string) bool { return s == host }) {
		t.Fatal("the host-only installer requires its own exact URL pin")
	}
	checks := markers("unused-checkout")
	for _, sample := range []string{linked, flags + linked, linked + flags} {
		b := []byte(sample)
		if !maskSetupURL(b, allowed) {
			t.Fatal("missing linked URL")
		}
		f := findings{}
		f.scan(b, checks)
		if len(f) != 0 {
			t.Fatalf("exact pinned setup blocked: %v", f)
		}
	}
	if maskSetupURL([]byte(flags), allowed) {
		t.Fatal("linker metadata alone is insufficient")
	}
	for _, extra := range []string{
		"\x00" + source + "/more\x00", "\x00" + source + "?x=1\x00", "url=" + source + "\x00",
		strings.Replace(linked, "download", "other", 1), strings.Replace(linked, "download", "Download", 1),
		strings.Replace(linked, "1.2.3", "1.2.4", 1), strings.Replace(linked, ":443", ":9443", 1),
		strings.Replace(flags, "officialURL", "other", 1), string(newMarker("", source).wide),
		"https://example.test/lazywolf/home/", "192." + "168.1.1", "PRIVATE " + "KEY-----",
	} {
		b := []byte(linked + "\x00" + extra)
		maskSetupURL(b, allowed)
		f := findings{}
		f.scan(b, checks)
		if len(f) == 0 {
			t.Fatal("an extra unapproved marker was exempted")
		}
	}
}

func TestSetupURLExceptionScope(t *testing.T) {
	const desktop = "lazywolf-desktop-1.2.3-windows-amd64.exe"
	const bundle = "windows-amd64.lwupdate"
	for _, name := range []string{desktop, bundle, desktop + ".bak", "lazywolf-1.2.3-windows-amd64.exe",
		"LazyWolf-Setup-1.2.3.exe", "lazywolf-1.2.3.apk", "android-arm64.lwupdate"} {
		if desktopInput(name) != (name == desktop || name == bundle) {
			t.Fatalf("unexpected desktop scope for %s", name)
		}
	}
	dir := t.TempDir()
	for _, name := range []string{desktop, bundle} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("example."+"dy"+"nu.net"), 0600); err != nil {
			t.Fatal(err)
		}
		checks := markers("unused-checkout")
		if err := checkFile(path, checks, false); err == nil || !strings.Contains(err.Error(), "dynamic DNS") {
			t.Fatal("generic build did not enforce the original policy")
		}
		if err := checkFile(path, checks, true); err == nil || strings.Contains(err.Error(), "dynamic DNS") {
			t.Fatal("renamed payload was treated as a desktop release")
		}
	}
}
