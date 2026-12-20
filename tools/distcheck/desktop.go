package main

import (
	"bytes"
	"debug/buildinfo"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"lazywolf/internal/hostsetup"
	"lazywolf/internal/ota"
)

var desktopName = regexp.MustCompile(`^lazywolf-desktop-[0-9]+\.[0-9]+\.[0-9]+-windows-amd64\.exe$`)

func desktopInput(name string) bool {
	return name == "windows-amd64.lwupdate" || desktopName.MatchString(name)
}

// The caller selects this policy only for signed desktop builds (including
// their pre-sign scan). Authenticode validation remains in the publisher
// gate. A renamed server, an APK or a bundle header gets no URL exception.
func (f findings) inspectDesktop(file *os.File, size int64, checks []marker) error {
	if size <= 0 || size > maxBytes {
		return errors.New("unexpected desktop size")
	}
	var offset int64
	if filepath.Base(file.Name()) == "windows-amd64.lwupdate" {
		s, off, err := ota.Inspect(file, ota.Windows)
		if err != nil || s.Manifest.Rollback {
			return errors.New("invalid desktop bundle")
		}
		offset = off
	}
	data := make([]byte, size)
	if _, err := file.ReadAt(data, 0); err != nil || offset >= size {
		return errors.New("unreadable desktop")
	}
	image := data[offset:]
	info, err := buildinfo.Read(bytes.NewReader(image))
	if err != nil || info.Path != "lazywolf/cmd/lazywolf-desktop" || !bytes.HasPrefix(image, []byte("MZ")) {
		return errors.New("expected Windows desktop image")
	}
	if !maskSetupURL(image, hostsetup.IsOfficialURL) {
		return errors.New("missing pinned desktop installer URL")
	}
	f.scan(data, checks)
	return nil
}

// Match the original bytes before case folding. The Go -X value is NUL
// terminated and may also appear in linker flags in Go build information.
// Never exempt an origin, path prefix, UTF-16 copy, or a URL with a query.
var setupURL = regexp.MustCompile(`https://[a-z0-9.-]+:[0-9]+/lazywolf/artifacts/releases/installer/[0-9.]+/LazyWolf-Setup-(?:Host-)?[0-9.]+\.exe`)

func maskSetupURL(rest []byte, allowed func(string) bool) bool {
	var linked bool
	for {
		pos := setupURL.FindIndex(rest)
		if pos == nil {
			return linked
		}
		before, raw, after := rest[:pos[0]], rest[pos[0]:pos[1]], rest[pos[1]:]
		rest = after
		if len(after) == 0 || !allowed(string(raw)) {
			continue
		}
		switch {
		case len(before) > 0 && before[len(before)-1] == 0 && after[0] == 0:
			linked = true
		case bytes.HasSuffix(before, []byte("-X lazywolf/internal/hostsetup.officialURL=")) && bytes.IndexByte([]byte(" \"\n\x00"), after[0]) >= 0:
		default:
			continue
		}
		clear(raw)
	}
}
