// Command distcheck inspects release bytes, including compressed APK members.
// Diagnostics must never quote matched text, archive names or release paths.
package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"lazywolf/internal/hostsetup"
)

const maxBytes = 256 << 20

type marker struct {
	kind       string
	utf8, wide []byte
}

func newMarker(kind, s string) marker {
	s = strings.ReplaceAll(s, "\\", "/")
	b := []byte(s)
	var wide []byte
	for _, c := range utf16.Encode([]rune(s)) {
		wide = append(wide, byte(c), byte(c>>8))
	}
	fold(b)
	fold(wide)
	return marker{kind, b, wide}
}

func markers(repo string) []marker {
	return []marker{
		newMarker("checkout path", repo),
		newMarker("checkout path", strings.ReplaceAll(filepath.ToSlash(repo), "/", "//")),
		newMarker("profile path", ":/Users/"),
		newMarker("profile path", "://Users//"),
		newMarker("LAN example or address", "192.168."),
		newMarker("dynamic DNS", ".dynu.net"),
		newMarker("dynamic DNS", ".duckdns.org"),
		newMarker("private key", "PRIVATE KEY-----"),
	}
}

// Normalise ASCII without decoding arbitrary executable bytes as Unicode.
func fold(b []byte) {
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		} else if c == '\\' {
			b[i] = '/'
		}
	}
}

type findings map[string]bool

var siteSuffix = newMarker("site-specific homepage", "/lazywolf/home/")
var absoluteSite = regexp.MustCompile(`https?://[a-z0-9.:-]+/lazywolf/home/`)
var absoluteSiteWide = regexp.MustCompile("h\x00t\x00t\x00p\x00(s\x00)?:\x00/\x00/\x00([a-z0-9.:-]\x00)+" + regexp.QuoteMeta(string(siteSuffix.wide)))

func (f findings) scan(data []byte, checks []marker) {
	fold(data)
	if (bytes.Contains(data, siteSuffix.utf8) && absoluteSite.Match(data)) ||
		(bytes.Contains(data, siteSuffix.wide) && absoluteSiteWide.Match(data)) {
		f[siteSuffix.kind] = true
	}
	for _, m := range checks {
		if !f[m.kind] && (bytes.Contains(data, m.utf8) || bytes.Contains(data, m.wide)) {
			f[m.kind] = true
		}
	}
}

func (f findings) inspect(r io.ReaderAt, size int64, apk bool, checks []marker) error {
	if size <= 0 || size > maxBytes {
		return fmt.Errorf("unexpected file size")
	}
	data := make([]byte, size)
	if _, err := r.ReadAt(data, 0); err != nil {
		return fmt.Errorf("unreadable file")
	}
	f.scan(data, checks)
	if !apk {
		return nil
	}
	z, err := zip.NewReader(r, size)
	if err != nil || len(z.File) == 0 || len(z.File) > 16384 {
		return fmt.Errorf("invalid APK")
	}
	remaining := int64(maxBytes)
	for _, entry := range z.File {
		if entry.UncompressedSize64 > uint64(remaining) {
			return fmt.Errorf("APK contents exceed size limit")
		}
		stream, err := entry.Open()
		if err != nil {
			return fmt.Errorf("unreadable APK entry")
		}
		content, err := io.ReadAll(io.LimitReader(stream, remaining+1))
		_ = stream.Close()
		if err != nil || uint64(len(content)) != entry.UncompressedSize64 {
			return fmt.Errorf("invalid APK contents")
		}
		remaining -= int64(len(content))
		f.scan(content, checks)
	}
	return nil
}

func checkFile(path string, checks []marker, official bool) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cannot open input")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("invalid input")
	}
	found := findings{}
	if official && desktopInput(filepath.Base(path)) {
		if err := found.inspectDesktop(file, info.Size(), checks); err != nil {
			return err
		}
	} else if err := found.inspect(file, info.Size(), strings.EqualFold(filepath.Ext(path), ".apk"), checks); err != nil {
		return err
	}
	if len(found) > 0 {
		var kinds []string
		for kind := range found {
			kinds = append(kinds, kind)
		}
		slices.Sort(kinds)
		return fmt.Errorf("blocked markers: %s", strings.Join(kinds, ", "))
	}
	return nil
}

func main() {
	repo, err := os.Getwd()
	if err != nil || len(os.Args) < 2 {
		os.Exit(2)
	}
	args := os.Args[1:]
	pin, official := strings.CutPrefix(args[0], "--desktop-setup-pin=")
	if official {
		args = args[1:]
		if pin != hostsetup.SetupURLSHA256 || len(args) == 0 {
			fmt.Fprintln(os.Stderr, "invalid desktop setup policy")
			os.Exit(2)
		}
	}
	checks := markers(repo)
	failed := false
	for i, path := range args {
		if err := checkFile(path, checks, official); err != nil {
			fmt.Fprintf(os.Stderr, "distribution input %d: %s\n", i+1, err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
	fmt.Printf("Distribution scan: %d files passed\n", len(args))
}
