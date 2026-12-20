//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/paths"
)

var errInput = errors.New("fixture input refused")

type fixtureMarker struct {
	Format string `json:"format"`
	Root   string `json:"root"`
	RunID  string `json:"run_id"`
	Closed bool   `json:"closed,omitempty"`
}

// Match desktop-acceptance's scratch naming convention, and reject device,
// network, alternate-stream and ambiguous Windows paths before opening them.
func validateRoot(root string) error {
	volume := filepath.VolumeName(root)
	if len(volume) != 2 || volume[1] != ':' || !filepath.IsAbs(root) || filepath.Clean(root) != root ||
		strings.ContainsAny(root[2:], ":/") {
		return errInput
	}
	for _, part := range strings.Split(root[3:], `\`) {
		if part == "" || strings.TrimRight(part, ". ") != part {
			return errInput
		}
	}
	base, parent := filepath.Base(root), filepath.Base(filepath.Dir(root))
	if !(strings.HasPrefix(base, "desktop-acceptance-") && len(base) > len("desktop-acceptance-")) &&
		!(base == "session" && strings.HasPrefix(parent, "desktop-live-") && len(parent) > len("desktop-live-")) {
		return errInput
	}
	return nil
}

// Pin each ancestor without following reparse points. Keeping these handles
// open without FILE_SHARE_DELETE prevents rename/replacement during the read.
func openPinned(path string, directory bool) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, errInput
	}
	access, share := uint32(windows.GENERIC_READ), uint32(windows.FILE_SHARE_READ)
	if directory {
		access, share = windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE
	}
	h, err := windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, errInput
	}
	f := os.NewFile(uintptr(h), path)
	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(h, &info)
	if err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory ||
		(!directory && info.NumberOfLinks != 1) {
		f.Close()
		return nil, errInput
	}
	return f, nil
}

func readPrivate(path string, max int64) ([]byte, time.Time, error) {
	f, err := openPinned(path, false)
	if err != nil {
		return nil, time.Time{}, errInput
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > max {
		return nil, time.Time{}, errInput
	}
	if ok, _, err := paths.CheckRestricted(path); err != nil || !ok {
		return nil, time.Time{}, errInput
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) != info.Size() {
		clear(b)
		return nil, time.Time{}, errInput
	}
	return b, info.ModTime(), nil
}

func validateMarker(data []byte, root string, modified, now time.Time) error {
	var m fixtureMarker
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || m.Format != "lazywolf-desktop-acceptance/1" || m.Root != root || m.Closed {
		return errInput
	}
	run, err := base64.RawURLEncoding.Strict().DecodeString(m.RunID)
	defer clear(run)
	if err != nil || len(m.RunID) != 43 || len(run) != 32 || modified.After(now.Add(time.Minute)) || now.Sub(modified) > 30*time.Minute {
		return errInput
	}
	return nil
}

func validateClaim(data []byte) error {
	if len(data) == 0 || len(data) > claimuri.MaxLen {
		return errInput
	}
	claim, err := claimuri.Parse(string(data))
	if err != nil || !strings.HasPrefix(claim.URL, "https://127.0.0.1:17861/claim/") {
		return errInput
	}
	return nil
}

func loadClaim(root string) ([]byte, error) {
	if validateRoot(root) != nil {
		return nil, errInput
	}
	var chain []string
	for p := root; ; p = filepath.Dir(p) {
		chain = append(chain, p)
		if filepath.Dir(p) == p {
			break
		}
	}
	var pinned []*os.File
	defer func() {
		for i := len(pinned) - 1; i >= 0; i-- {
			pinned[i].Close()
		}
	}()
	for i := len(chain) - 1; i >= 0; i-- {
		f, err := openPinned(chain[i], true)
		if err != nil {
			return nil, errInput
		}
		pinned = append(pinned, f)
	}
	if ok, _, err := paths.CheckRestricted(root); err != nil || !ok {
		return nil, errInput
	}
	marker, modified, err := readPrivate(filepath.Join(root, "fixture-marker.json"), 4096)
	if err != nil {
		return nil, errInput
	}
	defer clear(marker)
	if validateMarker(marker, root, modified, time.Now()) != nil {
		return nil, errInput
	}
	claim, _, err := readPrivate(filepath.Join(root, "claim-uri-private.txt"), claimuri.MaxLen)
	if err != nil || validateClaim(claim) != nil {
		clear(claim)
		return nil, errInput
	}
	markerAfter, _, err := readPrivate(filepath.Join(root, "fixture-marker.json"), 4096)
	defer clear(markerAfter)
	if err != nil || !bytes.Equal(marker, markerAfter) {
		clear(claim)
		return nil, errInput
	}
	return claim, nil
}
