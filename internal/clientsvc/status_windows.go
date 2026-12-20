//go:build windows

package clientsvc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"

	"lazywolf/internal/client"
	"lazywolf/internal/store"
)

// The updater is the *old* installed executable. Through 0.1.35 it rejects
// the entire service state if any shortcut lacks a real loopback listener,
// or if connection.json exceeds 64 KiB. Keep that contract, even when the
// only grants are browser windows. Older readers ignore the two new fields.
const legacyStateLimit = 64 << 10

type statusFile struct {
	connection
	AppSlot int    `json:",omitempty"`
	AppHash string `json:",omitempty"`
}

// Names never come from the file. Stage the complete launch projection in
// the inactive slot so a failed primary rename leaves the old pair readable.
var appFiles = [...]string{"", "apps-1.json", "apps-2.json"}

// A crash may leave a slot in use. Never inherit identity or grants, and
// never guess a slot if another process holds an exclusive file handle.
func reservedSlot(dir string) int {
	if _, err := os.Lstat(filepath.Join(dir, stateName)); os.IsNotExist(err) {
		return 0
	}
	var prior struct{ AppSlot int }
	b, err := readStatusFile(dir, stateName)
	if err != nil || json.Unmarshal(b, &prior) != nil || prior.AppSlot < 0 || prior.AppSlot >= len(appFiles) {
		return -1
	}
	return prior.AppSlot
}

func appDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func listenerRows(rows launchList) launchList {
	var out launchList
	for _, row := range rows {
		if !client.IsWindowKind(row.Kind) {
			out = append(out, row)
		}
	}
	return out
}

// 0.1.37 and 0.1.38 helpers validate the extended rows during OTA too.
// Keep their recognized window kind on disk. The signed-in UI sees the
// specific dashboard kind, and the tunnel enforces scroll-only regardless.
type storedLaunchRow struct {
	launchRow
	Dashboard bool `json:",omitempty"`
}

func storedRows(rows launchList) []storedLaunchRow {
	out := make([]storedLaunchRow, len(rows))
	for i, row := range rows {
		if row.Kind == "dashboard" {
			row.Kind = "browser"
			out[i].Dashboard = true
		}
		out[i].launchRow = row
	}
	return out
}

func (j *journal) writeStatus(next connection) error {
	disk := statusFile{connection: next}
	if next.Launch != nil && slices.ContainsFunc(*next.Launch, func(r launchRow) bool { return client.IsWindowKind(r.Kind) }) {
		if j.appSlot < 0 {
			j.appSlot = reservedSlot(j.stateDir)
			if j.appSlot < 0 {
				return os.ErrInvalid
			}
		}
		full, err := json.Marshal(storedRows(*next.Launch))
		if err != nil || len(full) > maxStateSize {
			return os.ErrInvalid
		}
		disk.Launch = nil
		if ordinary := listenerRows(*next.Launch); len(ordinary) > 0 {
			disk.Launch = &ordinary
		}
		disk.AppSlot, disk.AppHash = 1+j.appSlot%2, appDigest(full)
		if err := store.WriteFileAtomic(j.stateDir, appFiles[disk.AppSlot], full); err != nil {
			return err
		}
	}
	buf, err := json.Marshal(disk)
	if err != nil || len(buf) > legacyStateLimit {
		return os.ErrInvalid
	}
	if err := store.WriteFileAtomic(j.stateDir, stateName, buf); err != nil {
		return err
	}
	j.appSlot = disk.AppSlot
	// Also discard unreferenced data after a restart, revocation or stop.
	for slot := 1; slot < len(appFiles); slot++ {
		if slot != j.appSlot {
			if path := filepath.Join(j.stateDir, appFiles[slot]); plainPath(path, false) {
				_ = os.Remove(path)
			}
		}
	}
	return nil
}

func readStatusFile(dir, name string) ([]byte, error) {
	path := filepath.Join(dir, name)
	if !plainPath(path, false) {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	// Close before parsing. Even a reader can delay replacement on Windows.
	b, err := io.ReadAll(io.LimitReader(f, maxStateSize+1))
	_ = f.Close()
	if err != nil || len(b) > maxStateSize {
		return nil, os.ErrInvalid
	}
	return b, nil
}

func (disk statusFile) expand(dir string) (connection, bool) {
	if disk.AppSlot == 0 && disk.AppHash == "" {
		return disk.connection, true // includes the inline format from 0.1.36
	}
	if disk.Phase != "connected" || disk.AppSlot < 1 || disk.AppSlot >= len(appFiles) || !opaqueHex(disk.AppHash, 64) {
		return connection{}, false
	}
	b, err := readStatusFile(dir, appFiles[disk.AppSlot])
	var saved []storedLaunchRow
	if err != nil || appDigest(b) != disk.AppHash || json.Unmarshal(b, &saved) != nil {
		return connection{}, false
	}
	rows := make(launchList, len(saved))
	for i, row := range saved {
		rows[i] = row.launchRow
		if row.Dashboard {
			if row.Kind != "browser" {
				return connection{}, false
			}
			rows[i].Kind = "dashboard"
		}
	}
	if !rows.validFor(disk.Forwards) {
		return connection{}, false
	}
	var legacy launchList
	if disk.Launch != nil {
		legacy = *disk.Launch
	}
	if len(rows) <= len(legacy) || !slices.Equal(listenerRows(rows), legacy) {
		return connection{}, false
	}
	disk.Launch = &rows
	return disk.connection, true
}
