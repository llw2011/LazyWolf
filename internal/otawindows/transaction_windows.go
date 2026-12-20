//go:build windows

// Package otawindows replaces only the calling portable executable or the
// verified installed desktop. It never accepts a destination from the network.
package otawindows

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/lock"
	"lazywolf/internal/ota"
)

var (
	errBusy     = errors.New("另一个窗口正在更新，请稍后再试")
	errInvalid  = errors.New("未能验证此更新，已取消安装")
	errRestored = errors.New("已恢复原版本。请重试，仍失败可用新版安装包升级。")
	errRecovery = errors.New("更新未完成，请重新打开懒狼以自动修复")
	errLocation = errors.New("无法在此位置更新，请用当前账户运行新版安装包")
	errInUse    = errors.New("文件正被占用，请关闭其他懒狼窗口后重试")
	errSpace    = errors.New("磁盘空间不足，请清理后重试")
)

// Preserve the failed step after recovery without retaining the OS error
// text, which may include paths, account names or process arguments.
type restoredFailure struct {
	step string
	code syscall.Errno
}

func (e *restoredFailure) Error() string { return errRestored.Error() }
func (e *restoredFailure) Unwrap() error { return errRestored }

func fileFailure(err error) error {
	switch {
	case errors.Is(err, lock.ErrHeld):
		return errBusy
	case errors.Is(err, windows.ERROR_SHARING_VIOLATION), errors.Is(err, windows.ERROR_LOCK_VIOLATION):
		return errInUse
	case errors.Is(err, windows.ERROR_ACCESS_DENIED), errors.Is(err, windows.ERROR_WRITE_PROTECT),
		errors.Is(err, windows.ERROR_NOT_SUPPORTED), errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD):
		return errLocation
	case errors.Is(err, windows.ERROR_DISK_FULL), errors.Is(err, windows.ERROR_HANDLE_DISK_FULL):
		return errSpace
	}
	return nil
}

// The transaction record contains public manifests only, never the download
// origin or the device credential. Previous, OldVersion and Before describe
// an in-flight replacement only. Legacy committed records with these fields
// are readable, but can never authorize a new replacement.
type record struct {
	Current, Previous   ota.Signed
	OldHash, OldVersion string
	Pending             bool
	Undo                bool `json:",omitempty"` // Only for interrupted transactions from older clients.
	Running, Connected  bool
	Profile             string
	Before              *record `json:",omitempty"`
}

// Versions 0.1.23 and 0.1.24 always wrote Undo, including in Before.
// Keep this wire format read-only. Do not rewrite JSON fragments in strings.
type legacyRecord struct {
	Current, Previous   ota.Signed
	OldHash, OldVersion string
	Pending, Undo       bool
	Running, Connected  bool
	Profile             string
	Before              *legacyRecord `json:",omitempty"`
}

func legacyEncoding(r *record) *legacyRecord {
	if r == nil {
		return nil
	}
	return &legacyRecord{
		Current: r.Current, Previous: r.Previous, OldHash: r.OldHash, OldVersion: r.OldVersion,
		Pending: r.Pending, Undo: r.Undo, Running: r.Running, Connected: r.Connected,
		Profile: r.Profile, Before: legacyEncoding(r.Before),
	}
}

func knownJournal(data []byte, r record) bool {
	if len(data) > 8192 {
		return false
	}
	if current, err := json.Marshal(r); err == nil && bytes.Equal(data, current) {
		return true
	}
	legacy, err := json.Marshal(legacyEncoding(&r))
	return err == nil && bytes.Equal(data, legacy)
}

type install struct {
	exe     string
	managed bool
	current string
	// Synthetic tests use the same file transaction without SCM or processes.
	verify func(*os.File, ota.Signed) error
	probe  func(path, want string) error
	stop   func(record) error
	resume func(record, string) error
}

func (i install) backup(hash string) string {
	raw, err := hex.DecodeString(hash)
	if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != hash {
		return ""
	}
	return i.exe + ".ota.previous." + hash
}
func (i install) journal() string { return i.exe + ".ota.json" }

func (i install) read() (record, error) {
	var r record
	f, err := openLocal(i.journal())
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	defer f.Close()
	if i.managed && !clientsvc.ProtectedUpdateFile(i.journal()) {
		return r, errInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(b) > 8192 || json.Unmarshal(b, &r) != nil ||
		(r.Before != nil && (!r.Pending || r.Before.Pending || r.Before.Before != nil)) {
		return record{}, errInvalid
	}
	// Only exact empty markers left by older clients mean no prior OTA.
	// In particular, don't turn an unrelated JSON object into an empty record.
	if r == (record{}) && !knownJournal(b, r) {
		return record{}, errInvalid
	}
	return r, nil
}

func (i install) save(r record) error {
	return i.saveWithCheck(r, nil)
}

func (i install) saveWithCheck(r record, check func() error) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := newStage(i.exe, i.managed)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	return replace(f.Name(), i.journal())
}

// Capture the transaction's file identity before invoking any restart hooks.
// The OTA lock serializes updaters, but does not prevent an external replacement.
func (i install) pendingFile(r record) (os.FileInfo, error) {
	f, err := openLocal(i.journal())
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if !r.Pending || i.managed && !clientsvc.ProtectedUpdateFile(i.journal()) || !matchesJournal(f, r) {
		return nil, errRecovery
	}
	return f.Stat()
}

func matchesJournal(f *os.File, r record) bool {
	got, err := io.ReadAll(io.LimitReader(f, 8193))
	return err == nil && knownJournal(got, r)
}

// Finish only our own pending transaction while run still holds the lock.
// A first failed update must leave no journal. Mark the verified handle for
// deletion instead of closing it and deleting a potentially different path.
func (i install) finish(r record, id os.FileInfo, next record) error {
	check := func() error {
		current, err := i.pendingFile(r)
		// Distinct canonical encodings of the same record also differ in
		// size. Do not accept a format switch mid-transaction either.
		if err != nil || !os.SameFile(id, current) || id.Size() != current.Size() {
			return errRecovery
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	if next != (record{}) {
		return i.saveWithCheck(next, check)
	}
	name, err := windows.UTF16PtrFromString(i.journal())
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), i.journal())
	defer f.Close()
	info, err := f.Stat()
	var attrs windows.ByHandleFileInformation
	if err != nil || !os.SameFile(id, info) || id.Size() != info.Size() || windows.GetFileInformationByHandle(h, &attrs) != nil ||
		attrs.NumberOfLinks != 1 || attrs.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 ||
		!matchesJournal(f, r) {
		return errRecovery
	}
	disposition := [4]byte{1}
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &disposition[0], 4)
}

func digest(f *os.File) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, ota.MaxPayload+1))
	if err != nil || n == 0 || n > ota.MaxPayload {
		return "", errInvalid
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Always verify the copy inside the target directory as well as the input.
// The write is closed and flushed before replacement.
func (i install) stage(src *os.File, hash string, signed *ota.Signed) (string, error) {
	out, err := newStage(i.exe, i.managed)
	if err != nil {
		return "", err
	}
	name := out.Name()
	_, err = io.Copy(out, io.NewSectionReader(src, 0, ota.MaxPayload+1))
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	if err = i.checkFile(name, hash, signed); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func (i install) checkFile(path, hash string, signed *ota.Signed) error {
	f, err := openLocal(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if signed != nil {
		if signed.Manifest.SHA256 != hash || i.verify(f, *signed) != nil {
			return errInvalid
		}
		return nil
	}
	got, err := digest(f)
	if err != nil || got != hash {
		return errInvalid
	}
	return nil
}

func (i install) canReplay(r record) bool {
	return r.Pending && i.backup(r.OldHash) != "" && i.backup(r.Current.Manifest.SHA256) != "" &&
		r.OldHash != r.Current.Manifest.SHA256 && ota.WindowsCode(r.OldVersion) != 0 &&
		ota.WindowsCode(r.Current.Manifest.Version) != 0 && r.OldVersion != r.Current.Manifest.Version &&
		(i.current == r.OldVersion || i.current == r.Current.Manifest.Version)
}

func (i install) run(s ota.Signed, input string, action string) error {
	if action != "install" && action != "recover" {
		return errInvalid
	}
	l, err := lock.Acquire(i.exe + ".ota.lock")
	if err != nil {
		if reason := fileFailure(err); reason != nil {
			return reason
		}
		return errLocation
	}
	defer l.Release()
	prior, err := i.read()
	if err != nil {
		return err
	}
	if prior.Pending {
		if action != "recover" || !i.canReplay(prior) || input != "" || s != (ota.Signed{}) {
			return errRecovery
		}
		id, err := i.pendingFile(prior)
		if err != nil {
			return errRecovery
		}
		if err := i.detachPending(prior); err != nil {
			return err
		}
		if !i.managed && prior.Previous.Signature == "" && i.checkFile(i.exe, prior.OldHash, nil) != nil {
			// No trusted old release on the very first portable update. Only
			// finish if the running executable is the verified new release.
			if prior.Undo || i.current != prior.Current.Manifest.Version ||
				i.checkFile(i.exe, prior.Current.Manifest.SHA256, &prior.Current) != nil || i.probe(i.exe, i.current) != nil {
				return errRecovery
			}
			return i.commit(prior, id)
		}
		return i.restore(prior, id)
	}
	if action != "install" || !ota.Newer(s, i.current) {
		return errInvalid
	}
	if !i.managed {
		// The directory or executable may have changed during download.
		if err := checkReplaceAccess(i.exe); err != nil {
			return err
		}
	}
	r := record{Current: s, OldVersion: i.current, Pending: true, Before: &prior}
	before, err := openLocal(i.exe)
	if err != nil {
		return err
	}
	hash, err := digest(before)
	if err != nil || i.probe(i.exe, i.current) != nil || hash == s.Manifest.SHA256 {
		before.Close()
		return errInvalid
	}
	r.OldHash = hash
	if prior.Current.Manifest.Version == i.current && i.verify(before, prior.Current) == nil {
		r.Previous = prior.Current
	}
	candidate, err := openLocal(input)
	if err != nil {
		before.Close()
		return errInvalid
	}
	signed := &r.Current
	if i.verify(candidate, s) != nil {
		before.Close()
		candidate.Close()
		return errInvalid
	}
	next, err := i.stage(candidate, s.Manifest.SHA256, signed)
	candidate.Close()
	if err != nil {
		before.Close()
		return err
	}
	defer os.Remove(next)
	if i.probe(next, s.Manifest.Version) != nil {
		before.Close()
		return errInvalid
	}
	backup, err := i.stage(before, hash, nil)
	before.Close()
	if err != nil {
		return err
	}
	defer os.Remove(backup)
	if i.managed {
		if err := captureService(&r); err != nil {
			return err
		}
	}
	// A previous interruption may already have left a verified copy here.
	// Never overwrite an unrelated file in the transaction slot.
	if err = i.checkFile(i.backup(hash), hash, nil); errors.Is(err, os.ErrNotExist) {
		if err = moveNew(backup, i.backup(hash)); err != nil {
			return err
		}
	} else if err != nil || i.managed && !clientsvc.ProtectedUpdateFile(i.backup(hash)) {
		return errInvalid
	}
	if err = i.save(r); err != nil {
		i.discardBackup(hash)
		return err
	}
	id, err := i.pendingFile(r)
	if err != nil {
		return errRecovery
	}
	step := "stop"
	err = i.stop(r)
	if err == nil {
		step = "original"
		err = i.checkFile(i.exe, hash, nil)
	}
	if err == nil {
		step = "candidate"
		err = i.checkFile(next, s.Manifest.SHA256, signed)
	}
	if err == nil {
		step = "replace"
		err = replace(next, i.exe)
	}
	if err == nil {
		step = "installed"
		err = i.checkFile(i.exe, s.Manifest.SHA256, signed)
	}
	if err == nil {
		step = "resume"
		err = i.resume(r, s.Manifest.Version)
	}
	if err == nil {
		step = "commit"
		err = i.commit(r, id)
	}
	if err != nil {
		if i.restore(r, id) != nil {
			return errRecovery
		}
		if step == "resume" && errors.Is(err, context.DeadlineExceeded) {
			return ErrResumeTimeout
		}
		failure := &restoredFailure{step: step}
		errors.As(err, &failure.code)
		return failure
	}
	return nil
}

// An interruption can leave two names for exactly the same mapped image.
// The extra name is never the only copy of the running program. Remove only
// the verified alias and restore the normal single-link invariant first.
func (i install) detachPending(r record) error {
	if !r.Pending {
		return errInvalid
	}
	for _, hash := range []string{r.OldHash, r.Current.Manifest.SHA256} {
		if i.backup(hash) == "" || !clientsvc.UpdatePair(i.exe, hash) {
			continue
		}
		dropRetained(i.backup(hash))
		if i.checkFile(i.exe, hash, nil) != nil {
			return errRecovery
		}
		return nil
	}
	return nil
}

func (i install) signature(r record) *ota.Signed {
	if i.managed && r.Undo && r.Current.Signature == "" {
		return nil
	}
	return &r.Current
}

// Never follow a link or remove a hash-shaped name without verifying the
// actual file. Failure to clean up a still-mapped image is not a failed OTA.
func (i install) discardBackup(hash string) {
	path := i.backup(hash)
	if path == "" || i.managed && !clientsvc.ProtectedUpdateFile(path) || i.checkFile(path, hash, nil) != nil {
		return
	}
	dropRetained(path)
}

func (i install) commit(r record, id os.FileInfo) error {
	// The old image can remain mapped until this updater and the UI exit.
	// Retain only its digest for cleanup on the next transaction.
	if err := i.finish(r, id, record{Current: r.Current, OldHash: r.OldHash}); err != nil {
		return err
	}
	i.discardBackup(r.OldHash)
	if r.Before != nil && r.Before.OldHash != r.OldHash {
		i.discardBackup(r.Before.OldHash)
	}
	return nil
}

// Replay is conservative: a foreign replacement is never overwritten.
// A crash before the atomic rename leaves the original image in place.
func (i install) restore(r record, id os.FileInfo) error {
	backup := i.backup(r.OldHash)
	if !r.Pending || backup == "" || ota.WindowsCode(r.OldVersion) == 0 {
		return errRecovery
	}
	if i.checkFile(i.exe, r.OldHash, nil) != nil {
		if i.checkFile(i.exe, r.Current.Manifest.SHA256, i.signature(r)) != nil {
			return errRecovery
		}
		if i.managed && !clientsvc.ProtectedUpdateFile(backup) {
			return errRecovery
		}
		var previous *ota.Signed
		if r.Previous.Signature != "" {
			previous = &r.Previous
		}
		if i.checkFile(backup, r.OldHash, previous) != nil || i.stop(r) != nil || replace(backup, i.exe) != nil {
			return errRecovery
		}
	}
	if i.checkFile(i.exe, r.OldHash, nil) != nil || i.probe(i.exe, r.OldVersion) != nil || i.resume(r, r.OldVersion) != nil {
		return errRecovery
	}
	prior := record{Current: r.Previous}
	if r.Before != nil {
		prior = *r.Before
	}
	if err := i.finish(r, id, prior); err != nil {
		return errRecovery
	}
	i.discardBackup(r.OldHash)
	// A failed post-switch probe can leave the candidate mapped as well.
	i.discardBackup(r.Current.Manifest.SHA256)
	return nil
}
