//go:build windows

// Package desktopsetup is the installer's read-only desktop role check.
// Paths and command arguments never come from the installer UI or registry.
package desktopsetup

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/ota"
	"lazywolf/internal/version"
	"lazywolf/internal/winlocal"
)

var (
	ErrElevated    = errors.New("请从开始菜单打开懒狼，安装助手不能以管理员身份启动个人目录里的程序")
	ErrUnavailable = errors.New("无法确认当前用户的懒狼客户端，请用安装包检查")
)

const (
	desktopName = "lazywolf-desktop.exe"
	setupKey    = `Software\LazyWolf\Setup\Desktop`
)

// DesktopState distinguishes the user's desktop from the machine service.
// Elevation never changes recognition. It prevents only the launch action.
func DesktopState() string {
	state, _ := inspect(nil)
	return state
}

// OpenDesktop repeats every check with the files pinned until CreateProcess.
// The desktop's normal single-instance gate recalls an already open window.
func OpenDesktop() error {
	var elevated, n uint32
	err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevated)), 4, &n)
	return openAsUser(elevated, n, err, inspect)
}

func openAsUser(elevated, n uint32, err error, check func(func(string) error) (string, error)) error {
	if err != nil || n != 4 || elevated != 0 {
		return ErrElevated
	}
	_, err = check(launch)
	return err
}

func launch(path string) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return ErrUnavailable
	}
	// No shell, runas, inherited installer handles, command line or temp cwd.
	app, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ErrUnavailable
	}
	cmd, _ := windows.UTF16PtrFromString(syscall.EscapeArg(path))
	dir, _ := windows.UTF16PtrFromString(system)
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var proc windows.ProcessInformation
	if windows.CreateProcess(app, cmd, nil, nil, false, 0, nil, dir, &si, &proc) != nil {
		return ErrUnavailable
	}
	windows.CloseHandle(proc.Thread)
	windows.CloseHandle(proc.Process)
	return nil
}

func serviceState() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "review"
	}
	exe := filepath.Join(base, "LazyWolfClient", "LazyWolfDesktop.exe")
	present, err := clientsvc.Installed(exe)
	if err != nil {
		return "review"
	}
	if !present {
		return "absent"
	}
	if !clientsvc.IsInstalledImage(exe) {
		return "review"
	}
	return "managed"
}

func inspect(start func(string) error) (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || !winlocal.Valid(base) {
		return "review", ErrUnavailable
	}
	dir := filepath.Join(base, "Programs", "LazyWolfDesktop")
	path := filepath.Join(dir, desktopName)
	k, err := registry.OpenKey(registry.CURRENT_USER, setupKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		// A missing key alone doesn't prove that a fresh install is safe.
		if noImage(path) {
			return serviceState(), ErrUnavailable
		}
		return "review", ErrUnavailable
	}
	if err != nil {
		return "review", ErrUnavailable
	}
	defer k.Close()
	prior, typ, err := k.GetStringValue("Path")
	if err != nil || typ != registry.SZ || !strings.EqualFold(prior, dir) {
		return "review", ErrUnavailable
	}
	hash, typ, err := k.GetStringValue("FileHash")
	if err != nil || typ != registry.SZ || !digestOK(hash) {
		return "review", ErrUnavailable
	}
	if _, _, err := k.GetValue("Incomplete", nil); !errors.Is(err, registry.ErrNotExist) {
		return "review", ErrUnavailable
	}
	// Hold each ancestor without delete sharing. Locking only the EXE
	// would still allow a parent directory to be swapped before launch.
	for _, d := range ancestors(dir) {
		pin, err := winlocal.PinDirectory(d)
		if err != nil {
			return "review", ErrUnavailable
		}
		defer pin.Close()
	}
	if !idle(path) {
		return "review", ErrUnavailable
	}
	file, err := winlocal.OpenLocked(path)
	if err != nil {
		return "review", ErrUnavailable
	}
	defer file.Close()
	current, ok := committed(path)
	if !ok {
		return "review", ErrUnavailable
	}
	installed := identify(file, hash, current, helperBytes)
	state := classify(installed, version.Version, serviceState())
	if state == "review" || !idle(path) {
		return "review", ErrUnavailable
	}
	if start != nil {
		return state, start(path)
	}
	return state, nil
}

func ancestors(dir string) []string {
	var dirs []string
	for len(dir) > 3 {
		dirs = append(dirs, dir)
		dir = filepath.Dir(dir)
	}
	slices.Reverse(dirs)
	return dirs
}

func noImage(path string) bool {
	for _, p := range append(ancestors(filepath.Dir(path)), path) {
		ptr, err := windows.UTF16PtrFromString(p)
		if err != nil {
			return false
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if errors.Is(err, os.ErrNotExist) {
			return true
		}
		if err != nil || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false
		}
	}
	return false
}

func idle(exe string) bool {
	f, err := winlocal.OpenLocked(exe + ".ota.lock")
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()
	st, err := f.Stat()
	return err == nil && st.Size() == 0
}

func classify(installed, current, service string) string {
	a, b := ota.WindowsCode(installed), ota.WindowsCode(current)
	switch {
	case a == 0 || b == 0:
		return "review"
	case a < b:
		return "older"
	case a > b:
		return "newer"
	case service == "managed":
		return "both"
	default:
		return "installed"
	}
}

func digestOK(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 64 && err == nil
}

// Accept only a completed, flat transaction. A pending record may contain
// valid releases for both sides of a switch, neither of which we may run.
func committed(exe string) (ota.Signed, bool) {
	f, err := winlocal.OpenLocked(exe + ".ota.json")
	if err != nil {
		return ota.Signed{}, errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(raw) > 8192 {
		return ota.Signed{}, false
	}
	return journal(raw)
}

func journal(raw []byte) (ota.Signed, bool) {
	var r struct {
		Current, Previous   ota.Signed
		OldHash, OldVersion string
		Pending             bool
		Undo                *bool `json:",omitempty"`
		Running, Connected  bool
		Profile             string
	}
	if json.Unmarshal(raw, &r) != nil || r.Pending || r.Undo != nil && *r.Undo ||
		r.Running || r.Connected || r.Profile != "" || r.Previous != (ota.Signed{}) || r.OldVersion != "" {
		return ota.Signed{}, false
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return ota.Signed{}, false
	}
	if r.Current == (ota.Signed{}) {
		return ota.Signed{}, r.OldHash == ""
	}
	return r.Current, digestOK(r.OldHash) && !strings.EqualFold(r.OldHash, r.Current.Manifest.SHA256)
}

func imageBytes(f *os.File) []byte {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 512 || st.Size() > ota.MaxPayload {
		return nil
	}
	b := make([]byte, st.Size())
	if _, err := f.ReadAt(b, 0); err != nil {
		return nil
	}
	return b
}

func helperBytes() []byte {
	path, err := os.Executable()
	if err != nil {
		return nil
	}
	f, err := winlocal.OpenLocked(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	return imageBytes(f)
}

// Registry Version is the installer version, and FileHash can predate OTA.
// Neither registry value is a signature. Compare full bytes with the bundled
// client, its exact verified publisher, or a signed, committed OTA manifest.
func identify(f *os.File, hash string, current ota.Signed, helper func() []byte) string {
	if current != (ota.Signed{}) {
		if current.Manifest.Rollback || ota.VerifyFile(f, current, ota.Windows) != nil {
			return ""
		}
	} else {
		image := imageBytes(f)
		if image == nil || !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(image)), hash) {
			return ""
		}
		original := helper()
		if !bytes.Equal(original, image) {
			pin := publisher(original)
			if len(pin) == 0 || !bytes.Equal(pin, publisher(image)) {
				return ""
			}
		}
	}
	info, err := buildinfo.Read(f)
	if err != nil || info.Path != "lazywolf/cmd/lazywolf-desktop" {
		return ""
	}
	v := fileVersion(f.Name())
	if current != (ota.Signed{}) && current.Manifest.Version != v {
		return ""
	}
	return v
}

func fileVersion(name string) string {
	var h windows.Handle
	n, err := windows.GetFileVersionInfoSize(name, &h)
	if err != nil || n == 0 || n > 1<<20 {
		return ""
	}
	data := make([]byte, n)
	p := unsafe.Pointer(&data[0])
	if windows.GetFileVersionInfo(name, 0, n, p) != nil {
		return ""
	}
	var v *windows.VS_FIXEDFILEINFO
	var size uint32
	if windows.VerQueryValue(p, `\`, unsafe.Pointer(&v), &size) != nil ||
		v == nil || size < uint32(unsafe.Sizeof(*v)) || v.Signature != 0xfeef04bd || v.FileVersionLS&65535 != 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", v.FileVersionMS>>16, v.FileVersionMS&65535, v.FileVersionLS>>16)
}
