package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/paths"
	"lazywolf/internal/relaypair"
	"lazywolf/internal/store"
	"lazywolf/internal/wininstall"
)

const (
	relayServiceName = "LazyWolfRelay"
	relayProgram     = "lazywolf-relay.exe"
	relaySettings    = "relay.json"
	freshRelay       = 0
	stoppedRelay     = 10
	runningRelay     = 11
	unknownRelay     = 12
	portConflict     = 13
	invalidRelay     = 14
	retainedRelay    = 15
)

var errUnowned = errors.New("unverified relay installation")

// The service reads its own protected settings, never a caller-selected
// directory, configuration file or service account.
type serviceSettings struct {
	Host    string `json:"host"`
	Control string `json:"control"`
	Public  string `json:"public"`
}

func parseServiceArgs(action string, args []string) (string, serviceSettings, bool) {
	var dest string
	var cfg serviceSettings
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if action == "check" {
		fs.StringVar(&dest, "target", "", "")
	}
	if action == "check" || action == "install" {
		fs.StringVar(&cfg.Host, "host", "", "")
		fs.StringVar(&cfg.Control, "control-port", "", "")
		fs.StringVar(&cfg.Public, "public-port", "", "")
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || action == "check" && dest == "" {
		return "", serviceSettings{}, false
	}
	if cfg.Host == "" {
		return dest, serviceSettings{}, cfg.Control == "" && cfg.Public == ""
	}
	cfg.Host = strings.ToLower(cfg.Host)
	if cfg.Control == "" {
		cfg.Control = "39743"
	}
	if cfg.Public == "" {
		cfg.Public = "39744"
	}
	return dest, cfg, cfg.valid()
}

func (c serviceSettings) valid() bool {
	if c.Public == c.Control || c.Host != strings.ToLower(c.Host) || claimuri.CheckHost(c.Host) != nil {
		return false
	}
	for _, port := range []string{c.Control, c.Public} {
		endpoint := net.JoinHostPort(c.Host, port)
		if s, err := relaypair.Address(endpoint); err != nil || s != endpoint {
			return false
		}
	}
	return true
}

func (c serviceSettings) listenIP() string {
	if claimuri.IsLoopbackHost(c.Host) {
		return "127.0.0.1"
	}
	return "0.0.0.0"
}

func (c serviceSettings) options(dir string) options {
	bind := c.listenIP()
	return options{
		data:    filepath.Join(dir, "identity"),
		control: net.JoinHostPort(c.Host, c.Control), public: net.JoinHostPort(c.Host, c.Public),
		controlListen: net.JoinHostPort(bind, c.Control), publicListen: net.JoinHostPort(bind, c.Public),
	}
}

// Reserve both ports concurrently, but never call listen from the preflight
// helper. Creating a public listener belongs only to the installed service.
func (c serviceSettings) available() bool {
	if !c.valid() {
		return false
	}
	var data windows.WSAData
	if windows.WSAStartup(0x202, &data) != nil {
		return false
	}
	defer windows.WSACleanup()
	for _, port := range []string{c.Control, c.Public} {
		fd, err := windows.Socket(windows.AF_INET, windows.SOCK_STREAM, windows.IPPROTO_TCP)
		if err != nil {
			return false
		}
		defer windows.Closesocket(fd)
		n, _ := strconv.Atoi(port)
		addr := &windows.SockaddrInet4{Port: n}
		copy(addr.Addr[:], net.ParseIP(c.listenIP()).To4())
		if windows.Bind(fd, addr) != nil {
			return false
		}
	}
	return true
}

func installPath() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || len(filepath.VolumeName(base)) != 2 || !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return "", errUnowned
	}
	root, err := windows.UTF16PtrFromString(base[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return "", errUnowned
	}
	for p := base; filepath.Dir(p) != p; p = filepath.Dir(p) {
		if wininstall.CheckObjectLinks(p, true, true, 1) != nil {
			return "", errUnowned
		}
	}
	return filepath.Join(base, relayServiceName, relayProgram), nil
}

func installationOK(exe string, mustExist bool) bool {
	want, err := installPath()
	if err != nil || !strings.EqualFold(want, exe) {
		return false
	}
	for _, p := range []string{filepath.Dir(want), want} {
		if !mustExist {
			if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
				return true
			}
		}
		dir := p != want
		if wininstall.CheckObjectLinks(p, dir, dir, 1) != nil {
			return false
		}
	}
	return true
}

func verifiedPanelPath() (string, error) {
	exe, err := os.Executable()
	if err != nil || !installationOK(exe, true) {
		return "", errUnowned
	}
	return exe, nil
}

func relayData(exe string) string { return filepath.Join(filepath.Dir(exe), "DATA") }

// The installer and service run under different users. Grant SYSTEM and
// Administrators access at creation, without granting the interactive
// installing account permanent individual access to the service identity.
func createPrivateDirectory(path string) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(name, &sa)
}

func safeDataDirectory(path string) bool {
	if wininstall.CheckObjectLinks(path, true, false, 1) != nil {
		return false
	}
	ok, _, err := paths.CheckRestricted(path)
	return err == nil && ok
}

// Missing DATA means first install. A partial or corrupt retained state
// must never silently become a fresh relay with a new identity.
func readSettings(dir string) (serviceSettings, error) {
	var empty, c serviceSettings
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if !safeDataDirectory(dir) || !safeDataDirectory(filepath.Join(dir, "identity")) {
		return empty, errUnowned
	}
	file := filepath.Join(dir, relaySettings)
	if wininstall.CheckObjectLinks(file, false, false, 1) != nil {
		return empty, errUnowned
	}
	f, err := os.Open(file)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(b) > 1024 || json.Unmarshal(b, &c) != nil || !c.valid() {
		return empty, errUnowned
	}
	expected, err := json.Marshal(c)
	if err != nil || !bytes.Equal(b, expected) {
		return empty, errUnowned
	}
	return c, nil
}

func saveNewSettings(dir string, c serviceSettings) error {
	if !c.valid() {
		return errUnowned
	}
	if err := createPrivateDirectory(dir); err != nil {
		return err
	}
	sub := filepath.Join(dir, "identity")
	if err := createPrivateDirectory(sub); err != nil {
		_ = os.Remove(dir)
		return err
	}
	b, err := json.Marshal(c)
	if err == nil {
		err = store.WriteFileAtomic(dir, relaySettings, b)
	}
	if err != nil {
		_ = os.Remove(sub)
		_ = os.Remove(dir)
	}
	return err
}
