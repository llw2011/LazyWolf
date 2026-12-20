//go:build windows

package clientsvc

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/client"
	"lazywolf/internal/desktop"
	"lazywolf/internal/devicecatalog"
)

// DesktopView is one activation of the installed service. Profile is the
// opaque profile.id, never a profile name, directory or connection secret.
type DesktopView struct {
	Phase       string
	Version     string
	Profile     string
	PID         uint32
	NeedsUpdate bool
	Services    []desktop.Service
}

// Explicit projection: adding fields to the tunnel status must never expose
// remote addresses, credentials or command lines in the user-readable file.
type launchRow struct {
	ID, Name, Kind, Protocol, LocalAddress string
}

type launchList []launchRow

func opaqueHex(s string, size int) bool {
	if len(s) != size {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func (list launchList) valid() bool { return list.validFor(client.MaxForwards) }

func (list launchList) validFor(listeners int) bool {
	if len(list) == 0 || len(list) > devicecatalog.MaxServices {
		return false
	}
	ids, addrs := map[string]bool{}, map[string]bool{}
	for _, row := range list {
		if !opaqueHex(row.ID, 32) || ids[row.ID] ||
			row.Name == "" || row.Name != strings.TrimSpace(row.Name) || !utf8.ValidString(row.Name) ||
			utf8.RuneCountInString(row.Name) > 64 || claimuri.LooksLikeClaim(row.Name) ||
			strings.Contains(row.Name, "://") || strings.ContainsFunc(row.Name, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return false
		}
		ids[row.ID] = true
		if client.IsWindowKind(row.Kind) {
			if row.Protocol != "window" || row.LocalAddress != "" {
				return false
			}
			continue
		}
		listeners--
		addr, err := netip.ParseAddrPort(row.LocalAddress)
		if listeners < 0 || err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") ||
			addr.Port() == 0 || addr.String() != row.LocalAddress || addrs[row.Protocol+row.LocalAddress] {
			return false
		}
		switch row.Kind {
		case "rdp", "ssh", "http", "https", "tcp":
			if row.Protocol != "tcp" {
				return false
			}
		case "udp":
			if row.Protocol != "udp" {
				return false
			}
		default:
			return false
		}
		addrs[row.Protocol+row.LocalAddress] = true
	}
	return true
}

func launchRows(s client.LiveStatus) launchList {
	if len(s.Launch) == 0 || len(s.Launch) > devicecatalog.MaxServices {
		return nil
	}
	listening := make(map[string]bool, len(s.Forwards))
	for _, f := range s.Forwards {
		listening[f.Proto+f.Listen] = true
	}
	rows := make(launchList, 0, len(s.Launch))
	for _, item := range s.Launch {
		if !client.IsWindowKind(item.Kind) && !listening[item.Protocol+item.LocalAddress] {
			return nil
		}
		rows = append(rows, launchRow{item.ID, item.Name, item.Kind, item.Protocol, item.LocalAddress})
	}
	if !rows.valid() {
		return nil
	}
	return rows
}

func (list launchList) services() []desktop.Service {
	rows := make([]desktop.Service, 0, len(list))
	for _, item := range list {
		s := desktop.Service{ID: item.ID, Name: item.Name, Kind: item.Kind, Protocol: item.Protocol, LocalAddress: item.LocalAddress}
		if s.Kind == "http" || s.Kind == "https" {
			s.URL = s.Kind + "://" + s.LocalAddress + "/"
		}
		rows = append(rows, s)
	}
	return rows
}

var errDesktop = errors.New("无法确认后台连接，请重新查看连接状态")

func (p locations) activeProfileID() (string, error) {
	path := filepath.Join(p.base, "profile.id")
	if !p.enabled() || !plainPath(path, false) || !plainPath(p.state, true) {
		return "", errDesktop
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errDesktop
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil || !opaqueHex(string(b), 64) {
		return "", errDesktop
	}
	return string(b), nil
}

// A PID may be recycled after a crash. When permitted, reject records older
// than the current service process. A standard user can lack rights to query
// a service account's process. SCM identity and listener ownership are always
// required independently of this extra check.
func currentProcessAt(pid uint32, since time.Time) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	return windows.GetProcessTimes(h, &created, &exited, &kernel, &user) == nil &&
		!since.Before(time.Unix(0, created.Nanoseconds()))
}

// CurrentDesktop also serves a GUI launched from outside Program Files.
// Verify the installed executable and service, never a caller-supplied path.
// Re-read on each launch so a stale menu cannot target a reused local port.
func CurrentDesktop() (DesktopView, error) {
	p, err := location()
	if err != nil || secureInstalledImage(p.base, p.exe) != nil {
		return DesktopView{}, errDesktop
	}
	s, err := openManaged(p.exe, 0)
	if err != nil {
		return DesktopView{}, errDesktop
	}
	defer s.Close()
	return p.desktopView(s.Query, ownedListeners)
}

func (p locations) desktopView(query func() (svc.Status, error), owns func(uint32, []desktop.Service) bool) (DesktopView, error) {
	profile, err := p.activeProfileID()
	if err != nil {
		return DesktopView{}, err
	}
	st, err := query()
	if err != nil {
		return DesktopView{}, errDesktop
	}
	c, _ := readStatus(p.state)
	view := DesktopView{Phase: statusLabel(st, c), PID: st.ProcessId, Profile: profile}
	if st.State == svc.Running && view.PID != 0 && c.PID == int(view.PID) && currentProcessAt(view.PID, c.Since) {
		view.Version = c.Version
	}
	if st.State != svc.Running || c.PID != int(view.PID) || c.Phase != "connected" {
		return view, nil
	}
	// A newer GUI can be opened alongside an older installed service. Its
	// shortcuts cannot be safely distinguished from real grants.
	view.NeedsUpdate = c.AppsVersion != appListVersion
	if view.NeedsUpdate || c.Launch == nil {
		return view, nil
	}
	rows := c.Launch.services()
	if !currentProcessAt(view.PID, c.Since) || !owns(view.PID, rows) {
		return DesktopView{}, errDesktop
	}
	// A revocation or a restart can race the kernel table lookup.
	latest, ok := readStatus(p.state)
	after, err := query()
	if err != nil || after.State != svc.Running || after.ProcessId != view.PID ||
		!ok || latest.PID != c.PID || !latest.Since.Equal(c.Since) || latest.Phase != c.Phase ||
		latest.AppsVersion != appListVersion || latest.Launch == nil || !slices.Equal(*latest.Launch, *c.Launch) {
		return DesktopView{}, errDesktop
	}
	view.Services = rows
	return view, nil
}
