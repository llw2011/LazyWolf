//go:build windows

package clienttray

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"lazywolf/internal/client"
	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
)

const maxShortcuts = 6

func (a action) isShortcut() bool { return a >= firstShortcut && a < firstShortcut+maxShortcuts }

// The service may restart or replace a loopback port while the popup is open.
// Bind each row to the actual entry displayed, never just a list position.
type shortcut struct {
	pid     uint32
	profile string
	service desktop.Service
	label   string
}

func shortcutLabel(s desktop.Service) string {
	if client.IsWindowKind(s.Kind) {
		if !s.IsWindow() {
			return ""
		}
	} else {
		addr, err := netip.ParseAddrPort(s.LocalAddress)
		if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 ||
			s.ID == "" || s.Protocol != "tcp" {
			return ""
		}
	}
	var kind string
	switch s.Kind {
	case "dashboard":
		kind = "看板"
	case "browser":
		kind = "家里的浏览器"
	case "rdp":
		kind = "远程桌面"
	case "http", "https":
		kind = "网页"
	case "ssh":
		kind = "SSH"
	default:
		return ""
	}
	name := s.Name
	if name == "" || name != strings.TrimSpace(name) || !utf8.ValidString(name) ||
		strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return ""
	}
	// AppendMenuW treats ampersands as accelerator markers.
	name = strings.ReplaceAll(name, "&", "&&")
	if name == kind || strings.HasPrefix(name, kind+" · ") || strings.HasSuffix(name, " · "+kind) {
		return name
	}
	return kind + " · " + name
}

func serviceShortcuts(view clientsvc.DesktopView) []shortcut {
	if view.NeedsUpdate || view.Phase != "已连接" || view.PID == 0 || view.Profile == "" {
		return nil
	}
	var rows []shortcut
	counts := make(map[string]int)
	for _, item := range view.Services {
		if label := shortcutLabel(item); label != "" {
			counts[label]++
			rows = append(rows, shortcut{view.PID, view.Profile, item, label})
		}
	}
	// Keep ambiguous choices in the full window. Give desktops priority
	// without reordering the other items from the user's connection.
	var out []shortcut
	for _, rdp := range []bool{true, false} {
		for _, row := range rows {
			if (row.service.Kind == "rdp") == rdp && counts[row.label] == 1 {
				out = append(out, row)
				if len(out) == maxShortcuts {
					return out
				}
			}
		}
	}
	return out
}

// Only TrackPopupMenu can request a launch. No window message accepts a
// service ID or an executable path.
func (s service) selectAction(a action, shown snapshot) result {
	if a == openDesktop {
		err := s.openMain()
		out := s.run(refresh)
		if err != nil {
			out.message = "无法打开主窗口，请重新打开懒狼。"
		}
		return out
	}
	if !a.isShortcut() {
		return s.run(a)
	}
	out := s.run(refresh)
	i := int(a - firstShortcut)
	if i >= len(shown.shortcuts) || !slices.Contains(out.shortcuts, shown.shortcuts[i]) {
		out.message = "连接或应用已变更，请重新打开托盘菜单。"
	} else if s.launch == nil || s.launch(shown.shortcuts[i].service) != nil {
		out.message = "未能打开应用，请在主窗口查看连接状态后重试。"
	}
	return out
}

func openMainWindow() error {
	return startMainWindow(false)
}

func startMainWindow(toggle bool) error {
	exe, err := os.Executable()
	if err != nil || !(clientsvc.IsInstalledImage(exe) || clientsvc.InterruptedUpdateImage(exe)) {
		return errors.New("unverified desktop executable")
	}
	args := []string{"-managed"}
	if toggle {
		args = append(args, "-toggle")
	}
	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
