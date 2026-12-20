//go:build windows

package clienttray

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/clientsvc"
	"lazywolf/internal/desktop"
)

func exampleView() clientsvc.DesktopView {
	return clientsvc.DesktopView{Phase: "已连接", PID: 30, Profile: "example", Services: []desktop.Service{
		{ID: "web", Name: "A&B", Kind: "https", Protocol: "tcp", LocalAddress: "127.0.0.1:5001"},
		{ID: "ssh", Name: "文件服务器", Kind: "ssh", Protocol: "tcp", LocalAddress: "127.0.0.1:5002"},
		{ID: "pc", Name: "书房", Kind: "rdp", Protocol: "tcp", LocalAddress: "127.0.0.1:5003"},
	}}
}

func TestTrayProviderNameAlreadyIncludesKind(t *testing.T) {
	const name = "书房电脑 · 远程桌面"
	entry := exampleView().Services[2]
	entry.Name = name
	if got := shortcutLabel(entry); got != name {
		t.Fatalf("duplicated service type: %q", got)
	}
}

func TestTrayWindowUsesOnlyOpaqueServiceID(t *testing.T) {
	v := exampleView()
	item := desktop.Service{ID: strings.Repeat("a", 32), Name: "家里的浏览器", Kind: "browser", Protocol: "window"}
	v.Services = append(v.Services, item)
	rows := serviceShortcuts(v)
	if len(rows) != 4 || rows[3].label != item.Name || rows[3].service != item {
		t.Fatal("missing browser shortcut")
	}
	item.Kind, item.Name = "dashboard", "服务统计"
	if label := shortcutLabel(item); label != "看板 · 服务统计" {
		t.Fatal("dashboard shortcut lost its type")
	}
	for _, kind := range []string{"browser", "dashboard"} {
		row := item
		row.Kind, row.LocalAddress = kind, "127.0.0.1:9000"
		if shortcutLabel(row) != "" {
			t.Fatal("window with local endpoint accepted")
		}
		row.LocalAddress, row.ID = "", "bad"
		if shortcutLabel(row) != "" {
			t.Fatal("invalid window ID accepted")
		}
	}
}

func TestTrayShortcutRows(t *testing.T) {
	v := exampleView()
	s := snapshot{state: svc.Running, label: v.Phase, shortcuts: serviceShortcuts(v)}
	items := menu(s, 0)
	var labels []string
	for _, item := range items {
		if item.id.isShortcut() {
			if !item.enabled || item.id != firstShortcut+action(len(labels)) {
				t.Fatalf("unexpected menu command: %+v", item)
			}
			labels = append(labels, item.label)
		}
	}
	if !slices.Equal(labels, []string{"远程桌面 · 书房", "网页 · A&&B", "SSH · 文件服务器"}) {
		t.Fatalf("unexpected menu labels: %v", labels)
	}
	for _, item := range menu(s, reconnect) {
		if item.id.isShortcut() && item.enabled {
			t.Fatal("shortcut enabled during reconnect")
		}
	}
	for _, s := range []snapshot{
		{state: svc.Running, label: "正在连接", shortcuts: s.shortcuts},
		{state: svc.Stopped, label: "已连接", shortcuts: s.shortcuts},
	} {
		for _, item := range menu(s, 0) {
			if item.id.isShortcut() {
				t.Fatal("exposed a stale menu item")
			}
		}
	}
}

func TestTrayBoundsAndFiltersShortcuts(t *testing.T) {
	v := exampleView()
	good := v.Services[2]
	for _, mutate := range []func(*desktop.Service){
		func(s *desktop.Service) { s.Protocol = "udp" },
		func(s *desktop.Service) { s.Kind = "tcp" },
		func(s *desktop.Service) { s.LocalAddress = "192.0.2.1:3389" },
		func(s *desktop.Service) { s.LocalAddress = "127.0.0.1:0" },
		func(s *desktop.Service) { s.Name = "bad\x00name" },
		func(s *desktop.Service) { s.Name = "bad\tname" },
		func(s *desktop.Service) { s.Name = "\u202ehidden" },
		func(s *desktop.Service) { s.ID = "" },
	} {
		bad := good
		mutate(&bad)
		if label := shortcutLabel(bad); label != "" {
			t.Fatalf("unsafe row %q was accepted", label)
		}
	}
	other := good
	other.ID, other.Name, other.LocalAddress = "pc2", "远程桌面 · 书房", "127.0.0.1:6000"
	v.Services = append(v.Services, other)
	if got := serviceShortcuts(v); len(got) != 2 || got[0].service.Kind != "https" {
		t.Fatalf("ambiguous target in tray: %v", got)
	}
	for i := 0; i < maxShortcuts+1; i++ {
		other.ID, other.Name = strconv.Itoa(i), "电脑 "+strconv.Itoa(i)
		other.LocalAddress = "127.0.0.1:" + strconv.Itoa(7000+i)
		v.Services = append(v.Services, other)
	}
	if len(serviceShortcuts(v)) != maxShortcuts || (firstShortcut + maxShortcuts).isShortcut() {
		t.Fatal("unbounded shortcut menu")
	}
}

func TestTraySelectionBindsOriginalServiceAndRejectsStaleEntries(t *testing.T) {
	view := exampleView()
	var opened []desktop.Service
	var readErr error
	s := service{
		query:      func() (svc.State, error) { return svc.Running, nil },
		statusText: func() string { return "已连接" },
		current:    func() (clientsvc.DesktopView, error) { return view, readErr },
		launch:     func(v desktop.Service) error { opened = append(opened, v); return nil },
	}
	shown := s.run(refresh).snapshot
	if len(opened) != 0 || len(shown.shortcuts) != 3 {
		t.Fatal("refresh launched an app or lost a row")
	}
	view.Services[0], view.Services[1] = view.Services[1], view.Services[0]
	for i, row := range shown.shortcuts {
		out := s.selectAction(firstShortcut+action(i), shown)
		if out.message != "" || len(opened) != i+1 || opened[i] != row.service {
			t.Fatalf("reordered service launched a different app: %+v", out)
		}
	}
	for _, mutate := range []func(){
		func() { view.PID++ },
		func() { view.Profile = "changed" },
		func() { view.Phase = "正在连接" },
		func() { view.NeedsUpdate = true },
		func() { view.Services[2].ID = "different" },
		func() { view.Services[2].LocalAddress = "127.0.0.1:7003" },
		func() { view.Services = view.Services[:2] },
		func() { readErr = errors.New("sensitive") },
	} {
		view = exampleView()
		mutate()
		if out := s.selectAction(firstShortcut, shown); len(opened) != 3 || out.message == "" || strings.Contains(out.message, "sensitive") {
			t.Fatalf("did not fail closed: %+v", out)
		}
	}
}

func TestTrayOpenMainIsAnExplicitIndependentAction(t *testing.T) {
	opens := 0
	s := service{
		query:      func() (svc.State, error) { return svc.Stopped, nil },
		statusText: func() string { return "已断开" },
		openMain:   func() error { opens++; return errors.New("sensitive") },
	}
	shown := s.run(refresh).snapshot
	if opens != 0 {
		t.Fatal("opened the main window at logon")
	}
	out := s.selectAction(openDesktop, shown)
	if opens != 1 || out.state != svc.Stopped || out.message == "" || strings.Contains(out.message, "sensitive") {
		t.Fatal("main window command changed the service or exposed raw errors")
	}
}
