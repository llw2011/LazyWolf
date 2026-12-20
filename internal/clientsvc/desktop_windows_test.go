//go:build windows

package clientsvc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/client"
	"lazywolf/internal/desktop"
)

func sampleDesktopStatus() client.LiveStatus {
	const addr = "127.0.0.1:12345"
	return client.LiveStatus{
		Connected: true, LastHandshake: time.Now(), Endpoint: "private-endpoint",
		Forwards: []client.ForwardStatus{{Proto: "tcp", Listen: addr, Target: "private-target"}},
		Launch:   []client.LaunchService{{ID: strings.Repeat("a", 32), Name: "工作电脑", Kind: "rdp", Protocol: "tcp", LocalAddress: addr}},
	}
}

func TestDesktopJournalChangesWithoutConnectionEvents(t *testing.T) {
	dir := t.TempDir()
	j := newJournal(dir)
	s := sampleDesktopStatus()
	j.observe(s)
	first := j.current.Launch
	s.Forwards[0].Total++
	j.observe(s)
	if first == nil || first != j.current.Launch {
		t.Fatal("a counter update changed the launch list")
	}
	s.Launch[0].Name = "客厅电脑"
	j.observe(s)
	c, ok := readStatus(dir)
	if !ok || c.Launch == nil || (*c.Launch)[0].Name != "客厅电脑" || (*first)[0].Name != "工作电脑" {
		t.Fatal("renamed service was lost or mutated a previous snapshot")
	}
	buf, err := os.ReadFile(filepath.Join(dir, stateName))
	if err != nil || bytes.Contains(buf, []byte("private-")) {
		t.Fatal("remote details escaped the launch projection")
	}
	s.Launch = nil
	s.Updated = time.Now()
	j.observe(s)
	stale := sampleDesktopStatus()
	stale.Updated = s.Updated.Add(-time.Second)
	j.observe(stale)
	if c, ok := readStatus(dir); !ok || c.Phase != "connected" || c.Launch != nil {
		t.Fatal("revoked service remained in the active list")
	}
	buf, err = os.ReadFile(filepath.Join(dir, logName))
	if err != nil || strings.Count(string(buf), "\n") != 1 || !strings.HasSuffix(string(buf), " connected forwards=1\n") ||
		bytes.Contains(buf, []byte("电脑")) || bytes.Contains(buf, []byte("127.0.0.1")) {
		t.Fatal("activity or service identities escaped into the event log")
	}
	s = sampleDesktopStatus()
	j.observe(s)
	s.NoNetwork = true
	j.observe(s)
	if c, ok := readStatus(dir); !ok || c.Launch != nil || c.Phase != "offline" {
		t.Fatal("offline shortcuts remained launchable")
	}
}

func TestDesktopRejectsInvalidRows(t *testing.T) {
	for _, change := range []func(*client.LaunchService){
		func(r *client.LaunchService) { r.ID = "some-device" },
		func(r *client.LaunchService) { r.Name = "lazywolf:private" },
		func(r *client.LaunchService) { r.Name = "a\nTitle" },
		func(r *client.LaunchService) { r.Name = "\u202espoof" },
		func(r *client.LaunchService) { r.Name = strings.Repeat("A", 65) },
		func(r *client.LaunchService) { r.LocalAddress = "127.0.0.1:0" },
		func(r *client.LaunchService) { r.LocalAddress = "127.0.0.2:12345" },
		func(r *client.LaunchService) { r.LocalAddress = "192.0.2.23:3389" },
		func(r *client.LaunchService) { r.Protocol = "udp" },
		func(r *client.LaunchService) { r.Kind = "file" },
	} {
		s := sampleDesktopStatus()
		change(&s.Launch[0])
		s.Forwards[0].Listen, s.Forwards[0].Proto = s.Launch[0].LocalAddress, s.Launch[0].Protocol
		if len(launchRows(s)) != 0 {
			t.Fatal("unsafe launch metadata accepted")
		}
	}
	s := sampleDesktopStatus()
	s.Forwards[0].Listen = "127.0.0.1:12346"
	if len(launchRows(s)) != 0 {
		t.Fatal("accepted address absent from forward status")
	}
	row := launchRows(sampleDesktopStatus())[0]
	other := row
	other.ID = strings.Repeat("b", 32)
	if (launchList{row, other}).valid() {
		t.Fatal("accepted duplicate listener")
	}
	other.Protocol, other.Kind = "udp", "udp"
	if !(launchList{row, other}).valid() {
		t.Fatal("rejected distinct listeners on the same port")
	}
	other.ID = row.ID
	if (launchList{row, other}).valid() {
		t.Fatal("accepted duplicate identity")
	}
}

func TestDesktopJournalBoundedRead(t *testing.T) {
	dir := t.TempDir()
	s := client.LiveStatus{Connected: true, LastHandshake: time.Now()}
	for i := 0; i < client.MaxForwards; i++ {
		addr := fmt.Sprintf("127.0.0.1:%d", 10000+i)
		s.Forwards = append(s.Forwards, client.ForwardStatus{Proto: "tcp", Listen: addr})
		s.Launch = append(s.Launch, client.LaunchService{ID: fmt.Sprintf("%032x", i), Name: strings.Repeat("&", 64), Kind: "https", Protocol: "tcp", LocalAddress: addr})
	}
	newJournal(dir).observe(s)
	c, ok := readStatus(dir)
	if !ok || c.Launch == nil || len(*c.Launch) != client.MaxForwards || c.Launch.services()[0].URL != "https://127.0.0.1:10000/" {
		t.Fatal("maximum valid launch list or derived URL failed")
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, stateName), append(b, bytes.Repeat([]byte(" "), maxStateSize)...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readStatus(dir); ok {
		t.Fatal("oversized state accepted")
	}
}

func TestDesktopViewBindsToActivationAndLiveListener(t *testing.T) {
	root := t.TempDir()
	p := locations{base: root, state: root}
	profile := strings.Repeat("f", 64)
	for name, data := range map[string]string{"profile.id": profile, flagName: "1"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	j := newJournal(root)
	s := sampleDesktopStatus()
	j.observe(s)
	st := svc.Status{State: svc.Running, ProcessId: uint32(os.Getpid())}
	query := func() (svc.Status, error) { return st, nil }
	owns := func(pid uint32, rows []desktop.Service) bool {
		return pid == uint32(os.Getpid()) && len(rows) == 1 && rows[0].Name == "工作电脑" && rows[0].URL == ""
	}
	view, err := p.desktopView(query, owns)
	if err != nil || view.PID != st.ProcessId || view.Profile != profile || view.Phase != "已连接" || len(view.Services) != 1 {
		t.Fatalf("valid launch failed: %v", err)
	}
	legacy := j.current
	legacy.AppsVersion = 0
	for _, value := range []connection{legacy, j.current} {
		data, err := json.Marshal(value)
		if err != nil || os.WriteFile(filepath.Join(root, stateName), data, 0600) != nil {
			t.Fatal("failed to prepare app-list compatibility fixture")
		}
		if value.AppsVersion == 0 {
			v, err := p.desktopView(query, owns)
			if err != nil || !v.NeedsUpdate || v.Phase != "已连接" || len(v.Services) != 0 {
				t.Fatal("legacy peer shortcuts escaped into the new app list")
			}
		}
	}
	if _, err := p.desktopView(query, func(uint32, []desktop.Service) bool { return false }); err == nil {
		t.Fatal("accepted a listener from another process")
	}
	st.ProcessId++
	if v, err := p.desktopView(query, owns); err != nil || v.Phase == "已连接" || len(v.Services) != 0 {
		t.Fatal("stale status survived a service restart")
	}
	st.ProcessId--
	if _, err := p.desktopView(query, func(uint32, []desktop.Service) bool {
		s.Launch = nil
		j.observe(s)
		return true
	}); err == nil {
		t.Fatal("accepted a launch revoked during verification")
	}
	st.State = svc.Stopped
	if v, err := p.desktopView(query, owns); err != nil || v.Phase != "已断开" || v.Profile != profile || len(v.Services) != 0 {
		t.Fatal("failed to report a disconnected managed profile")
	}
	if err := os.Remove(filepath.Join(root, flagName)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.desktopView(query, owns); err == nil {
		t.Fatal("inactive profile accepted")
	}
}
