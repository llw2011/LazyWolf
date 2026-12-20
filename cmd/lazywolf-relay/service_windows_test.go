package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
	"lazywolf/internal/relaypair"
)

func TestRelayServiceSettings(t *testing.T) {
	valid := []string{"-host", "Relay.Example"}
	_, cfg, ok := parseServiceArgs("install", valid)
	if !ok || cfg.Host != "relay.example" || cfg.options("dir").publicListen != "0.0.0.0:39744" || cfg.options("dir").control != "relay.example:39743" {
		t.Fatal("default addresses")
	}
	if _, _, ok := parseServiceArgs("check", valid); ok {
		t.Fatal("missing target")
	}
	for _, bad := range [][]string{
		{"-host", "https://relay.example/"},
		{"-host", " relay.example"},
		{"-host", "relay.example:443"},
		{"-host", "0.0.0.0"},
		{"-host", "127.0.0.1", "-control-port", "39744"},
		{"-host", "127.0.0.1", "-control-port", "65536"},
		{"-host", "127.0.0.1", "-public-port", "01"},
		{"-host", "127.0.0.1", "-public-port", "0"},
		{"-host", "127.0.0.1", "-data", "other"},
		{"-public-port", "8080"},
	} {
		if _, _, ok := parseServiceArgs("install", bad); ok {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, _, ok := parseServiceArgs("start", valid); ok {
		t.Fatal("start allowed config mutation")
	}
	for _, host := range []string{"127.0.0.1", "localhost", "127.0.0.2"} {
		_, cfg, ok := parseServiceArgs("install", []string{"-host", host})
		if !ok || cfg.listenIP() != "127.0.0.1" {
			t.Fatal("loopback host bound externally")
		}
	}
}

func TestRelayServiceRegistrationOwnership(t *testing.T) {
	exe := `C:\Program Files\LazyWolfRelay\lazywolf-relay.exe`
	config := mgr.Config{
		ServiceStartName: "LocalSystem",
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		BinaryPathName:   `"` + exe + `" ` + serviceMarker,
	}
	if !matchesRelay(config, exe) {
		t.Fatal("valid registration rejected")
	}
	for _, path := range []string{config.BinaryPathName + " --data test", exe + " " + serviceMarker, `"` + exe + `" manage`, `"C:\Other\lazywolf-relay.exe" ` + serviceMarker} {
		bad := config
		bad.BinaryPathName = path
		if matchesRelay(bad, exe) {
			t.Error("accepted different image or arguments")
		}
	}
	bad := config
	bad.ServiceStartName = "LocalService"
	if matchesRelay(bad, exe) {
		t.Fatal("accepted other account")
	}
	bad = config
	bad.ServiceType = windows.SERVICE_WIN32_SHARE_PROCESS
	if matchesRelay(bad, exe) {
		t.Fatal("accepted shared service")
	}
	if _, err := verifiedPanelPath(); err == nil {
		t.Fatal("accepted noninstalled test executable")
	}
	if _, handled := platformCommand(nil); handled {
		t.Fatal("uninstalled executable switched to management panel")
	}
	dir := filepath.Join(t.TempDir(), "DATA")
	if cfg, err := readSettings(dir); err != nil || cfg.Host != "" {
		t.Fatal("fresh state")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := readSettings(dir); err == nil {
		t.Fatal("malformed residual state treated as empty")
	}
}

func TestRelayServiceEventBeforeWait(t *testing.T) {
	// Startup can finish between SCM status inspection and beginning to
	// wait. The auto-reset event must still deliver that notification.
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(event)
	if err := windows.SetEvent(event); err != nil {
		t.Fatal(err)
	}
	if err := waitUntil(event, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := waitUntil(event, time.Now()); err != os.ErrDeadlineExceeded {
		t.Fatal("elapsed deadline did not stop startup wait")
	}
}

func TestRelayServiceStatusCodes(t *testing.T) {
	for n, s := range map[int]panelState{
		1: {}, 20: {Address: "relay.example:8443"}, 21: {Address: "relay.example:8443", Paired: true},
		22: {Address: "relay.example:8443", Paired: true, Online: true},
		23: {Address: "relay.example:8443", Expires: 123},
	} {
		if statusCode(s) != n {
			t.Errorf("expected status %d", n)
		}
	}
}

func TestRelayServicePanelLifecycle(t *testing.T) {
	control, public := loopback(t), loopback(t)
	_, portA, _ := net.SplitHostPort(control.Addr().String())
	_, portB, _ := net.SplitHostPort(public.Addr().String())
	cfg := serviceSettings{"127.0.0.1", portA, portB}
	if cfg.available() {
		t.Fatal("occupied ports reported free")
	}
	control.Close()
	if cfg.available() {
		t.Fatal("second port conflict ignored")
	}
	public.Close()
	if !cfg.available() {
		t.Fatal("released ports reported occupied")
	}
	opts := cfg.options(t.TempDir())
	opts.data = privateTestDir(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	ops := make(chan func(*manager))
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serve(ctx, opts, nil, io.Discard, ops, func() { close(ready) }) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("start timeout")
	}
	panel := &panelOwner{address: opts.public}
	issue := func(cmd string) panelState {
		t.Helper()
		result := make(chan panelState, 1)
		select {
		case ops <- func(m *manager) { result <- panel.action(m, cmd) }:
		case <-ctx.Done():
			t.Fatal("dispatch timeout")
		}
		return <-result
	}
	pair := func(st panelState) error {
		t.Helper()
		if st.Expires == 0 || st.Address != opts.public {
			t.Fatal("missing invitation metadata")
		}
		i, err := relaypair.Parse(st.Code, opts.control)
		if err != nil {
			t.Fatal("invalid invitation")
		}
		id, err := relaypair.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		defer id.Close()
		return i.Pair(ctx, id)
	}
	first := issue("INVITE")
	if _, err := os.Stat(filepath.Join(opts.data, "invite.txt")); !os.IsNotExist(err) {
		t.Fatal("invitation file written")
	}
	if status := issue("STATUS"); status.Code != "" || status.Expires == 0 || status.Paired {
		t.Fatal("invalid pending status")
	}
	if s := issue("CANCEL"); s.Code != "" || s.Expires != 0 || s.Paired {
		t.Fatal("cancel failed")
	}
	if pair(first) == nil {
		t.Fatal("cancelled invite still valid")
	}
	if err := pair(issue("INVITE")); err != nil {
		t.Fatal("enrolment failed")
	}
	if status := issue("STATUS"); !status.Paired || status.Online || status.Code != "" || status.Expires != 0 {
		t.Fatal("incorrect status after pairing")
	}
	if st := issue("INVITE"); st.Address != "" || st.Code != "" {
		t.Fatal("unapproved replacement")
	}
	next := issue("ROTATE")
	if status := issue("STATUS"); !status.Paired || status.Expires == 0 || status.Code != "" {
		t.Fatal("rotation invalidated existing pairing")
	}
	if err := pair(next); err != nil {
		t.Fatal("rotation failed")
	}
	if st := issue("STATUS"); !st.Paired || st.Expires != 0 {
		t.Fatal("rotation incomplete")
	}
	if st := issue("REVOKE"); st.Paired || st.Expires != 0 || st.Code != "" {
		t.Fatal("revocation failed")
	}
}
