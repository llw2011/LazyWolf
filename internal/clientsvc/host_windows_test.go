//go:build windows

package clientsvc

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
)

func TestServiceStatusContainsNoEndpointsAndRotates(t *testing.T) {
	dir := t.TempDir()
	j := newJournal(dir)
	s := client.LiveStatus{Endpoint: "private_endpoint", EndpointError: "private_reason", Forwards: []client.ForwardStatus{{Listen: "private_port", Target: "private_target"}}}
	file := filepath.Join(dir, logName)
	if err := os.WriteFile(file, bytes.Repeat([]byte("x"), maxLogSize), 0600); err != nil {
		t.Fatal(err)
	}
	j.observe(s)
	j.observe(s)
	if fi, err := os.Stat(file + ".1"); err != nil || fi.Size() != maxLogSize {
		t.Fatal("missing rotated log")
	}
	s.Connected = true
	s.EndpointError = ""
	j.observe(s)
	check := func(want string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, stateName))
		var c connection
		if err != nil || json.Unmarshal(b, &c) != nil || c.Phase != want || c.PID != os.Getpid() || bytes.Contains(b, []byte("private")) {
			t.Fatalf("bad state for %s", want)
		}
	}
	check("connecting")
	s.LastHandshake = time.Now()
	j.observe(s)
	check("connected")
	s.NoNetwork = true
	j.observe(s)
	check("offline")
	j.publish("stopped", 0)
	j.observe(s)
	check("stopped")
	b, err := os.ReadFile(file)
	if err != nil || bytes.Contains(b, []byte("private")) || strings.Count(string(b), "retrying") != 1 {
		t.Fatal("connection details leaked or events duplicated")
	}
}

func TestJournalRetriesStateWithoutDuplicatingEvents(t *testing.T) {
	dir := t.TempDir()
	j := newJournal(dir)
	state := filepath.Join(dir, stateName)
	s := client.LiveStatus{Connected: true, LastHandshake: time.Now(), Forwards: make([]client.ForwardStatus, 2)}
	// Block only the atomic state replacement. The event log remains writable.
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	j.observe(s)
	j.observe(s)
	if j.current.Phase == "connected" {
		t.Fatal("failed state write marked successful")
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	j.observe(s)
	j.observe(s)
	b, err := os.ReadFile(state)
	var c connection
	if err != nil || json.Unmarshal(b, &c) != nil || c.Phase != "connected" || c.Forwards != 2 {
		t.Fatal("identical notification did not repair the state file")
	}
	b, err = os.ReadFile(filepath.Join(dir, logName))
	if err != nil || strings.Count(string(b), " connected forwards=2") != 1 {
		t.Fatal("retry duplicated the connection event")
	}
}

func TestServiceDeviceRefusalIsTerminalAndRetryable(t *testing.T) {
	dir := t.TempDir()
	stopped := svc.Status{State: svc.Stopped}
	for _, stopRequested := range []bool{false, true} {
		j := newJournal(dir)
		j.publish("connected", 1)
		j.finish(devicecatalog.ErrDeviceUnauthorized, stopRequested)
		j.observe(client.LiveStatus{Connected: true, LastHandshake: time.Now()})
		c, ok := readStatus(dir)
		if !ok || statusLabel(stopped, c) != "设备授权无效" || c.Forwards != 0 || c.Launch != nil {
			t.Fatal("late callback hid the device refusal")
		}
		if statusLabel(svc.Status{State: svc.Running, ProcessId: uint32(c.PID)}, c) != "设备授权无效" {
			t.Fatal("refusal masked while service was stopping")
		}
	}
	j := newJournal(dir)
	j.publish("connecting", 0)
	j.finish(devicecatalog.ErrAuth, false)
	c, ok := readStatus(dir)
	if !ok || statusLabel(stopped, c) != "连接失败" {
		t.Fatal("generic refusal or prior session mislabeled as device denial")
	}
}

func TestJournalFailedTerminalWriteRejectsLateStatus(t *testing.T) {
	for _, phase := range []string{"stopped", "failed", "unauthorized"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			j := newJournal(dir)
			state := filepath.Join(dir, stateName)
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			j.publish(phase, 0)
			if err := os.Remove(state); err != nil {
				t.Fatal(err)
			}
			j.publish("connected", 2)
			if _, err := os.Stat(state); !os.IsNotExist(err) {
				t.Fatal("late notification revived a closed journal")
			}
			j.publish(phase, 0)
			j.publish("connecting", 0)
			b, err := os.ReadFile(state)
			var c connection
			if err != nil || json.Unmarshal(b, &c) != nil || c.Phase != phase {
				t.Fatal("terminal retry failed or late callback overwrote it")
			}
			b, err = os.ReadFile(filepath.Join(dir, logName))
			if err != nil || strings.Count(string(b), "\n") != 1 {
				t.Fatal("duplicate or post-shutdown event logged")
			}
		})
	}
}

func TestStatusReplacementRecoversAfterReaderCloses(t *testing.T) {
	dir := t.TempDir()
	j := newJournal(dir)
	j.publish("connecting", 0)
	f, err := os.Open(filepath.Join(dir, stateName))
	if err != nil {
		t.Fatal(err)
	}
	// Keep the old snapshot open across the storage layer's bounded
	// sharing-violation retries. The next matching event must still publish.
	j.publish("connected", 2)
	var old connection
	err = json.NewDecoder(f).Decode(&old)
	if closeErr := f.Close(); closeErr != nil || err != nil || old.Phase != "connecting" {
		t.Fatal("reader did not retain original snapshot")
	}
	j.publish("connected", 2)
	if c, ok := readStatus(dir); !ok || c.Phase != "connected" || c.Forwards != 2 {
		t.Fatal("handshake state still stale after reader released the old file")
	}
}

func TestReadStatusRejectsUnusableSnapshots(t *testing.T) {
	dir := t.TempDir()
	for _, input := range []string{`{"Phase":"connected"}`, `{"PID":-1}`, `{"PID":1`, `{"PID":1}` + strings.Repeat(" ", 2048)} {
		if err := os.WriteFile(filepath.Join(dir, stateName), []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok := readStatus(dir); ok {
			t.Fatal("accepted invalid status")
		}
	}
}

func TestProfileProtectionScope(t *testing.T) {
	sid, err := windows.StringToSid("S-1-5-80-100-200-300-400-500")
	if err != nil {
		t.Fatal(err)
	}
	acl := profileSDDL(sid.String())
	for _, sddl := range []string{acl, strings.ReplaceAll(acl, "OICI", "")} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil || checkACL(sd, sid) != nil {
			t.Fatalf("bad service ACL %v", err)
		}
	}
	for _, bad := range []string{acl + "(A;;GR;;;BU)", strings.Replace(acl, "GRGX", "FA", 1), strings.Replace(acl, sid.String(), "WD", 1)} {
		sd, err := windows.SecurityDescriptorFromString(bad)
		if err != nil || checkACL(sd, sid) == nil {
			t.Fatal("accepted unsafe profile permissions")
		}
	}
	if _, err := windows.SecurityDescriptorFromString(stateSDDL(sid.String(), "S-1-5-21-1-2-3-1001")); err != nil {
		t.Fatal(err)
	}
}

func TestPreflightDoesNotStartWithoutActivation(t *testing.T) {
	dir := t.TempDir()
	p := locations{base: dir, private: filepath.Join(dir, "private"), state: dir}
	h := host{p}
	updates := make(chan svc.Status, 4)
	if specific, code := h.Execute([]string{Name}, nil, updates); specific || code != 0 {
		t.Fatal("inactive service should stay stopped")
	}
	if len(updates) != 1 || (<-updates).State != svc.StartPending {
		t.Fatal("inactive service announced running")
	}
	if specific, code := h.Execute([]string{Name, "validate"}, nil, updates); !specific || code == 0 || p.validated() {
		t.Fatal("absent credentials validated")
	}
	if specific, code := h.Execute([]string{Name, "validate", "-anything"}, nil, updates); !specific || code == 0 {
		t.Fatal("accepted unrelated parameters")
	}
	if CheckOwner("unknown") == nil {
		t.Fatal("different administrator allowed")
	}
}

func TestEraseOnlyOwnedState(t *testing.T) {
	root := t.TempDir()
	p := locations{base: root, private: filepath.Join(root, "private"), state: filepath.Join(root, "status")}
	if err := os.Mkdir(p.state, 0700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(p.state, "other")
	log := filepath.Join(p.state, logName)
	for _, f := range []string{keep, log} {
		if err := os.WriteFile(f, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if p.erase() == nil || !plainPath(keep, false) || plainPath(log, false) {
		t.Fatal("unexpected state removal")
	}
}
