//go:build windows

package clientsvc

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestManagerChecksExactServiceImage(t *testing.T) {
	const exe = "C:\\Program Files\\LazyWolfClient\\LazyWolfDesktop.exe"
	c := registrationConfig()
	c.BinaryPathName = "\"" + exe + "\" -client-service"
	if Name != "LazyWolfClient" || c.ServiceStartName != "NT SERVICE\\LazyWolfClient" ||
		c.StartType != mgr.StartDisabled || !matchesImage(c, strings.ToLower(exe)) {
		t.Fatalf("invalid registration defaults: %+v", c)
	}
	for _, change := range []func(*mgr.Config){
		func(c *mgr.Config) { c.BinaryPathName = exe + " -client-service" },
		func(c *mgr.Config) { c.BinaryPathName += " -other" },
		func(c *mgr.Config) { c.BinaryPathName = "C:\\other.exe -client-service" },
		func(c *mgr.Config) { c.BinaryPathName = "\"" + exe + "\"" },
		func(c *mgr.Config) { c.ServiceType = windows.SERVICE_WIN32_SHARE_PROCESS },
		func(c *mgr.Config) { c.ServiceStartName = "LocalSystem" },
		func(c *mgr.Config) { c.SidType = windows.SERVICE_SID_TYPE_NONE },
	} {
		other := c
		change(&other)
		if matchesImage(other, exe) {
			t.Errorf("accepted unrelated installation: %+v", other)
		}
	}
	for _, bad := range []string{"client.exe", "\\\\host\\share\\client.exe", "C:\\a\\..\\client.exe",
		"C:\\a.exe:b.exe", "C:\\%user%\\client.exe", exe + "\".exe"} {
		if validImage(bad) {
			t.Errorf("accepted noncanonical image %q", bad)
		}
	}
}

func TestClientServiceAccess(t *testing.T) {
	if _, err := serviceSecurity(nil); err == nil {
		t.Fatal("missing user accepted")
	}
	user, err := windows.StringToSid("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatal(err)
	}
	sd, err := controllerDescriptor(user)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Fatalf("owner: %v, %v", owner, err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 3 {
		t.Fatalf("unexpected access list: %v, %v", acl, err)
	}
	want := map[string]windows.ACCESS_MASK{
		"S-1-5-18":     windows.SERVICE_ALL_ACCESS,
		"S-1-5-32-544": windows.SERVICE_ALL_ACCESS,
		user.String():  windows.SERVICE_QUERY_CONFIG | windows.SERVICE_QUERY_STATUS | windows.SERVICE_START | windows.SERVICE_STOP | windows.SYNCHRONIZE,
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if mask, ok := want[sid]; !ok || mask != ace.Mask || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Errorf("invalid rights for %s: %#x", sid, ace.Mask)
		}
		delete(want, sid)
	}
	if len(want) != 0 {
		t.Fatalf("missing rights for %v", want)
	}
}

// Only synthetic SCM transitions are used. A test must never talk to the
// installed service or require elevation.
type scriptedService struct {
	steps []svc.Status
	calls []string
}

func (s *scriptedService) Query() (svc.Status, error) {
	s.calls = append(s.calls, "query")
	if len(s.steps) == 0 {
		return svc.Status{}, errors.New("unexpected query")
	}
	st := s.steps[0]
	s.steps = s.steps[1:]
	return st, nil
}
func (s *scriptedService) Control(c svc.Cmd) (svc.Status, error) {
	if c != svc.Stop {
		return svc.Status{}, errors.New("unexpected control")
	}
	s.calls = append(s.calls, "stop")
	return svc.Status{}, nil
}
func (s *scriptedService) Start(args ...string) error {
	s.calls = append(s.calls, "start")
	s.calls = append(s.calls, args...)
	return nil
}
func (s *scriptedService) next() error {
	s.calls = append(s.calls, "event")
	if len(s.steps) == 0 {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func TestClientServiceWaitsForNotifications(t *testing.T) {
	off := svc.Status{State: svc.Stopped}
	on := svc.Status{State: svc.Running}
	starting := svc.Status{State: svc.StartPending}
	stopping := svc.Status{State: svc.StopPending}
	failed := svc.Status{State: svc.Stopped, Win32ExitCode: 1066, ServiceSpecificExitCode: 102}
	for _, tc := range []struct {
		name   string
		action uint32
		steps  []svc.Status
		calls  string
		fail   bool
	}{
		{"start", windows.SERVICE_START, []svc.Status{off, starting, on}, "query start query event query", false},
		{"running", windows.SERVICE_START, []svc.Status{on}, "query", false},
		{"manual stop", windows.SERVICE_STOP, []svc.Status{on, on, stopping, off}, "query stop query event query event query", false},
		{"stopping", windows.SERVICE_STOP, []svc.Status{stopping, off}, "query event query", false},
		{"restart", windows.SERVICE_START | windows.SERVICE_STOP, []svc.Status{on, stopping, off, starting, on}, "query stop query event query start query event query", false},
		{"early exit", windows.SERVICE_START, []svc.Status{off, failed}, "query start query", true},
		{"timeout", windows.SERVICE_START, []svc.Status{off, starting}, "query start query event", true},
		{"validate", 0, []svc.Status{starting, off}, "start validate query event query", false},
		{"invalid profile", 0, []svc.Status{failed}, "start validate query", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &scriptedService{steps: tc.steps}
			var err error
			if tc.action == 0 {
				err = validateOnce(s, s.next)
			} else {
				err = changeState(s, tc.action, s.next)
			}
			if (err != nil) != tc.fail || strings.Join(s.calls, " ") != tc.calls || len(s.steps) != 0 {
				t.Fatalf("unexpected command sequence: %v, %v", s.calls, err)
			}
			if tc.name == "timeout" && !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("unexpected timeout: %v", err)
			}
		})
	}
}

type fakePolicy struct {
	actions  []mgr.RecoveryAction
	reset    uint32
	nonCrash bool
}

func (p *fakePolicy) SetRecoveryActions(a []mgr.RecoveryAction, period uint32) error {
	p.actions = slices.Clone(a)
	p.reset = period
	return nil
}
func (p *fakePolicy) ResetRecoveryActions() error { p.actions = nil; p.reset = 0; return nil }
func (p *fakePolicy) SetRecoveryActionsOnNonCrashFailures(value bool) error {
	p.nonCrash = value
	return nil
}
func (p *fakePolicy) RecoveryActions() ([]mgr.RecoveryAction, error) {
	return slices.Clone(p.actions), nil
}
func (p *fakePolicy) ResetPeriod() (uint32, error)                     { return p.reset, nil }
func (p *fakePolicy) RecoveryActionsOnNonCrashFailures() (bool, error) { return p.nonCrash, nil }

func TestClientServiceRestoresRecoveryAfterValidation(t *testing.T) {
	p := new(fakePolicy)
	if err := configureRecovery(p); err != nil {
		t.Fatal(err)
	}
	expected := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}
	for _, result := range []error{nil, os.ErrDeadlineExceeded} {
		err := suspendRecovery(p, func() error {
			if len(p.actions) != 0 {
				t.Fatal("preflight could trigger automatic startup")
			}
			return result
		})
		if !errors.Is(err, result) || !p.nonCrash || p.reset != 86400 || !slices.Equal(p.actions, expected) {
			t.Fatalf("recovery not restored: %+v, %v", p, err)
		}
	}
	p.nonCrash = false
	if err := checkRecovery(p, expected, 86400); err == nil {
		t.Fatal("missing nonzero exit restart not detected")
	}
}
