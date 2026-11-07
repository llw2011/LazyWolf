package phoneprivacy

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type capabilityRunner struct {
	t                 *testing.T
	help, probe       string
	helpErr, probeErr error
	probed            bool
}

func (r *capabilityRunner) Run(_ context.Context, args ...string) (string, error) {
	if slices.Equal(args, []string{"-s", "USBONE", "shell", "cmd", "package", "help"}) {
		return r.help, r.helpErr
	}
	// The probe must select the confirmed user and may never supply a target.
	if !slices.Equal(args, []string{"-s", "USBONE", "shell", "cmd", "package", "install-existing", "--user", "12"}) {
		r.t.Fatalf("unexpected command: %q", args)
	}
	r.probed = true
	return r.probe, r.probeErr
}

func TestInstallExistingCapability(t *testing.T) {
	const missing = "Error: package name not specified"
	for _, tc := range []struct {
		name, help, probe string
		helpErr, probeErr error
		supported, probed bool
	}{
		{"declared", "  install-existing [--user USER_ID] PACKAGE", "", nil, nil, true, false},
		{"undocumented", "Package manager (package) commands:\n  install [options]", missing + "\r\n", adbExitStatus(255), adbExitStatus(1), true, true},
		{"mentions only", "See install-existing to restore packages", "Unknown command: install-existing", nil, adbExitStatus(255), false, true},
		{"missing user option", "install-existing PACKAGE", "Error: Unknown option: --user", nil, adbExitStatus(1), false, true},
		{"misleading success", "", missing, nil, nil, false, true},
		{"unexpected status", "", missing, nil, adbExitStatus(255), false, true},
		{"transport failure", "", missing, nil, errors.New("disconnected"), false, true},
		{"extra error", "", missing + "\nPermission denied", nil, adbExitStatus(1), false, true},
		{"permission denial", "Permission Denial", "", adbExitStatus(255), nil, false, false},
		{"help timeout", "", "", context.DeadlineExceeded, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &capabilityRunner{t: t, help: tc.help, helpErr: tc.helpErr, probe: tc.probe, probeErr: tc.probeErr}
			err := (&Manager{runner: r}).installExistingSupported(context.Background(), "USBONE", 12)
			if (err == nil) != tc.supported || r.probed != tc.probed {
				t.Fatalf("supported=%t probed=%t err=%v", err == nil, r.probed, err)
			}
		})
	}
}
