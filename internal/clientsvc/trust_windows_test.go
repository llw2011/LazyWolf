//go:build windows

package clientsvc

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"lazywolf/internal/wininstall"
)

func TestInstallAccessBoundaries(t *testing.T) {
	// Synthetic descriptors only. Never create an installation, change a
	// live DACL, or depend on the elevation of the process running tests.
	const user = "S-1-5-21-1-2-3-1001"
	const admin = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	for _, tc := range []struct {
		name, sddl string
		anchor, ok bool
	}{
		{"new directory", installDirSDDL, false, true},
		{"new executable", strings.ReplaceAll(installDirSDDL, "OICI", ""), false, true},
		{"trusted installer", "O:" + wininstall.TrustedInstallerSID + "D:(A;;FA;;;" + wininstall.TrustedInstallerSID + ")(A;;FRFX;;;BU)(A;OICIIO;FA;;;CO)", true, true},
		{"system owner", "O:SYD:(A;;FA;;;SY)(A;;0x1200a9;;;AU)", false, true},
		{"user owner", "O:" + user + "D:P(A;;FA;;;BA)(A;;FRFX;;;BU)", false, false},
		{"no owner", "D:(A;;FA;;;BA)", false, false},
		{"no access rules", "O:BA", false, false},
		{"write file", admin + "(A;;FW;;;BU)", false, false},
		{"delete child on Program Files", admin + "(A;;0x40;;;AU)", true, false},
		{"grant inherited writes", admin + "(A;OICIIO;GW;;;BU)", false, false},
		{"inherited generic write", admin + "(A;ID;GW;;;AU)", false, false},
		{"write attributes", admin + "(A;;0x100;;;BU)", false, false},
		{"delete", admin + "(A;;SD;;;BU)", false, false},
		{"rewrite permissions", admin + "(A;;WD;;;" + user + ")", false, false},
		{"change owner", admin + "(A;;WO;;;SU)", false, false},
		{"broad full access", admin + "(A;;GA;;;WD)", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatal(err)
			}
			if err := wininstall.CheckACL(sd, tc.anchor); (err == nil) != tc.ok {
				t.Fatalf("expected trusted=%t, got %v", tc.ok, err)
			}
		})
	}
}

func TestInstalledImageMustHaveFixedName(t *testing.T) {
	const base = "C:\\example\\LazyWolfClient"
	for _, unrelated := range []string{base + "\\different.exe", base + "\\..\\" + imageName, base + "\\" + imageName + ":alternate"} {
		if err := secureInstalledImage(base, unrelated); err == nil {
			t.Fatalf("accepted unexpected image %q", unrelated)
		}
	}
}
