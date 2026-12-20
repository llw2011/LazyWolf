//go:build windows

package wininstall

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestHostImageACL(t *testing.T) {
	// Use synthetic security descriptors only. In particular, the test
	// never opens an installed image or writes permissions to the machine.
	const base = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	const installer = "S-1-5-21-1-2-3-1001"
	const other = "S-1-5-21-1-2-3-1002"
	caller, err := windows.StringToSid(installer)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, sddl string
		ok         bool
	}{
		{"creation owner expanded", base + "(A;ID;FA;;;" + installer + ")", true},
		{"already protected", base + "(A;;FRFX;;;BU)", true},
		{"custom reader preserved", base + "(A;;FR;;;" + other + ")", true},
		{"allow read but no write", base + "(D;;GW;;;BU)", true},
		{"foreign creator", base + "(A;ID;FA;;;" + other + ")", false},
		{"explicit full control", base + "(A;;FA;;;" + installer + ")", false},
		{"writable by users", base + "(A;ID;FW;;;BU)", false},
		{"executable denied", base + "(D;;GX;;;BU)", false},
		{"untrusted owner", "O:" + installer + "D:P(A;;FA;;;BA)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatal(err)
			}
			acl, err := hostImageACL(sd, caller)
			if (err == nil) != tc.ok {
				t.Fatalf("want ok=%t, got %v", tc.ok, err)
			}
			if !tc.ok {
				return
			}
			if !usableImageACL(acl) {
				t.Fatal("missing ordinary user read and execute")
			}
			custom, denied, creator := false, false, false
			for i := uint32(0); i < uint32(acl.AceCount); i++ {
				var ace *windows.ACCESS_ALLOWED_ACE
				if err := windows.GetAce(acl, i, &ace); err != nil {
					t.Fatal(err)
				}
				sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
				if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
					denied = sid.IsWellKnown(windows.WinBuiltinUsersSid) && ace.Mask == windows.GENERIC_WRITE
					continue
				}
				if !trustedInstallPrincipal(sid) && ace.Mask&^imageReadExecute != 0 {
					t.Fatal("unsafe grant survived")
				}
				if sid.String() == other && ace.Mask == windows.FILE_GENERIC_READ {
					custom = true
				}
				if sid.Equals(caller) && ace.Mask == imageReadExecute {
					creator = true
				}
			}
			if (tc.name == "custom reader preserved" && !custom) || (tc.name == "allow read but no write" && !denied) || (tc.name == "creation owner expanded" && !creator) {
				t.Fatal("lost expected grant")
			}
		})
	}
}
