//go:build windows

package audit

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
)

func rejectReparse(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	a, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	if a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("audit path is a reparse point")
	}
	return nil
}
func rejectHardlinks(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return err
	}
	if info.NumberOfLinks != 1 {
		return errors.New("audit file has multiple hard links")
	}
	return nil
}

// Owners may change a file's DACL even without an explicit allow ACE, so a
// restricted DACL alone is insufficient when the owner is untrusted.
func rejectUntrustedOwner(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner == nil {
		return errors.New("audit path has no owner")
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := owner.String()
	if sid != u.User.Sid.String() && sid != "S-1-5-18" && sid != "S-1-5-32-544" {
		return errors.New("audit path has an untrusted owner")
	}
	return nil
}
