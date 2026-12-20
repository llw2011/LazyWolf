//go:build windows

// Package wininstall validates installed files before either Windows service
// delegates work. It never repairs an insecure installation in place.
package wininstall

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TrustedInstallerSID is the fixed service SID of NT SERVICE\TrustedInstaller.
const TrustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func trustedInstallPrincipal(sid *windows.SID) bool {
	return sid != nil && sid.IsValid() && (sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.String() == TrustedInstallerSID)
}

// A parent directory with DELETE_CHILD can replace a protected child. Check
// the Program Files anchor as well as both installed objects. Inherit-only
// ACEs on the anchor do not apply there; we create the child with a protected
// DACL and separately inspect existing children.
func CheckACL(sd *windows.SECURITY_DESCRIPTOR, anchor bool) error {
	owner, _, err := sd.Owner()
	if err != nil || !trustedInstallPrincipal(owner) {
		return errors.New("untrusted installation owner")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 {
		return errors.New("missing installation access rules")
	}
	const readExecute = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE ||
			(anchor && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0) {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("unsupported installation access rule")
		}
		if uint32(ace.Mask)&^uint32(readExecute) == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !trustedInstallPrincipal(sid) {
			return errors.New("installation writable by a non-administrator")
		}
	}
	return nil
}

func CheckObjectLinks(path string, dir, anchor bool, links uint32) error {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// Read type, link count, owner and ACL from the very same handle.
	// OPEN_REPARSE_POINT prevents following a junction or final symlink.
	h, err := windows.CreateFile(ptr, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fmt.Errorf("open installation object: %w", err)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir ||
		(!dir && info.NumberOfLinks != links) {
		return errors.New("unexpected installation object or link")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	return CheckACL(sd, anchor)
}
