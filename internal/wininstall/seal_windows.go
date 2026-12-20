//go:build windows

package wininstall

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const imageReadExecute = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE

func usableImageACL(acl *windows.ACL) bool {
	if acl == nil {
		return false
	}
	var users uint32
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return false
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.IsWellKnown(windows.WinBuiltinUsersSid) {
			users |= uint32(ace.Mask)
		}
	}
	return users&imageReadExecute == imageReadExecute
}

// sd is a private copy obtained by GetSecurityInfo. Change only the caller's
// inherited creator grant, preserving the owner, other harmless entries, and
// any existing denials. Never legitimize an arbitrary writable installation.
func hostImageACL(sd *windows.SECURITY_DESCRIPTOR, caller *windows.SID) (*windows.ACL, error) {
	const full = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 || caller == nil {
		return nil, errors.New("missing image access rules")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			// Do not add an allow in front of a possible read/execute denial.
			if ace.Mask&(imageReadExecute|windows.GENERIC_ALL|windows.GENERIC_READ|windows.GENERIC_EXECUTE) != 0 {
				return nil, errors.New("restricted image access")
			}
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return nil, errors.New("unsupported image access rule")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() {
			return nil, errors.New("invalid image principal")
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 && ace.Mask == full && sid.Equals(caller) && !trustedInstallPrincipal(sid) {
			ace.Mask = imageReadExecute
		}
	}
	if err := CheckACL(sd, false); err != nil {
		return nil, err
	}
	if usableImageACL(acl) {
		return acl, nil
	}
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return nil, err
	}
	var pin runtime.Pinner
	pin.Pin(sid)
	defer pin.Unpin()
	return windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: imageReadExecute, AccessMode: windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, acl)
}

func imageSecurity(h windows.Handle) (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
}

// Keep the directories pinned against rename while checking them. Never
// follow a reparse point, write a parent ACL, or open an alternate link.
func pinImageObject(path string, directory bool) (windows.Handle, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	access, share := uint32(windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL), uint32(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if !directory {
		access |= windows.GENERIC_READ | windows.WRITE_DAC
		share = 0
	}
	h, err := windows.CreateFile(ptr, access, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory || (!directory && info.NumberOfLinks != 1) {
		windows.CloseHandle(h)
		return 0, errors.New("untrusted image object")
	}
	if directory {
		sd, err := imageSecurity(h)
		if err != nil || CheckACL(sd, true) != nil {
			windows.CloseHandle(h)
			return 0, errors.New("untrusted image parent")
		}
	}
	return h, nil
}

// SealHostImage is restricted to the canonical installed home service. All
// checks and the sole ACL write use the same exclusive, single-link handle.
func SealHostImage(expected [sha256.Size]byte, caller *windows.SID) error {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	for _, dir := range []string{base, filepath.Join(base, "LazyWolf")} {
		h, err := pinImageObject(dir, true)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h)
	}
	path := filepath.Join(base, "LazyWolf", "lazywolf.exe")
	h, err := pinImageObject(path, false)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return err
	}
	if [sha256.Size]byte(hash.Sum(nil)) != expected {
		return errors.New("unexpected server image")
	}
	sd, err := imageSecurity(h)
	if err != nil {
		return err
	}
	acl, err := hostImageACL(sd, caller)
	if err != nil {
		return err
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 {
		return errors.New("unexpected image link")
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		return err
	}
	current, err := imageSecurity(h)
	if err != nil {
		return err
	}
	if err := CheckACL(current, false); err != nil {
		return err
	}
	rules, _, err := current.DACL()
	if err != nil || !usableImageACL(rules) {
		return errors.New("image is not executable by ordinary users")
	}
	control, _, err := current.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("image grants not protected")
	}
	return nil
}
