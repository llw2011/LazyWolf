//go:build windows

package clientsvc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/client"
	"lazywolf/internal/clientserviceid"
	"lazywolf/internal/lock"
	"lazywolf/internal/store"
)

const (
	installFolder = "LazyWolfClient"
	imageName     = "LazyWolfDesktop.exe"
	capsuleName   = "connection.dpapi"
	flagName      = "enabled"
)

type locations struct{ base, exe, private, state string }

func location() (locations, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return locations{}, err
	}
	root := filepath.Join(base, installFolder)
	return locations{root, filepath.Join(root, imageName), filepath.Join(root, "private"), filepath.Join(root, "status")}, nil
}

func installedLocation() (locations, error) {
	p, err := location()
	if err != nil {
		return p, err
	}
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(exe, p.exe) || secureInstalledImage(p.base, exe) != nil {
		return p, errors.New("unexpected client installation path")
	}
	return p, nil
}

func plainPath(path string, directory bool) bool {
	u, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	a, err := windows.GetFileAttributes(u)
	return err == nil && a&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 && (a&windows.FILE_ATTRIBUTE_DIRECTORY != 0) == directory
}

// Create, never reuse, with a protected DACL before writing anything.
// Machine DPAPI alone would allow another local account with file access
// to unseal the capsule. The tray can read status but not the capsule.
func restrictedDir(path, sddl string) error {
	d, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: d}
	sa.Length = uint32(unsafe.Sizeof(sa))
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(ptr, &sa)
}

func profileSDDL(sid string) string {
	return "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;" + sid + ")"
}

// The capsule is created exactly once, under an admin-only owner. It is not
// eligible for activation until the real service account has validated it.
func writeCapsule(dir string, blob []byte, sid string) error {
	sd, err := windows.SecurityDescriptorFromString(strings.ReplaceAll(profileSDDL(sid), "OICI", ""))
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	file := filepath.Join(dir, capsuleName)
	ptr, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), file)
	_, err = f.Write(blob)
	return errors.Join(err, f.Sync(), f.Close())
}

func stateSDDL(sid, owner string) string {
	return "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;" + sid + ")(A;OICI;GRGX;;;" + owner + ")"
}

func checkACL(sd *windows.SECURITY_DESCRIPTOR, serviceSID *windows.SID) error {
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 3 {
		return errors.New("unexpected service ACL")
	}
	var found uint8
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("unrecognized access rule")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			found |= 1
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			found |= 2
		case sid.Equals(serviceSID):
			const readMask = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE
			if uint32(ace.Mask)&^uint32(readMask) != 0 {
				return errors.New("service cannot own profile writes")
			}
			found |= 4
		}
	}
	if found != 7 {
		return errors.New("profile permission mismatch")
	}
	return nil
}

func (p locations) readProfile() ([]byte, error) {
	file := filepath.Join(p.private, capsuleName)
	if !plainPath(p.private, true) || !plainPath(file, false) {
		return nil, errors.New("invalid service profile")
	}
	sid, _, _, err := windows.LookupSID("", clientAccount)
	if err != nil {
		return nil, err
	}
	for _, path := range []string{p.private, file} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return nil, err
		}
		owner, _, err := sd.Owner()
		if err != nil || owner == nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !owner.IsWellKnown(windows.WinLocalSystemSid) {
			return nil, errors.New("untrusted owner")
		}
		if err := checkACL(sd, sid); err != nil {
			return nil, err
		}
	}
	return os.ReadFile(file)
}

func (p locations) enabled() bool {
	return plainPath(filepath.Join(p.base, flagName), false)
}

func (p locations) matches(data, name string) bool {
	b, err := os.ReadFile(filepath.Join(p.base, "profile.id"))
	return err == nil && string(b) == clientserviceid.ID(data, name)
}

// Managed is local metadata only. No user paths are published to other accounts.
func Managed(data, name string) bool {
	return clientserviceid.Managed(data, name)
}

func (p locations) erase() error {
	// The installation may contain unrelated files. Only remove our exact
	// names; never walk a directory or follow an unexpected junction.
	var result error
	for _, group := range []struct {
		dir   string
		names []string
	}{
		{p.base, []string{flagName, "profile.id"}},
		{p.private, []string{capsuleName}},
		{p.state, []string{stateName, logName, logName + ".1", appFiles[1], appFiles[2]}},
	} {
		if !plainPath(group.dir, true) {
			continue
		}
		for _, name := range group.names {
			file := filepath.Join(group.dir, name)
			if plainPath(file, false) {
				result = errors.Join(result, os.Remove(file))
			}
		}
		if group.dir != p.base {
			result = errors.Join(result, os.Remove(group.dir))
		}
	}
	return result
}

func prepare(data, name string) error {
	p, err := installedLocation()
	if err != nil {
		return err
	}
	for _, file := range []string{p.private, p.state, filepath.Join(p.base, flagName), filepath.Join(p.base, "profile.id")} {
		if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
			return errors.New("existing service data")
		}
	}
	tok, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	blob, err := client.SealServiceProfile(data, name, nil)
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	defer clear(blob)
	if err := Register(p.exe, tok.User.Sid); err != nil {
		return fmt.Errorf("register: %w", err)
	}
	success := false
	defer func() {
		if !success {
			if Unregister(p.exe) == nil {
				_ = p.erase()
			}
		}
	}()
	sid, _, _, err := windows.LookupSID("", clientAccount)
	if err != nil {
		return err
	}
	if err := restrictedDir(p.private, profileSDDL(sid.String())); err != nil {
		return err
	}
	if err := restrictedDir(p.state, stateSDDL(sid.String(), tok.User.Sid.String())); err != nil {
		return err
	}
	if err := writeCapsule(p.private, blob, sid.String()); err != nil {
		return err
	}
	if err := store.WriteFileAtomic(p.base, "profile.id", []byte(clientserviceid.ID(data, name))); err != nil {
		return err
	}
	if err := Validate(p.exe); err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	if !p.validated() {
		return errors.New("preflight status missing")
	}
	success = true
	return nil
}

func activate(data, name string) error {
	p, err := installedLocation()
	if err != nil || !p.matches(data, name) || !p.validated() || p.enabled() {
		return errors.New("preflight required")
	}
	dir, err := client.Dir(data, name)
	if err != nil {
		return err
	}
	l, err := lock.Acquire(filepath.Join(dir, client.LockFile))
	if err != nil {
		return err
	}
	defer l.Release()
	if err := store.WriteFileAtomic(p.base, flagName, []byte("1")); err != nil {
		return err
	}
	if err := Start(); err != nil {
		_ = os.Remove(filepath.Join(p.base, flagName))
		return err
	}
	return nil
}
