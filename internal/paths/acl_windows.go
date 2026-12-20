//go:build windows

package paths

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// Standard library only: these advapi32 entry points are called through
// syscall.LazyDLL (advapi32 is a KnownDLL, so it always loads from System32).
var (
	modadvapi32                   = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSDToSD       = modadvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procConvertSDToStringSD       = modadvapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	procGetSecurityDescriptorDacl = modadvapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW     = modadvapi32.NewProc("SetNamedSecurityInfoW")
	procGetNamedSecurityInfoW     = modadvapi32.NewProc("GetNamedSecurityInfoW")
)

const (
	seFileObject                     = 1
	daclSecurityInformation          = 0x00000004
	protectedDaclSecurityInformation = 0x80000000
	sddlRevision1                    = 1
)

// Well-known SIDs allowed on the data dir besides the current user.
const (
	sidSystem = "S-1-5-18"
	sidAdmins = "S-1-5-32-544"
)

func currentUserSID() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", fmt.Errorf("open process token: %w", err)
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("token user: %w", err)
	}
	return tu.User.Sid.String()
}

// Restrict replaces dir's DACL with a protected one (inheritance from the
// parent removed) granting full control to the current user, SYSTEM and
// Administrators only, inherited by files and subfolders. It works on a
// single file too (the inheritance flags then have no effect).
func Restrict(dir string) error {
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	sddl := "D:P(A;OICI;FA;;;" + sid + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	r, _, e := procConvertStringSDToSD.Call(uintptr(unsafe.Pointer(sddlPtr)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return fmt.Errorf("build security descriptor: %w", e)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var present, defaulted int32
	var dacl uintptr
	r, _, e = procGetSecurityDescriptorDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted)))
	if r == 0 {
		return fmt.Errorf("get DACL: %w", e)
	}
	if present == 0 || dacl == 0 {
		return fmt.Errorf("built security descriptor has no DACL")
	}

	pathPtr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	ret, _, _ := procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInformation|protectedDaclSecurityInformation,
		0, 0, dacl, 0)
	if ret != 0 {
		return fmt.Errorf("SetNamedSecurityInfo: %w", syscall.Errno(ret))
	}
	return nil
}

// CheckRestricted reports whether dir's DACL is protected (no inheritance)
// and only allows the current user, SYSTEM, Administrators, and the built-in
// Administrator account (SDDL alias LA). detail is a short human-readable
// explanation (SIDs only, no secrets).
func CheckRestricted(dir string) (ok bool, detail string, err error) {
	return checkRestricted(dir, true)
}

// CheckFileAccess checks the same allowlist on a data file. Store files
// normally inherit their entries from the separately protected directory.
func CheckFileAccess(path string) (bool, error) {
	ok, _, err := checkRestricted(path, false)
	return ok, err
}

func checkRestricted(dir string, requireProtected bool) (ok bool, detail string, err error) {
	pathPtr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return false, "", err
	}
	var dacl, sd uintptr
	ret, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInformation,
		0, 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd)))
	if ret != 0 {
		return false, "", fmt.Errorf("GetNamedSecurityInfo: %w", syscall.Errno(ret))
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var str *uint16
	var n uint32
	r, _, e := procConvertSDToStringSD.Call(sd, sddlRevision1, daclSecurityInformation, uintptr(unsafe.Pointer(&str)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return false, "", fmt.Errorf("describe security descriptor: %w", e)
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(str))))
	sddl := syscall.UTF16ToString(unsafe.Slice(str, n))

	user, err := currentUserSID()
	if err != nil {
		return false, "", err
	}
	ok, detail = evalSDDL(sddl, user, requireProtected)
	return ok, detail, nil
}

// evalSDDL checks a DACL-only SDDL string such as
// "D:PAI(A;OICI;FA;;;S-1-5-21-...)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".
func evalSDDL(sddl, userSID string, requireProtected bool) (bool, string) {
	if !strings.HasPrefix(sddl, "D:") {
		return false, "no DACL in security descriptor"
	}
	body := sddl[2:]
	i := strings.IndexByte(body, '(')
	flags := body
	if i >= 0 {
		flags = body[:i]
	}
	if requireProtected && !strings.Contains(flags, "P") {
		return false, "DACL inherits from parent (not protected): " + sddl
	}
	if i < 0 {
		return false, "DACL has no entries: " + sddl
	}
	// LA is the SDDL alias Windows emits for the built-in Administrator
	// (RID 500) after Restrict writes that account's full SID.
	allowed := map[string]bool{userSID: true, "SY": true, sidSystem: true, "BA": true, sidAdmins: true, "LA": true}
	for _, ace := range strings.Split(strings.Trim(body[i:], "()"), ")(") {
		f := strings.Split(ace, ";")
		if len(f) < 6 {
			return false, "unparsed ACE in DACL: " + sddl
		}
		if f[0] == "D" || f[0] == "OD" { // deny entries only narrow access
			continue
		}
		if !allowed[f[5]] {
			return false, "DACL grants access to " + f[5] + ": " + sddl
		}
	}
	return true, "current user, SYSTEM, Administrators only"
}
