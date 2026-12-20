//go:build windows

package browserhost

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"

	"lazywolf/internal/homebrowser/internal/singlepage"
	"lazywolf/internal/wininstall"
)

type workerSession struct {
	ctx    context.Context
	cancel context.CancelFunc
}

var (
	currentSession   atomic.Pointer[workerSession]
	querySessionInfo = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")
	createRestricted = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")
)

// EnableServiceWorker is called only inside the SCM handler of the installed
// server. It cannot promote a command line client, test binary or admin shell.
func EnableServiceWorker() {
	ctx, cancel := context.WithCancel(context.Background())
	if previous := currentSession.Swap(&workerSession{ctx, cancel}); previous != nil {
		previous.cancel()
	}
}

// SessionChanged cancels existing windows. A new request must independently
// establish a unique logged-in user, including after an RDP disconnect.
func SessionChanged() {
	if currentSession.Load() != nil {
		EnableServiceWorker()
	}
}

type workerUser struct {
	exe     string
	session uint32
	sid     string
	token   windows.Token
}

func hasTokenValue(t windows.Token, field, expected uint32) bool {
	var n, value uint32
	return windows.GetTokenInformation(t, field, (*byte)(unsafe.Pointer(&value)), 4, &n) == nil &&
		n == 4 && value == expected
}

func workerIdentity(t windows.Token, session uint32) string {
	if !hasTokenValue(t, windows.TokenElevation, 0) {
		workerStage("elevated token refused", nil)
		return ""
	}
	if session == 0 || !hasTokenValue(t, windows.TokenSessionId, session) ||
		!hasTokenValue(t, windows.TokenUIAccess, 0) ||
		!hasTokenValue(t, windows.TokenType, windows.TokenPrimary) {
		workerStage("interactive token attributes refused", nil)
		return ""
	}
	user, err := t.GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return ""
	}
	sid := user.User.Sid
	if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinLocalServiceSid) ||
		sid.IsWellKnown(windows.WinNetworkServiceSid) {
		return ""
	}
	groups, err := t.GetTokenGroups()
	if err != nil {
		return ""
	}
	var interactive, medium bool
	for _, group := range groups.AllGroups() {
		switch {
		case group.Attributes&windows.SE_GROUP_INTEGRITY != 0:
			medium = group.Sid.IsWellKnown(windows.WinMediumLabelSid)
		case group.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			if group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
				workerStage("admin group refused", nil)
				return ""
			}
		case group.Sid.IsWellKnown(windows.WinInteractiveSid):
			interactive = group.Attributes&windows.SE_GROUP_ENABLED != 0
		}
	}
	if !interactive {
		workerStage("not an interactive user", nil)
		return ""
	}
	if !medium {
		workerStage("integrity refused", nil)
		return ""
	}
	return sid.String()
}

// WTSConnected can be an empty sign-in screen. WTSDisconnected can be a
// real logged-in desktop. Check the presence of a username, not a console or
// RDP label. Do not retain, compare or log the name itself.
func sessionHasUser(session uint32) (present, known bool) {
	const wtsUserName = 5
	var name *uint16
	var size uint32
	ok, _, err := querySessionInfo.Call(0, uintptr(session), wtsUserName, uintptr(unsafe.Pointer(&name)), uintptr(unsafe.Pointer(&size)))
	if ok == 0 || name == nil {
		workerStage("session name query failed", err)
		return false, false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(name)))
	if size < 2 || size%2 != 0 {
		return false, false
	}
	return *name != 0, true
}

func uniqueSession(sessions []windows.WTS_SESSION_INFO, query func(uint32) (bool, bool)) (uint32, string) {
	var selected uint32
	for _, s := range sessions {
		if s.SessionID == 0 || s.State == windows.WTSListen || s.State == windows.WTSDown || s.State == windows.WTSInit {
			continue
		}
		hasUser, known := query(s.SessionID)
		if !known {
			return 0, "session_unknown"
		}
		if !hasUser {
			continue
		}
		if selected != 0 {
			return 0, "multiple_users"
		}
		if s.State != windows.WTSActive && s.State != windows.WTSDisconnected {
			return 0, "session_unknown"
		}
		selected = s.SessionID
	}
	if selected == 0 {
		return 0, "login_required"
	}
	return selected, ""
}

func loggedInSession() uint32 {
	id, _ := desktopSession()
	return id
}

func desktopSession() (uint32, string) {
	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count) != nil || sessions == nil {
		return 0, "session_unknown"
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))
	return uniqueSession(unsafe.Slice(sessions, count), sessionHasUser)
}

func installedService() string {
	if currentSession.Load() == nil {
		return ""
	}
	t, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer t.Close()
	user, err := t.GetTokenUser()
	if err != nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) ||
		!hasTokenValue(t, windows.TokenSessionId, 0) {
		return ""
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || !strings.EqualFold(exe, filepath.Join(base, workerInstallDir, "lazywolf.exe")) ||
		wininstall.CheckObjectLinks(base, true, true, 1) != nil ||
		wininstall.CheckObjectLinks(filepath.Dir(exe), true, true, 1) != nil ||
		wininstall.CheckObjectLinks(exe, false, false, 1) != nil {
		return ""
	}
	return exe
}

func serviceUser() (workerUser, string) {
	exe := installedService()
	if exe == "" {
		workerStage("service identity or installation refused", nil)
		return workerUser{}, "installation"
	}
	if !singlepage.Installed() {
		workerStage("no renderer installed", nil)
		return workerUser{}, "browser_missing"
	}
	session, reason := desktopSession()
	var t windows.Token
	if session == 0 {
		workerStage("no unique logged in session", nil)
		return workerUser{}, reason
	}
	if err := windows.WTSQueryUserToken(session, &t); err != nil {
		workerStage("WTS user unavailable", err)
		return workerUser{}, "session_unknown"
	}
	if sid := workerIdentity(t, session); sid != "" {
		workerStage("ordinary session", nil)
		return workerUser{exe, session, sid, t}, ""
	}
	defer t.Close()
	// Never use the elevated half of an administrator's split token.
	if !hasTokenValue(t, windows.TokenElevation, 1) {
		return workerUser{}, "user_restricted"
	}
	user, err := t.GetTokenUser()
	if err != nil {
		return workerUser{}, "session_unknown"
	}
	if linked, err := t.GetLinkedToken(); err == nil {
		if sid := workerIdentity(linked, session); sid != "" && sid == user.User.Sid.String() {
			workerStage("filtered session", nil)
			return workerUser{exe, session, sid, linked}, ""
		}
		linked.Close()
	}
	if limited := restrictInteractive(t); limited != 0 {
		if sid := workerIdentity(limited, session); sid != "" && sid == user.User.Sid.String() {
			workerStage("restricted session", nil)
			return workerUser{exe, session, sid, limited}, ""
		}
		limited.Close()
	}
	workerStage("no safe user token", nil)
	return workerUser{}, "user_restricted"
}

// The built-in Administrator may have no split token. Remove privileges and
// privileged groups from a NEW token, never the desktop's own token. Windows
// must then report it as an ordinary, medium-integrity user on both sides of
// CreateProcessAsUser; if not, the service refuses to launch a browser.
func restrictInteractive(t windows.Token) windows.Token {
	const disableMaxPrivilege, luaToken = 0x1, 0x4
	var deny []windows.SIDAndAttributes
	for _, id := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinBuiltinAdministratorsSid, windows.WinBuiltinPowerUsersSid,
		windows.WinBuiltinAccountOperatorsSid, windows.WinBuiltinSystemOperatorsSid,
		windows.WinBuiltinPrintOperatorsSid, windows.WinBuiltinBackupOperatorsSid,
		windows.WinBuiltinNetworkConfigurationOperatorsSid,
	} {
		sid, err := windows.CreateWellKnownSid(id)
		if err != nil {
			return 0
		}
		deny = append(deny, windows.SIDAndAttributes{Sid: sid})
	}
	medium, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		return 0
	}
	var limited windows.Token
	ok, _, err := createRestricted.Call(uintptr(t), disableMaxPrivilege|luaToken,
		uintptr(len(deny)), uintptr(unsafe.Pointer(&deny[0])),
		0, 0, 0, 0, uintptr(unsafe.Pointer(&limited)))
	if ok == 0 {
		workerStage("restrict token failed", err)
		return 0
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err = windows.SetTokenInformation(limited, windows.TokenIntegrityLevel,
		(*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		workerStage("medium integrity failed", err)
		limited.Close()
		return 0
	}
	if err = workerDefaults(limited); err != nil {
		workerStage("worker defaults failed", err)
		limited.Close()
		return 0
	}
	return limited
}

// The built-in administrator can have a default object owner and default
// access list that depend on the Administrators group. Its restricted token
// can no longer use that group. Make new objects private to the worker user
// and SYSTEM. This touches only the new token, never any desktop or user ACL.
func workerDefaults(token windows.Token) error {
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	owner := user.User.Sid
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;" + owner.String() + ")")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	// TOKEN_OWNER and TOKEN_DEFAULT_DACL each hold a single pointer.
	if err = windows.SetTokenInformation(token, windows.TokenOwner,
		(*byte)(unsafe.Pointer(&owner)), uint32(unsafe.Sizeof(owner))); err != nil {
		return err
	}
	return windows.SetTokenInformation(token, windows.TokenDefaultDacl,
		(*byte)(unsafe.Pointer(&acl)), uint32(unsafe.Sizeof(acl)))
}
