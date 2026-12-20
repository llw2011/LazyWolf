// Package phoneprivacy manages explicitly selected USB Android devices. It
// never runs downloaded tools, modifies networking, or automatically applies a
// recommendation. Every mutation is bound to a fresh package identity and user.
package phoneprivacy

import (
	"context"

	"lazywolf/internal/privacycatalog"
)

type Action string

const (
	Disable             Action = "disable"
	Uninstall           Action = "uninstall-current-user"
	RestoreAction       Action = "restore"
	ReviewRestoreAction Action = "review-restore"
)

type Device struct{ Serial, Model, TransportID, USBPath string }

type Package struct {
	Name, Label, Version, VersionName, CodePath string
	ProtectedReason, SigningStatus              string
	Evidence                                    []privacycatalog.Rule `json:"-"`
	FirstInstallTime, LastUpdateTime            string
	UID, EnabledState                           int
	System, Installed, IdentityComplete         bool
	UpdatedSystem                               bool `json:",omitempty"`
	HasComponentOverrides                       bool `json:",omitempty"`
	SharedPackages, APKPaths                    []string
	DeclaredPermissions                         []string
	CanDisable, CanUninstall, CanRestore        bool
	Network                                     bool
	NeedsRecoveryReview                         bool
	RecoveryWarning                             string
}

// install-existing can recover the APK retained on the system partition. A
// factory copy of an updated app cannot establish recovery of the active APK.
func (p Package) hasRestorableSystemAPK() bool {
	return p.System && !p.UpdatedSystem && systemAPKPath(p.CodePath)
}

type Snapshot struct {
	Serial             string
	User               int
	Fingerprint        string
	Packages           []Package
	Warnings           []string
	ProtectionComplete bool
}

type Plan struct {
	ID, Serial, Package, Summary string
	User                         int
	Action                       Action
}

type Record struct {
	ID, Serial, Fingerprint, Package, Time, Status, Error string
	User                                                  int
	Action                                                Action
	Before                                                Package
	After                                                 *Package `json:",omitempty"`
	Restores                                              string   `json:",omitempty"`
	Identity                                              IdentityProof
}

type IdentityProof struct {
	APKHashes    map[string]string
	SignerSHA256 []string
}

// Runner implementations must impose an output bound and a deadline. Arguments
// are an argv array; package names and remote paths are independently validated.
type Runner interface {
	Run(context.Context, ...string) (string, error)
}
