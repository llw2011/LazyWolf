package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Report is a read-only health summary of a data directory, for doctor.
// It contains no secret values.
type Report struct {
	StatePresent    bool
	StateErr        error  // state.json unreadable or invalid
	SchemaOnDisk    int    // state.json schema version as stored (older ones are migrated by Open)
	ServerPublicKey string // as recorded in state.json (public)

	SecretsPresent   bool
	SecretsErr       error // secrets.dpapi unreadable, undecryptable or invalid
	ServerKeyPresent bool  // secrets.dpapi holds a server private key
	AdminPasswordSet bool  // secrets.dpapi holds a console admin password hash
	ServerKeyMatches bool  // ...and it derives ServerPublicKey

	OrphanPSKs int      // PSKs without a live device (removed at next start)
	MissingPSK []Device // live devices without a PSK (no config is issued)

	// Engine-relevant counts, valid when StatePresent && StateErr == nil.
	Settings        Settings
	ActiveDevices   int // devices in status active
	SuspendedAgents int // incomplete or conflicting agent permissions
	Peers           int // active devices that would become WireGuard peers (have a PSK); -1 if secrets unreadable
	Services        int
	Grants          int
	ServiceList     []Service // public service records (no secrets)
	OpenClaims      int       // claims still usable now (link or QR)
}

// Inspect examines dir without modifying anything or taking the lock.
func Inspect(dir string) Report {
	var r Report
	var st State
	if data, err := os.ReadFile(filepath.Join(dir, FileName)); err == nil {
		r.StatePresent = true
		var from int
		st, from, err = decode(data)
		if err == nil {
			_, err = restorePolicies(dir, &st)
		}
		if err != nil {
			r.StateErr = err
		} else {
			r.SchemaOnDisk = from
			r.ServiceList = cloneServices(st.Services)
			r.ServerPublicKey = st.ServerPublicKey
			r.Settings, r.Services, r.Grants = st.Settings, len(st.Services), len(st.Grants)
			r.OpenClaims = OpenClaims(st.Claims, time.Now())
			r.SuspendedAgents = st.suspendedAgentCount(time.Now())
			for _, d := range st.Devices {
				if d.Status == StatusActive {
					r.ActiveDevices++
				}
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		r.StatePresent, r.StateErr = true, err
	}

	r.Peers = -1 // until the secrets prove which active devices have a PSK
	blob, err := os.ReadFile(filepath.Join(dir, SecretsFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return r
	case err != nil:
		r.SecretsPresent, r.SecretsErr = true, err
		return r
	}
	r.SecretsPresent = true
	v, err := openVault(blob)
	if err != nil {
		r.SecretsErr = err
		return r
	}
	defer v.wipe()
	r.ServerKeyPresent = v.hasServer
	r.AdminPasswordSet = v.admin != ""
	if v.hasServer {
		if pub, err := v.server.PublicKey(); err == nil && r.ServerPublicKey != "" {
			r.ServerKeyMatches = pub.String() == r.ServerPublicKey
		}
	}
	if r.StatePresent && r.StateErr == nil {
		orphans, missing := reconcile(&st, &v)
		r.OrphanPSKs, r.MissingPSK = len(orphans), missing
		r.Peers = r.ActiveDevices
		for _, d := range missing {
			if d.Status == StatusActive {
				r.Peers--
			}
		}
	}
	return r
}
