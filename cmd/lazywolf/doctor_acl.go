package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
)

// doctorSecretACL checks metadata only, including the store and TLS key
// backups left by rotations and reseals. Never print user-supplied filenames,
// account identifiers or errors that could contain a local path.
func doctorSecretACL(w io.Writer, dataDir string, check func(string) (bool, error)) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		fmt.Fprintln(w, "  [warn] secrets ACL: cannot list data directory to check files and backups")
		return
	}
	type counts struct{ restricted, review, unknown int }
	var live, copies, tlsKey, tlsCopies counts
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		var group *counts
		switch {
		case name == store.SecretsFile:
			group = &live
		case strings.HasPrefix(name, store.SecretsFile+"."):
			group = &copies
		case name == tlscert.KeyFile:
			group = &tlsKey
		case strings.HasPrefix(name, tlscert.KeyFile+"."), strings.HasPrefix(name, tlscert.KeyBackupPrefix):
			group = &tlsCopies
		default:
			continue
		}
		if !entry.Type().IsRegular() {
			group.unknown++
			continue
		}
		ok, err := check(filepath.Join(dataDir, entry.Name()))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // concurrently rotated or removed
		case err != nil:
			group.unknown++
		case !ok:
			group.review++
		default:
			group.restricted++
		}
	}
	report := func(label string, c counts) {
		if c.review > 0 {
			fmt.Fprintf(w, "  [warn] %s ACL: review permissions on %d file(s); other local accounts with read access can decrypt machine-protected data\n", label, c.review)
		}
		if c.unknown > 0 {
			fmt.Fprintf(w, "  [warn] %s ACL: cannot verify %d item(s); check file type and permissions\n", label, c.unknown)
		}
		if c.restricted > 0 && c.review+c.unknown == 0 {
			fmt.Fprintf(w, "  %s ACL: restricted (%d)\n", label, c.restricted)
		}
	}
	report(store.SecretsFile, live)
	report(store.SecretsFile+" backups and copies", copies)
	report(tlscert.KeyFile, tlsKey)
	report("console TLS key backups and copies", tlsCopies)
}
