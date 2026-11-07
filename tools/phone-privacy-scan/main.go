// phone-privacy-scan is an explicitly invoked, read-only acceptance helper for
// an already authorized USB device. It exposes no mutation entry points.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"lazywolf/internal/paths"
	"lazywolf/internal/phoneprivacy"
)

func main() {
	adb := flag.String("adb", "", "absolute installed adb executable")
	serial := flag.String("serial", "", "explicit USB serial (required)")
	out := flag.String("out", "", "new absolute private output directory (required)")
	audit := flag.String("audit", "", "optional exact package to statically inspect")
	flag.Parse()
	if *serial == "" || !filepath.IsAbs(*out) {
		fmt.Fprintln(os.Stderr, "explicit USB selection and absolute output directory required")
		os.Exit(2)
	}
	if _, err := os.Stat(*out); !os.IsNotExist(err) {
		fmt.Fprintln(os.Stderr, "output directory must not already exist")
		os.Exit(2)
	}
	if *adb == "" {
		p, err := phoneprivacy.DiscoverADB()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		*adb = p
	}
	if err := paths.Ensure(*out); err != nil {
		fmt.Fprintln(os.Stderr, "Could not protect output directory")
		os.Exit(1)
	}
	m, err := phoneprivacy.New(*adb, filepath.Join(*out, "state"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	s, err := m.Scan(ctx, *serial)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Read-only scan failed:", err)
		os.Exit(1)
	}
	if err = writeJSON(filepath.Join(*out, "snapshot.json"), s); err != nil {
		fmt.Fprintln(os.Stderr, "Could not save snapshot")
		os.Exit(1)
	}
	if *audit != "" {
		a, err := m.Audit(ctx, s, *audit)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Read-only APK audit failed:", err)
			os.Exit(1)
		}
		if err = writeJSON(filepath.Join(*out, "audit.json"), a); err != nil {
			fmt.Fprintln(os.Stderr, "Could not save audit")
			os.Exit(1)
		}
	}
	summary := map[string]any{"read_only": true, "packages": len(s.Packages), "protection_complete": s.ProtectionComplete, "warnings": s.Warnings, "audit_requested": *audit != ""}
	if err = writeJSON(filepath.Join(*out, "summary.json"), summary); err != nil {
		fmt.Fprintln(os.Stderr, "Could not save summary")
		os.Exit(1)
	}
	fmt.Printf("Read-only scan saved; packages=%d; protection_complete=%t\n", len(s.Packages), s.ProtectionComplete)
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
