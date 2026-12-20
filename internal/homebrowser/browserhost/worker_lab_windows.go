//go:build windows && meshlab

package browserhost

import (
	"errors"
	"log"
	"syscall"
)

// Test binaries may never dispatch from the real service directory.
const workerInstallDir = "LazyWolfWindowTest"

// Test-only breadcrumbs never log argument strings, paths, user identities,
// URLs, packet contents, or error text. Only literal steps and numeric codes.
func workerStage(stage string, err error) {
	var code syscall.Errno
	if errors.As(err, &code) {
		log.Printf("window worker: %s, code %d", stage, uint32(code))
	} else {
		log.Printf("window worker: %s", stage)
	}
}
