// Package version holds build metadata, set via -ldflags at build time.
package version

import (
	_ "embed"
	"runtime/debug"
	"strings"
	"sync"
)

//go:embed release.properties
var releaseProperties string

var (
	// The build entry point sets Version for each product with -ldflags.
	// Unstamped development builds default to the server release.
	Version = ""
	// Commit is the short git revision. Release builds set it via -ldflags;
	// otherwise init fills it from Go build VCS info when available.
	Commit = "unknown"
)

var commitOnce sync.Once

func init() {
	if Version == "" {
		for line := range strings.Lines(releaseProperties) {
			if v, ok := strings.CutPrefix(line, "server="); ok {
				Version = strings.TrimSpace(v)
				break
			}
		}
	}
	commitOnce.Do(fillCommitFromBuildInfo)
}

func fillCommitFromBuildInfo() {
	if Commit != "" && Commit != "unknown" {
		return
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || info == nil {
		return
	}
	var rev, modified string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value
		}
	}
	if rev == "" {
		return
	}
	if len(rev) > 7 {
		rev = rev[:7]
	}
	if modified == "true" {
		rev += "-dirty"
	}
	Commit = rev
}
