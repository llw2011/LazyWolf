package version

import (
	"regexp"
	"testing"
)

func TestFillCommitFromBuildInfoKeepsInjectedCommit(t *testing.T) {
	old := Commit
	t.Cleanup(func() { Commit = old })
	Commit = "injected"
	fillCommitFromBuildInfo()
	if Commit != "injected" {
		t.Fatalf("injected commit overwritten: %q", Commit)
	}
}

func TestDefaultVersionMatchesServerReleaseScript(t *testing.T) {
	m := regexp.MustCompile("(?m)^server=([0-9]+[.][0-9]+[.][0-9]+)\\r?$").FindAllStringSubmatch(releaseProperties, -1)
	if len(m) != 1 || Version != m[0][1] {
		t.Fatalf("default Version=%q, want the unique server version from release.properties", Version)
	}
}
