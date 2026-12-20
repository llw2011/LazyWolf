//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestSealSetupImageRejectsOverridesBeforeOpeningFiles(t *testing.T) {
	for _, args := range [][]string{
		nil, {"-sha256"}, {"-target", strings.Repeat("0", 64)},
		{"-sha256", ""}, {"-sha256", strings.Repeat("x", 64)},
		{"-sha256", strings.Repeat("0", 64), "-target", "other.exe"},
	} {
		if result := sealSetupImage(args); result != 2 {
			t.Fatalf("unexpected result %d", result)
		}
	}
}
