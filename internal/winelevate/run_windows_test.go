//go:build windows

package winelevate

import (
	"testing"
	"unsafe"
)

func TestShellExecuteLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 && unsafe.Sizeof(executeInfo{}) != 112 {
		t.Fatal("invalid shell structure")
	}
	if _, err := Run(0, "relative.exe", "", nil); err == nil {
		t.Fatal("elevation must require an absolute image path")
	}
}
