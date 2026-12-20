//go:build windows

package secret

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	scheme        = "DPAPI (current user)"
	schemeMachine = "DPAPI (local machine)"
	supported     = true

	cryptprotectUIForbidden  = 0x1 // CRYPTPROTECT_UI_FORBIDDEN: never show UI, fail instead
	cryptprotectLocalMachine = 0x4 // CRYPTPROTECT_LOCAL_MACHINE: machine scope
)

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	procLocalFree          = kernel32.NewProc("LocalFree")
)

// dataBlob is DATA_BLOB.
type dataBlob struct {
	cbData uint32
	pbData *byte
}

// blobOf describes b. DPAPI rejects a NULL pbData, so an empty input
// points at a dummy byte with cbData 0.
func blobOf(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{pbData: new(byte)}
	}
	return &dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

// takeOutput copies a LocalAlloc'd DATA_BLOB into Go memory, optionally
// zeroes the system buffer (for plaintext), and LocalFree's it.
func takeOutput(out *dataBlob, wipe bool) []byte {
	if out.pbData == nil {
		return []byte{}
	}
	sys := unsafe.Slice(out.pbData, out.cbData)
	b := make([]byte, len(sys))
	copy(b, sys)
	if wipe {
		clear(sys)
	}
	procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	out.pbData, out.cbData = nil, 0
	return b
}

func protect(plain []byte, label string, machine bool) ([]byte, error) {
	desc, err := syscall.UTF16PtrFromString(label)
	if err != nil {
		return nil, err
	}
	ent := entropy(label)
	in, entBlob := blobOf(plain), blobOf(ent)
	var out dataBlob
	flags := uint32(cryptprotectUIForbidden)
	if machine {
		flags |= cryptprotectLocalMachine
	}
	r, _, e := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(in)),
		uintptr(unsafe.Pointer(desc)),
		uintptr(unsafe.Pointer(entBlob)),
		0, 0,
		uintptr(flags),
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(plain)
	runtime.KeepAlive(ent)
	if r == 0 {
		return nil, fmt.Errorf("secret: CryptProtectData: %w", e)
	}
	return takeOutput(&out, false), nil
}

func unprotect(blob []byte, label string) ([]byte, error) {
	ent := entropy(label)
	in, entBlob := blobOf(blob), blobOf(ent)
	var out dataBlob
	r, _, e := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(in)),
		0, // description not needed
		uintptr(unsafe.Pointer(entBlob)),
		0, 0,
		cryptprotectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(blob)
	runtime.KeepAlive(ent)
	if r == 0 {
		return nil, fmt.Errorf("secret: CryptUnprotectData (wrong Windows account, reinstalled profile, or damaged file?): %w", e)
	}
	return takeOutput(&out, true), nil
}
