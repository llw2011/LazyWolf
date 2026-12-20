//go:build !windows

package clientserviceid

// Managed is always false on platforms without the Windows client service.
func Managed(data, name string) bool { return false }
