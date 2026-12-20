//go:build !windows

package folderfs

func localVolume(string) bool                   { return true }
func localComponents(string, string, bool) bool { return true }
