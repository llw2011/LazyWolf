package tlscert

import "golang.org/x/sys/windows"

// renameNoReplace moves from to to in one step and fails with an error
// matching fs.ErrExist if to exists (os.Rename would replace it).
func renameNoReplace(from, to string) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(f, t, windows.MOVEFILE_WRITE_THROUGH)
}
