package console

import "os"

// openBoundedFile checks a private store file without following links.
// Callers must still limit reads in case the open file grows.
func openBoundedFile(root *os.Root, name string, max int64) (*os.File, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > max {
		return nil, os.ErrInvalid
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	if stat, err := f.Stat(); err != nil || !os.SameFile(info, stat) {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}
