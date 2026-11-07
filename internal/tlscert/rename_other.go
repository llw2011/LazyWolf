//go:build !windows

package tlscert

import "os"

// renameNoReplace moves from to to and fails with an error matching
// fs.ErrExist if to exists: the hard link is created atomically and
// refuses an existing name, then the old name is dropped.
func renameNoReplace(from, to string) error {
	if err := os.Link(from, to); err != nil {
		return err
	}
	return os.Remove(from)
}
