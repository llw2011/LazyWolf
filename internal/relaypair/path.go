package relaypair

import (
	"os"
	"path/filepath"
)

// Both stores live below an access-controlled service directory. Reject
// redirection through any ancestor, and permit creation only at the leaf.
func checkPath(path string) error {
	abs, err := filepath.Abs(path)
	if path == "" || err != nil {
		return ErrRejected
	}
	for p := filepath.Dir(abs); ; p = filepath.Dir(p) {
		if dir, err := checkEntry(p); err != nil || !dir {
			return ErrRejected
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	_, err = checkEntry(abs)
	if os.IsNotExist(err) {
		return os.ErrNotExist
	}
	if err != nil {
		return ErrRejected
	}
	return nil
}
