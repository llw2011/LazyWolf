package tlscert

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"lazywolf/internal/secret"
)

// ResealMachine decrypts console-tls.key.dpapi with the current Windows
// account and re-encrypts it with DPAPI local-machine scope. Backs up the
// previous blob to console-tls.key.bak-before-machine-<stamp>. Missing key
// file is a no-op. If the file exists but cannot be decrypted, it is left
// untouched and an error is returned.
func ResealMachine(dir string) error {
	if !secret.Supported() {
		return secret.ErrUnsupported
	}
	path := filepath.Join(dir, KeyFile)
	blob, err := readFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("tlscert: read %s: %w", KeyFile, err)
	}
	plain, err := unseal(blob, keyLabel)
	if err != nil {
		return fmt.Errorf("tlscert: cannot reseal %s for a LocalSystem service: this Windows account cannot decrypt it (use the account that wrote the file): %w", KeyFile, err)
	}
	defer clear(plain)
	stamp := time.Now().Format("20060102-150405")
	backup := filepath.Join(dir, KeyBackupPrefix+"before-machine-"+stamp)
	if err := os.WriteFile(backup, blob, 0o600); err != nil {
		return fmt.Errorf("tlscert: backup %s before machine reseal: %w", KeyFile, err)
	}
	newBlob, err := secret.ProtectMachine(plain, keyLabel)
	if err != nil {
		return fmt.Errorf("tlscert: encrypt %s with local-machine DPAPI: %w", KeyFile, err)
	}
	tmp := path + ".tmp-reseal"
	if err := os.WriteFile(tmp, newBlob, 0o600); err != nil {
		return fmt.Errorf("tlscert: write temp %s: %w", KeyFile, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("tlscert: replace %s after machine reseal: %w", KeyFile, err)
	}
	return nil
}
