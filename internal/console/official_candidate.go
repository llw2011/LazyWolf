package console

import (
	"context"
	"errors"
	"io"
	"os"

	"lazywolf/internal/ota"
)

// Manually supplied files retain their own names and take priority until
// approved. Automatically fetched files are never installed or served here.
func (u *updateRepository) reviewFile(root *os.Root, product string, current ota.Signed) (*os.File, bool, error) {
	local, err := openBoundedFile(root, product+".lwupdate", maxUpdateFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	if local != nil {
		// Keep the existing single-file path for offline imports.
		if _, err := root.Lstat(product + ".official"); errors.Is(err, os.ErrNotExist) {
			return local, false, nil
		}
		m, _, err := u.inspect(local, product)
		if err != nil || m.Manifest.Code > current.Manifest.Code {
			return local, false, nil
		}
		local.Close()
	}
	f, err := openBoundedFile(root, product+".official", maxUpdateFile)
	return f, true, err
}

// Decide twice, before writing the body and immediately before replacing the
// automatic candidate. Publication and browser uploads may win during I/O.
// Called with uploadMu followed by mu; neither is held over a network read.
func (u *updateRepository) offer(root *os.Root, product string, next ota.Signed) string {
	current, f, err := u.current(root, product, false)
	if err != nil {
		return "storage"
	}
	if f != nil {
		f.Close()
	}
	if current.signed.Manifest.Code >= next.Manifest.Code {
		return "current"
	}
	if u.uploads[product] != nil {
		return "conflict"
	}
	local, err := openBoundedFile(root, product+".lwupdate", maxUpdateFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "conflict"
	}
	if local != nil {
		m, _, err := u.inspect(local, product)
		local.Close()
		if err != nil || m.Manifest.Code > current.signed.Manifest.Code {
			if err == nil && m == next {
				return "ready"
			}
			return "conflict"
		}
	}
	prior, err := openBoundedFile(root, product+".official", maxUpdateFile)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		return "storage"
	}
	m, _, err := u.inspect(prior, product)
	prior.Close()
	if err == nil && m.Manifest.Code >= next.Manifest.Code {
		if m == next {
			return "ready"
		}
		return "conflict"
	}
	return ""
}

func (o *officialSync) download(ctx context.Context, source, product string, progress func(int64, int64)) string {
	if o.s.st.StateUncertain() {
		return "storage"
	}
	root, err := openUpdates(o.s.cfg.UpdateDir, true)
	if err != nil {
		return "storage"
	}
	defer root.Close()
	u := &o.s.updates
	var file *os.File
	var decision string
	name := product + ".fetching"
	defer func() {
		if file != nil {
			file.Close()
			_ = root.Remove(name)
		}
	}()
	accept := func(next ota.Signed) (io.Writer, error) {
		u.uploadMu.Lock()
		defer u.uploadMu.Unlock()
		u.mu.Lock()
		defer u.mu.Unlock()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		decision = u.offer(root, product, next)
		if decision != "" {
			return nil, nil
		}
		tmp, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			decision = "storage"
			return nil, err
		}
		file = tmp
		return file, nil
	}
	next, err := fetchOfficial(ctx, o.client, source, product, o.key, accept, progress)
	switch {
	case decision != "":
		return decision
	case errors.Is(err, errOfficialMissing):
		return "missing"
	case errors.Is(err, ota.ErrInvalid):
		return "invalid"
	case err != nil || file == nil:
		return "failed"
	case file.Sync() != nil:
		return "storage"
	}
	verified, _, err := u.inspect(file, product)
	if err != nil || verified != next || verified.Manifest.Rollback {
		return "invalid"
	}
	u.uploadMu.Lock()
	defer u.uploadMu.Unlock()
	u.mu.Lock()
	defer u.mu.Unlock()
	if result := u.offer(root, product, next); result != "" {
		return result
	}
	// Serialize just the commit with disable and shutdown, not verification.
	o.mu.Lock()
	defer o.mu.Unlock()
	stat, err := file.Stat()
	disk, statErr := root.Lstat(name)
	if ctx.Err() != nil || !o.view.Enabled || o.closed || o.s.st.StateUncertain() ||
		err != nil || statErr != nil || !os.SameFile(stat, disk) || file.Close() != nil ||
		root.Rename(name, product+".official") != nil {
		return "storage"
	}
	file = nil
	return "ready"
}
