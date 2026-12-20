package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"

	"lazywolf/internal/lock"
	"lazywolf/internal/relaypair"
)

const (
	lockName = "relay.lock"
	hostFile = "hosts-v1.json"
)

type relayStore struct {
	root       *os.Root
	lock       *lock.Lock
	fresh      bool
	inviteName string
	written    os.FileInfo
}

func validName(name string) bool {
	if !filepath.IsLocal(name) || len(name) > 100 || strings.HasPrefix(name, ".") ||
		strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for _, c := range name {
		if c < 'a' || c > 'z' {
			if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("._-", c) {
				return false
			}
		}
	}
	switch strings.ToLower(name) {
	case lockName, hostFile, "relay.key", "console-tls.crt", "console-tls.key.dpapi":
		return false
	}
	return true
}

func openStore(dir, name string) (*relayStore, error) {
	// NewRegistry checks all ancestors for redirection and requires a private
	// directory. Read registrations again under the exclusive process lock.
	if len(filepath.VolumeName(dir)) > 2 {
		return nil, relaypair.ErrRejected
	}
	if _, err := relaypair.NewRegistry(dir, nil); err != nil {
		return nil, relaypair.ErrRejected
	}
	if name == "" {
		name = "invite.txt"
	}
	if !validName(name) {
		return nil, relaypair.ErrRejected
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, relaypair.ErrRejected
	}
	s := &relayStore{root: root, inviteName: name}
	if !s.check() {
		root.Close()
		return nil, relaypair.ErrRejected
	}
	s.lock, err = lock.Acquire(filepath.Join(dir, lockName))
	if err != nil {
		root.Close()
		return nil, relaypair.ErrRejected
	}
	// A different owner could have finished provisioning between the
	// initial safety check and lock acquisition.
	if !s.check() {
		s.close()
		return nil, relaypair.ErrRejected
	}
	return s, nil
}

func (s *relayStore) check() bool {
	fi, err := s.root.Stat(".")
	if err != nil || !privateDir(fi) {
		return false
	}
	d, err := s.root.Open(".")
	if err != nil {
		return false
	}
	defer d.Close()
	names, err := d.Readdirnames(8)
	if err != nil && err != io.EOF || len(names) >= 8 {
		return false
	}
	s.fresh = true
	for _, name := range names {
		if name == lockName && s.lock != nil {
			continue // held with exclusive access on Windows
		}
		fi, err := s.root.Lstat(name)
		if err != nil || !fi.Mode().IsRegular() || !privateFile(filepath.Join(s.root.Name(), name), fi) {
			return false
		}
		switch name {
		case lockName:
			continue
		case hostFile, s.inviteName:
		default:
			if !identityFile(name) {
				return false
			}
		}
		s.fresh = false
	}
	return true
}

func (s *relayStore) close() {
	s.lock.Release()
	s.root.Close()
}

// Never truncate or follow an existing file, even an old invitation.
func (s *relayStore) writeNew(name string, data []byte) (os.FileInfo, error) {
	f, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, relaypair.ErrRejected
	}
	fi, err := f.Stat()
	if err == nil && privateFile(filepath.Join(s.root.Name(), name), fi) {
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
	} else {
		err = relaypair.ErrRejected
	}
	if e := f.Close(); err != nil || e != nil {
		if now, e := s.root.Lstat(name); e == nil && fi != nil && os.SameFile(fi, now) {
			_ = s.root.Remove(name)
		}
		return nil, relaypair.ErrRejected
	}
	return fi, nil
}

func (s *relayStore) saveInvitation(i relaypair.Invitation) bool {
	data := []byte(i.Link() + "\n")
	defer clear(data)
	var err error
	s.written, err = s.writeNew(s.inviteName, data)
	return err == nil
}

func (s *relayStore) removeInvitation(i relaypair.Invitation) {
	fi, err := s.root.Lstat(s.inviteName)
	if err != nil || s.written == nil || !os.SameFile(fi, s.written) ||
		!privateFile(filepath.Join(s.root.Name(), s.inviteName), fi) {
		return
	}
	f, err := s.root.Open(s.inviteName)
	if err != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, 513))
	f.Close()
	defer clear(data)
	if err == nil && bytes.Equal(data, []byte(i.Link()+"\n")) {
		_ = s.root.Remove(s.inviteName)
	}
}
