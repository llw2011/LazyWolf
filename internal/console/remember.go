package console

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"lazywolf/internal/store"
)

const (
	rememberLifetime = 30 * 24 * time.Hour
	rememberFile     = "console-sessions.json"
	maxRememberFile  = 1 << 20
)

// Deliberately separate from the tunnel store: a login must never trigger
// a runtime reload. The server's single-instance lock covers the data directory.
type rememberedFile struct {
	Records json.RawMessage `json:"sessions"`
	MAC     []byte          `json:"mac"`
}

func rememberedRecords(entries map[[32]byte]*session) map[string]time.Time {
	records := make(map[string]time.Time)
	for key, ss := range entries {
		if ss.remembered {
			records[hex.EncodeToString(key[:])] = ss.created.UTC()
		}
	}
	return records
}

// The encoded admin hash includes a random salt and is kept in the protected
// store. Changing the password invalidates the entire remembered file. Neither
// the password verifier nor a reusable bearer token is written to this file.
func rememberedMAC(credential string, records []byte) []byte {
	mac := hmac.New(sha256.New, []byte(credential))
	mac.Write([]byte("LazyWolf console sessions v1\x00"))
	mac.Write(records)
	return mac.Sum(nil)
}

func (s *sessions) saveRemembered(records map[string]time.Time) error {
	payload, err := json.Marshal(records)
	if err != nil {
		return err
	}
	data, err := json.Marshal(rememberedFile{Records: payload, MAC: rememberedMAC(s.credential, payload)})
	if err != nil {
		return err
	}
	if len(data) > maxRememberFile {
		return errors.New("remembered session file exceeds size limit")
	}
	return store.WriteFileAtomic(s.dir, rememberFile, data)
}

func (s *sessions) openRemembered(st *store.Store) error {
	s.dir, s.adminHash = st.Dir(), st.AdminPasswordHash
	s.credential = s.adminHash()
	if s.credential == "" {
		return nil
	}
	f, err := os.Open(filepath.Join(s.dir, rememberFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRememberFile+1))
	f.Close()
	if err != nil {
		return err
	}
	var disk rememberedFile
	if len(data) > maxRememberFile || json.Unmarshal(data, &disk) != nil ||
		!hmac.Equal(disk.MAC, rememberedMAC(s.credential, disk.Records)) {
		return errors.New("invalid remembered session file or changed admin password")
	}
	var records map[string]time.Time
	if err := json.Unmarshal(disk.Records, &records); err != nil {
		return err
	}
	entries := make(map[[32]byte]*session)
	now := s.now()
	for digest, created := range records {
		var key [32]byte
		if len(digest) != hex.EncodedLen(len(key)) {
			return errors.New("invalid remembered session digest")
		}
		if _, err := hex.Decode(key[:], []byte(digest)); err != nil {
			return err
		}
		if now.Before(created.Add(rememberLifetime)) {
			entries[key] = &session{created: created, seen: created, remembered: true, done: make(chan struct{})}
		}
	}
	// If the operator lowered the session limit, durably evict before serving.
	if len(entries) > s.cap {
		for len(entries) > s.cap {
			evictOldest(entries)
		}
		if err := s.saveRemembered(rememberedRecords(entries)); err != nil {
			return err
		}
	}
	s.m = entries
	return nil
}
