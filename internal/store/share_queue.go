package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"lazywolf/internal/devicecatalog"
)

// The v12 reader rejects unknown fields. Keep only requests (never access
// rights) and short-lived receipts outside state.json. Replacing state.json
// invalidates a stale queue, even when an older binary has done the write.
// The existing grants and service rows remain the sole source of authority.
const shareQueueFile = "share-requests.json"
const maxQueuedShares = 256
const maxPendingShares = 12
const maxShareReceipts = 3

type ShareRequest struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"device_id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Root      string    `json:"root,omitempty"`
	Port      int       `json:"port,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

func (p ShareRequest) item(now time.Time) devicecatalog.ShareItem {
	status := p.Status
	if status == "pending" && !now.Before(p.ExpiresAt) {
		status = "expired"
	}
	return devicecatalog.ShareItem{ID: p.ID, Kind: p.Kind, Name: p.Name, Port: p.Port, Root: p.Root, Status: status, ExpiresAt: p.ExpiresAt}
}

type shareQueueRecord struct {
	Version  int            `json:"version"`
	Digest   [32]byte       `json:"state_sha256"`
	Modified int64          `json:"modified"`
	Items    []ShareRequest `json:"items"`
}

func (s *Store) shareRecord(items []ShareRequest) (shareQueueRecord, error) {
	path := filepath.Join(s.dir, FileName)
	info, err := os.Stat(path)
	if err != nil {
		return shareQueueRecord{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return shareQueueRecord{}, err
	}
	return shareQueueRecord{1, sha256.Sum256(data), info.ModTime().UnixNano(), items}, nil
}

func (s *Store) writeShareQueue(items []ShareRequest) error {
	rec, err := s.shareRecord(items)
	if err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return WriteFileAtomic(s.dir, shareQueueFile, b)
}

func (s *Store) loadShareQueue() {
	path := filepath.Join(s.dir, shareQueueFile)
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	const warning = "ignored stale or invalid sharing requests; ask providers to submit again"
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 8<<20 {
		s.warnf(warning)
		return
	}
	b, err := os.ReadFile(path)
	var rec shareQueueRecord
	if err != nil || json.Unmarshal(b, &rec) != nil || rec.Version != 1 || len(rec.Items) > maxQueuedShares {
		s.warnf(warning)
		return
	}
	if len(rec.Items) == 0 {
		return
	}
	current, err := s.shareRecord(nil)
	if err != nil || rec.Digest != current.Digest || rec.Modified != current.Modified {
		s.warnf(warning)
		return
	}
	seen := map[string]bool{}
	pending, receipts := map[string]int{}, map[string]int{}
	for _, p := range rec.Items {
		if p.Status == "pending" {
			pending[p.DeviceID]++
		} else {
			receipts[p.DeviceID]++
		}
		spec := devicecatalog.ShareChange{Kind: p.Kind, Name: p.Name, Root: p.Root, Port: p.Port}
		probe := devicecatalog.ShareChange{CancelID: p.ID}
		if p.Status == "stopped" {
			probe = devicecatalog.ShareChange{StopID: p.ID}
		}
		if seen[p.ID] || !probe.Valid() || !spec.Valid() || !devicecatalog.ValidDeviceID(p.DeviceID) ||
			pending[p.DeviceID] > maxPendingShares || receipts[p.DeviceID] > maxShareReceipts || p.CreatedAt.IsZero() || !p.ExpiresAt.Equal(p.CreatedAt.Add(purposeTTL)) ||
			(p.Status != "pending" && p.Status != "cancelled" && p.Status != "rejected" && p.Status != "expired" && p.Status != "stopped") ||
			(p.Kind == "folder" && p.Status == "pending" && !validShareRoot(p.Root)) {
			s.warnf(warning)
			return
		}
		seen[p.ID] = true
	}
	s.st.shareQueue = rec.Items
	s.st.pruneShareQueue(s.now())
}

// This runs after a successful main state write. A queue write failure at
// this point cannot roll back the new service or restore the former grants.
func (s *Store) saveReboundQueue(items []ShareRequest) {
	if len(items) == 0 && len(s.st.shareQueue) == 0 {
		return
	}
	if err := s.writeShareQueue(items); err != nil {
		s.warnf("sharing request history could not be saved; resubmit pending requests after restart")
	}
}

// OnShareQueueChange wakes admin and provider views, but not unrelated
// device catalogs or the network engine. Approvals and stops use OnChange.
func (s *Store) OnShareQueueChange(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onShareQueue = append(s.onShareQueue, fn)
}

// Requesting, withdrawing or declining changes no production service or
// grant. Avoid rewriting the main files or rotating their backups.
func (s *Store) changeShareQueue(change func(*State) error) error {
	s.mu.Lock()
	if s.stateUncertain {
		s.mu.Unlock()
		return ErrStateQuarantined
	}
	next := s.st
	next.shareQueue = slices.Clone(next.shareQueue)
	next.pruneShareQueue(s.now())
	if err := change(&next); err != nil {
		s.mu.Unlock()
		return err
	}
	next.pruneShareQueue(s.now())
	if err := s.writeShareQueue(next.shareQueue); err != nil {
		s.mu.Unlock()
		return err
	}
	s.st.shareQueue = next.shareQueue
	hooks := slices.Clone(s.onShareQueue)
	s.mu.Unlock()
	for _, fn := range hooks {
		fn()
	}
	return nil
}

// The order of decisions need not match the order of submissions. Append
// completed requests in decision order, even if several finish at the same time.
func (st *State) finishShare(i int, status string) {
	p := st.shareQueue[i]
	p.Status = status
	st.shareQueue = append(slices.Delete(st.shareQueue, i, i+1), p)
}

// Receipts are informational. Never displace pending requests to keep them.
func (st *State) makeShareRoom() bool {
	if len(st.shareQueue) < maxQueuedShares {
		return true
	}
	i := slices.IndexFunc(st.shareQueue, func(p ShareRequest) bool { return p.Status != "pending" })
	if i < 0 {
		return false
	}
	st.shareQueue = slices.Delete(st.shareQueue, i, i+1)
	return true
}

// Keep a bounded recent history, and never revive a request on a mode flip.
func (st *State) pruneShareQueue(now time.Time) {
	if len(st.shareQueue) == 0 {
		return
	}
	var finished []ShareRequest
	st.shareQueue = slices.DeleteFunc(st.shareQueue, func(p ShareRequest) bool {
		i := st.deviceIndex(p.DeviceID)
		if i < 0 || st.Devices[i].Status != StatusActive || now.Sub(p.ExpiresAt) > purposeTTL {
			return true
		}
		if p.Status != "pending" {
			return false
		}
		if !now.Before(p.ExpiresAt) {
			p.Status = "expired"
		} else if !st.canRequestShare(st.Devices[i], now) {
			p.Status = "cancelled"
		} else {
			return false
		}
		finished = append(finished, p)
		return true
	})
	st.shareQueue = append(st.shareQueue, finished...)
	count := map[string]int{}
	for n := len(st.shareQueue) - 1; n >= 0; n-- {
		p := &st.shareQueue[n]
		if p.Status != "pending" {
			count[p.DeviceID]++
			if count[p.DeviceID] > maxShareReceipts {
				p.ID = ""
			}
		}
	}
	st.shareQueue = slices.DeleteFunc(st.shareQueue, func(p ShareRequest) bool { return p.ID == "" })
}
