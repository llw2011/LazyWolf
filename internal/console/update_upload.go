package console

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	updateChunkSize = 2 << 20
	uploadIDHeader  = "X-LazyWolf-Upload"
	updateUploadTTL = 3 * time.Minute
)

func updateUploadRequest(r *http.Request) bool {
	product, ok := strings.CutPrefix(r.URL.Path, adminUpdatesPath+"/")
	return ok && validUpdateProduct(product) && r.Method == http.MethodPut &&
		r.Header.Get("Content-Type") == "application/octet-stream"
}

type pendingUpdate struct {
	id          string
	owner       [32]byte
	file        *os.File
	dir         string
	total, next int64
	timer       *time.Timer
}

func uploadOwner(r *http.Request) [32]byte {
	cookie, err := r.Cookie(SessionCookie)
	if err != nil {
		return [32]byte{}
	}
	id, _ := tokenKey(cookie.Value)
	return id
}

func (u *updateRepository) discard(product string) {
	p := u.uploads[product]
	if p == nil {
		return
	}
	delete(u.uploads, product)
	if p.timer != nil {
		p.timer.Stop()
	}
	p.file.Close()
	if root, err := openUpdates(p.dir, false); err == nil {
		defer root.Close()
		_ = root.Remove(product + ".partial")
	}
}

func (u *updateRepository) stopUploads() {
	u.uploadMu.Lock()
	defer u.uploadMu.Unlock()
	for product := range u.uploads {
		u.discard(product)
	}
}

func (u *updateRepository) expire(product string, p *pendingUpdate) {
	// A timer may already be waiting on the lock when the next part arrives.
	if p.timer != nil {
		p.timer.Stop()
	}
	next := p.next
	p.timer = time.AfterFunc(updateUploadTTL, func() {
		u.uploadMu.Lock()
		defer u.uploadMu.Unlock()
		if u.uploads[product] == p && p.next == next {
			u.discard(product)
		}
	})
}

func (s *Server) cancelUpdate(w http.ResponseWriter, r *http.Request) {
	root := s.updateAdminRoot(w, r)
	if root == nil {
		return
	}
	root.Close()
	product := r.PathValue("product")
	u := &s.updates
	u.uploadMu.Lock()
	defer u.uploadMu.Unlock()
	if p := u.uploads[product]; p != nil && p.id == r.Header.Get(uploadIDHeader) && p.owner == uploadOwner(r) {
		u.discard(product)
	}
	w.WriteHeader(http.StatusNoContent)
}

// Content-Range lets the browser use bounded requests even behind a proxy
// with a small request limit. No caller-supplied path or filename is used.
func parseUpdateRange(r *http.Request) (start, end, total int64, ok bool) {
	raw := r.Header.Get("Content-Range")
	if len(raw) > 64 || len(r.Header.Values("Content-Range")) != 1 || len(r.Header.Values(uploadIDHeader)) > 1 {
		return
	}
	_, err := fmt.Sscanf(raw, "bytes %d-%d/%d", &start, &end, &total)
	ok = err == nil && raw == fmt.Sprintf("bytes %d-%d/%d", start, end, total) && total > 0 && total <= maxUpdateFile &&
		start >= 0 && end >= start && end < total && end-start < updateChunkSize &&
		(r.ContentLength < 0 || r.ContentLength == end-start+1)
	return
}

func (s *Server) uploadUpdate(w http.ResponseWriter, r *http.Request) {
	if !updateUploadRequest(r) {
		writeErr(w, 415, "content_type", "binary update required")
		return
	}
	root := s.updateAdminRoot(w, r)
	if root == nil {
		return
	}
	defer root.Close()
	product := r.PathValue("product")
	id := r.Header.Get(uploadIDHeader)
	owner := uploadOwner(r)
	start, end, total, ok := parseUpdateRange(r)
	// Read the bounded chunk before locking; an idle browser must not hold
	// either the publication or upload lock while it sends data.
	var chunk []byte
	var err error
	if ok {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(2 * time.Minute))
		_ = rc.SetWriteDeadline(time.Now().Add(3 * time.Minute))
		chunk, err = io.ReadAll(http.MaxBytesReader(w, r.Body, end-start+1))
		ok = err == nil && int64(len(chunk)) == end-start+1
	}
	u := &s.updates
	u.uploadMu.Lock()
	defer u.uploadMu.Unlock()
	select {
	case <-s.closing:
		updateUnavailable(w)
		return
	default:
	}
	p := u.uploads[product]
	owned := p != nil && p.id == id && p.owner == owner
	if !ok || r.Context().Err() != nil {
		if owned {
			u.discard(product)
		}
		writeErr(w, 400, "update_range", "invalid update chunk")
		return
	}
	if start == 0 && id == "" {
		u.discard(product)
		name := product + ".partial"
		if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			updateUnavailable(w)
			return
		}
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			updateUnavailable(w)
			return
		}
		p = &pendingUpdate{id: rand.Text(), owner: owner, file: f, dir: s.cfg.UpdateDir, total: total}
		u.uploads[product] = p
	} else if !owned || p.total != total || p.next != start {
		if owned {
			u.discard(product)
		}
		writeErr(w, 409, "update_changed", "upload changed")
		return
	}
	if _, err := p.file.Write(chunk); err != nil {
		u.discard(product)
		updateUnavailable(w)
		return
	}
	p.next = end + 1
	if p.next < p.total {
		u.expire(product, p)
		writeJSON(w, http.StatusAccepted, map[string]any{"upload_id": p.id, "next": p.next, "total": p.total})
		return
	}
	defer u.discard(product)
	if p.file.Sync() != nil {
		updateUnavailable(w)
		return
	}
	candidate, _, err := u.inspect(p.file, product)
	if err != nil {
		writeErr(w, 400, "update_invalid", "invalid package")
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	current, live, err := u.current(root, product, false)
	if err != nil {
		updateUnavailable(w)
		return
	}
	if live != nil {
		live.Close()
	}
	if candidate.Manifest.Code <= current.signed.Manifest.Code {
		writeErr(w, 409, "update_obsolete", "higher version required")
		return
	}
	info, err := p.file.Stat()
	onDisk, statErr := root.Lstat(product + ".partial")
	if err != nil || statErr != nil || !os.SameFile(info, onDisk) || r.Context().Err() != nil || s.st.StateUncertain() ||
		p.file.Close() != nil || root.Rename(product+".partial", product+".lwupdate") != nil {
		updateUnavailable(w)
		return
	}
	auditCommitted(r, "", "", "")
	result := updateView{Product: product, Candidate: &candidate.Manifest, ID: releaseID(candidate)}
	if live != nil {
		result.Current = &current.signed.Manifest
	}
	writeJSON(w, http.StatusOK, result)
}
