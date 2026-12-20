package console

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"lazywolf/internal/folderfs"
	"lazywolf/internal/store"
)

const (
	folderPartLimit  = 4 << 20
	folderUploadPool = 64 << 20
	folderUploadMax  = 4
	folderUploadIdle = 2 * time.Minute
)

type folderTarget struct {
	tokenID, version, serviceID, deviceID, root, file string
	total                                             int
	digest                                            [sha256.Size]byte
}

type folderUpload struct {
	target folderTarget
	data   []byte
	next   int
	busy   bool
	cancel bool
	timer  *time.Timer
}

// Reserve the entire file up front and read each part directly into its slice.
// While busy, the request owns the buffer, including during the helper call.
// No disk staging, network I/O under the lock, or unbounded chunk queue.
type folderUploads struct {
	mu       sync.Mutex
	byToken  map[string]*folderUpload
	calls    map[*folderCall]struct{}
	reserved int
	closed   bool
}

type folderCall struct {
	tokenID string
	cancel  func()
}

// Watch all in-flight helper calls, including ordinary non-chunked requests.
// Editing a token cancels its own calls only. A busy part owns its bytes until
// the helper returns, so cancellation never races with buffer clearing.
func (u *folderUploads) watch(id, version string, cancel func()) func() {
	u.mu.Lock()
	defer u.mu.Unlock()
	p := u.byToken[id]
	if u.closed || (p != nil && p.cancel && p.target.version == version) {
		cancel()
		return func() {}
	}
	if u.calls == nil {
		u.calls = make(map[*folderCall]struct{})
	}
	call := &folderCall{tokenID: id, cancel: cancel}
	u.calls[call] = struct{}{}
	return func() {
		u.mu.Lock()
		delete(u.calls, call)
		u.mu.Unlock()
	}
}

func (u *folderUploads) acquire(target folderTarget, start int) (*folderUpload, int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, http.StatusServiceUnavailable
	}
	p := u.byToken[target.tokenID]
	if p != nil {
		if p.busy || p.target != target || p.next != start {
			return nil, http.StatusConflict
		}
		p.timer.Stop()
		p.timer = nil
	} else {
		if start != 0 {
			return nil, http.StatusConflict
		}
		if len(u.byToken) >= folderUploadMax || u.reserved+target.total > folderUploadPool {
			return nil, http.StatusTooManyRequests
		}
		if u.byToken == nil {
			u.byToken = make(map[string]*folderUpload)
		}
		p = &folderUpload{target: target, data: make([]byte, target.total)}
		u.byToken[target.tokenID] = p
		u.reserved += target.total
	}
	p.busy = true
	return p, 0
}

func (u *folderUploads) discardLocked(p *folderUpload) {
	if p.busy {
		p.cancel = true
		return
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	delete(u.byToken, p.target.tokenID)
	u.reserved -= len(p.data)
	clear(p.data)
	p.data = nil
}

// A failed or final request sets next=0. Only a validated intermediate
// request can return the upload to the waiting state.
func (u *folderUploads) release(p *folderUpload, next int) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	p.busy = false
	if p.cancel || next == 0 {
		u.discardLocked(p)
		return false
	}
	p.next = next
	p.timer = time.AfterFunc(folderUploadIdle, func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		// A previous timer may already be waiting for the lock.
		if u.byToken[p.target.tokenID] == p && !p.busy && p.next == next {
			u.discardLocked(p)
		}
	})
	return true
}

func (u *folderUploads) cancel(id string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if p := u.byToken[id]; p != nil {
		u.discardLocked(p)
	}
	for call := range u.calls {
		if call.tokenID == id {
			call.cancel()
		}
	}
}

func (u *folderUploads) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	for _, p := range u.byToken {
		u.discardLocked(p)
	}
	for call := range u.calls {
		call.cancel()
	}
}

func parseFolderPart(r *http.Request, target *folderTarget) (start, end, code int) {
	fields, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(fields["path"]) != 1 {
		return 0, 0, http.StatusBadRequest
	}
	file := fields.Get("path")
	if file == "" || len(file) > 4096 || !utf8.ValidString(file) || file != strings.TrimSpace(file) ||
		strings.ContainsAny(file, "\x00:\\") || path.IsAbs(file) || file == "." || file == ".." ||
		strings.HasPrefix(file, "../") || path.Clean(file) != file {
		return 0, 0, http.StatusBadRequest
	}
	target.file = file
	sum := r.Header.Get("X-Content-SHA256")
	if len(r.Header.Values("X-Content-SHA256")) != 1 || len(sum) != sha256.Size*2 || sum != strings.ToLower(sum) {
		return 0, 0, http.StatusBadRequest
	}
	if _, err := hex.Decode(target.digest[:], []byte(sum)); err != nil {
		return 0, 0, http.StatusBadRequest
	}
	raw := r.Header.Get("Content-Range")
	if len(r.Header.Values("Content-Range")) != 1 || len(raw) > 64 || len(r.Header.Values("Content-Encoding")) != 0 {
		return 0, 0, http.StatusBadRequest
	}
	_, err = fmt.Sscanf(raw, "bytes %d-%d/%d", &start, &end, &target.total)
	if err != nil || raw != fmt.Sprintf("bytes %d-%d/%d", start, end, target.total) ||
		start < 0 || end < start || end >= target.total {
		return 0, 0, http.StatusBadRequest
	}
	if target.total > folderfs.MaxFileBytes || end-start >= folderPartLimit || r.ContentLength > folderPartLimit {
		return 0, 0, http.StatusRequestEntityTooLarge
	}
	if r.ContentLength >= 0 && int(r.ContentLength) != end-start+1 {
		return 0, 0, http.StatusBadRequest
	}
	return start, end, 0
}

func (s *Server) writeFolderPart(w http.ResponseWriter, r *http.Request) {
	tok, agent := agentTokenFrom(r)
	if !agent || !tok.HasScope(store.ScopeFilesWrite) {
		writeErr(w, 403, "forbidden", "file uploads require file write permission")
		return
	}
	if !agentBinaryUpload(r) {
		writeErr(w, 415, "content_type", "binary file part required")
		return
	}
	sv, ok := s.lookupFolder(w, r, true)
	if !ok {
		return
	}
	target := folderTarget{tokenID: tok.ID, version: tok.PermissionVersion(), serviceID: sv.ID, deviceID: sv.FolderDeviceID, root: sv.FolderRoot}
	start, end, code := parseFolderPart(r, &target)
	if code != 0 {
		writeErr(w, code, "file_range", "invalid file part")
		return
	}
	u := &s.folderUploads
	p, code := u.acquire(target, start)
	if code != 0 {
		writeErr(w, code, "upload_unavailable", "upload is busy or the next part does not match")
		return
	}
	retained := false
	defer func() {
		if !retained {
			u.release(p, 0)
		}
	}()
	body := http.MaxBytesReader(w, r.Body, int64(end-start+1))
	_, err := io.ReadFull(body, p.data[start:end+1])
	if err == nil {
		_, err = io.ReadFull(body, make([]byte, 1))
		if err == io.EOF {
			err = nil
		}
	}
	if err != nil || r.Context().Err() != nil {
		writeErr(w, 400, "file_range", "invalid file part length")
		return
	}
	if end+1 == target.total && sha256.Sum256(p.data) != target.digest {
		writeErr(w, 422, "digest_mismatch", "file checksum mismatch")
		return
	}
	// Authentication, expiry or the shared folder may have changed while the
	// request body was in flight. Do not retain or forward data in that case.
	if end+1 < target.total {
		if !s.folderAccessCurrent(w, r, sv, true) {
			return
		}
		retained = true // release handles cancellation too
		if !u.release(p, end+1) {
			writeErr(w, 409, "upload_cancelled", "upload cancelled")
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	select {
	case <-s.closing:
		writeErr(w, 503, "upload_cancelled", "server is stopping")
	default:
		s.proxyFolder(w, r, sv, http.MethodPut, "/v1/file", target.file, p.data)
	}
}
