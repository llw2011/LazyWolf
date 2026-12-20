package console

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"lazywolf/internal/ota"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
)

const (
	adminUpdatesPath  = "/api/updates"
	deviceUpdatesPath = "/api/device/updates/"
	maxUpdateFile     = ota.MaxPayload + 8192 + 12
)

type updateRepository struct {
	// A browser upload never holds the publication lock across requests.
	uploadMu  sync.Mutex
	uploads   map[string]*pendingUpdate
	mu        sync.Mutex
	heads     map[string]updateHead
	inspect   func(*os.File, string) (ota.Signed, int64, error)
	downloads chan struct{}
}

type updateHead struct {
	signed  ota.Signed
	offset  int64
	stat    os.FileInfo
	stopped bool
}

func validUpdateProduct(product string) bool {
	return product == ota.Windows || product == ota.Android
}

// This is a private child of the store, never a static file root. All names
// come from the two known products or the digest of a verified signature.
func openUpdates(dir string, create bool) (*os.Root, error) {
	if dir == "" {
		return nil, os.ErrNotExist
	}
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, os.ErrInvalid
	}
	// Windows does not enforce the POSIX mode passed to Mkdir. Use the
	// data store's protected ACL on this dedicated subdirectory as well.
	if ok, _, err := paths.CheckRestricted(dir); err != nil {
		return nil, err
	} else if !ok {
		if !create {
			return nil, os.ErrPermission
		}
		if err := paths.Restrict(dir); err != nil {
			return nil, err
		}
	}
	return os.OpenRoot(dir)
}

func releaseID(signed ota.Signed) string {
	digest := sha256.Sum256([]byte(signed.Signature))
	return hex.EncodeToString(digest[:])
}

func validDigest(digest string) bool {
	if len(digest) != 2*sha256.Size || strings.ToLower(digest) != digest {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// Load the committed pointer, never the candidate. An unreadable pointer or
// missing snapshot is an error, not permission to restart at a lower code.
// The caller owns the returned file. The caller holds u.mu.
func (u *updateRepository) current(root *os.Root, product string, verifyPayload bool) (updateHead, *os.File, error) {
	ptr, err := openBoundedFile(root, product+".current", 65)
	if errors.Is(err, os.ErrNotExist) {
		if _, published := u.heads[product]; published {
			return updateHead{}, nil, os.ErrInvalid
		}
		return updateHead{}, nil, nil
	}
	if err != nil {
		return updateHead{}, nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(ptr, 66))
	ptr.Close()
	id, stopped := strings.CutPrefix(string(raw), "!")
	if err != nil || !validDigest(id) {
		return updateHead{}, nil, os.ErrInvalid
	}
	f, err := openBoundedFile(root, product+"-"+id+".published", maxUpdateFile)
	if err != nil {
		return updateHead{}, nil, err
	}
	stat, err := f.Stat()
	if err != nil {
		f.Close()
		return updateHead{}, nil, err
	}
	// Routine checks can reuse an already verified manifest. Re-hash the
	// entire package for a download, after restart or if anything changed.
	if old, ok := u.heads[product]; ok && !verifyPayload && id == releaseID(old.signed) &&
		os.SameFile(old.stat, stat) && old.stat.ModTime().Equal(stat.ModTime()) && old.stat.Size() == stat.Size() {
		old.stopped = stopped
		return old, f, nil
	}
	signed, offset, err := u.inspect(f, product)
	if err != nil || releaseID(signed) != id {
		f.Close()
		return updateHead{}, nil, os.ErrInvalid
	}
	head := updateHead{signed, offset, stat, stopped}
	u.heads[product] = head
	return head, f, nil
}

type updateView struct {
	Product   string        `json:"product"`
	Current   *ota.Manifest `json:"current,omitempty"`
	CurrentID string        `json:"current_id,omitempty"`
	Stopped   bool          `json:"stopped,omitempty"`
	Candidate *ota.Manifest `json:"candidate,omitempty"`
	ID        string        `json:"id,omitempty"`
	Issue     string        `json:"issue,omitempty"`
}

func (u *updateRepository) status(root *os.Root, product string) updateView {
	u.mu.Lock()
	defer u.mu.Unlock()
	result := updateView{Product: product}
	current, live, err := u.current(root, product, false)
	if err != nil {
		result.Issue = "unavailable"
		return result
	}
	if live != nil {
		live.Close()
		result.Current = &current.signed.Manifest
		result.CurrentID = releaseID(current.signed)
		result.Stopped = current.stopped
	}
	f, automatic, err := u.reviewFile(root, product, current.signed)
	if errors.Is(err, os.ErrNotExist) {
		return result
	}
	if err != nil {
		result.Issue = "invalid"
		return result
	}
	defer f.Close()
	next, _, err := u.inspect(f, product)
	switch {
	case err != nil || automatic && next.Manifest.Rollback:
		result.Issue = "invalid"
	case next.Signature == current.signed.Signature:
		// The administrator may leave the original package in place.
	case automatic && next.Manifest.Code <= current.signed.Manifest.Code:
		// A later manual release supersedes the old automatic candidate.
	case next.Manifest.Code <= current.signed.Manifest.Code:
		result.Issue = "obsolete"
	default:
		result.Candidate = &next.Manifest
		result.ID = releaseID(next)
	}
	return result
}

func updateUnavailable(w http.ResponseWriter) {
	writeErr(w, http.StatusServiceUnavailable, "update_unavailable", "client update is unavailable")
}

func (s *Server) updateAdminRoot(w http.ResponseWriter, r *http.Request) *os.Root {
	if !rememberAllowed(r) {
		writeErr(w, http.StatusForbidden, "insecure_transport", "HTTPS required")
		return nil
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || (r.Method != http.MethodGet && !validUpdateProduct(r.PathValue("product"))) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "invalid update request")
		return nil
	}
	if s.st.StateUncertain() {
		writeErr(w, http.StatusServiceUnavailable, "storage_quarantined", "storage unavailable")
		return nil
	}
	root, err := openUpdates(s.cfg.UpdateDir, true)
	if err != nil {
		updateUnavailable(w)
		return nil
	}
	return root
}

func (s *Server) listUpdates(w http.ResponseWriter, r *http.Request) {
	root := s.updateAdminRoot(w, r)
	if root == nil {
		return
	}
	defer root.Close()
	writeJSON(w, http.StatusOK, []updateView{s.updates.status(root, ota.Windows), s.updates.status(root, ota.Android)})
}

// Publish exactly the bytes the admin reviewed. Re-verify the completed
// snapshot rather than trusting a candidate which a local import could
// replace during the copy. The small pointer is the only commit point.
func (s *Server) publishUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req, 256) {
		return
	}
	if !validDigest(req.ID) {
		writeErr(w, 400, "bad_request", "missing update id")
		return
	}
	root := s.updateAdminRoot(w, r)
	if root == nil {
		return
	}
	defer root.Close()
	product := r.PathValue("product")
	u := &s.updates
	u.mu.Lock()
	defer u.mu.Unlock()
	current, live, err := u.current(root, product, true)
	if err != nil {
		updateUnavailable(w)
		return
	}
	if live != nil {
		live.Close()
	}
	f, automatic, err := u.reviewFile(root, product, current.signed)
	if err != nil {
		writeErr(w, 409, "update_changed", "candidate unavailable")
		return
	}
	defer f.Close()
	temp := product + ".publishing"
	if err := root.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) {
		updateUnavailable(w)
		return
	}
	tmp, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		updateUnavailable(w)
		return
	}
	defer root.Remove(temp)
	defer tmp.Close()
	n, err := io.Copy(tmp, io.LimitReader(f, maxUpdateFile+1))
	if err != nil || n > maxUpdateFile || tmp.Sync() != nil {
		updateUnavailable(w)
		return
	}
	next, _, err := u.inspect(tmp, product)
	if err != nil || automatic && next.Manifest.Rollback {
		writeErr(w, 400, "update_invalid", "invalid package")
		return
	}
	if releaseID(next) != req.ID {
		writeErr(w, 409, "update_changed", "candidate changed")
		return
	}
	if next.Manifest.Code <= current.signed.Manifest.Code {
		writeErr(w, 409, "update_obsolete", "higher version required")
		return
	}
	if r.Context().Err() != nil || s.st.StateUncertain() || tmp.Close() != nil {
		updateUnavailable(w)
		return
	}
	if err := root.Rename(temp, product+"-"+req.ID+".published"); err != nil {
		updateUnavailable(w)
		return
	}
	if err := store.WriteFileAtomic(s.cfg.UpdateDir, product+".current", []byte(req.ID)); err != nil {
		updateUnavailable(w)
		return
	}
	delete(u.heads, product)
	auditCommitted(r, "", "", "")
	writeJSON(w, http.StatusOK, next.Manifest)
}

// Withdraw only the reviewed release. Keep its verified snapshot and code
// as the floor for every future publication, including recovery builds.
func (s *Server) stopUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req, 256) {
		return
	}
	root := s.updateAdminRoot(w, r)
	if root == nil {
		return
	}
	defer root.Close()
	product := r.PathValue("product")
	u := &s.updates
	u.mu.Lock()
	defer u.mu.Unlock()
	current, f, err := u.current(root, product, false)
	if err != nil {
		updateUnavailable(w)
		return
	}
	if f != nil {
		f.Close()
	}
	if f == nil || current.stopped || releaseID(current.signed) != req.ID {
		writeErr(w, 409, "update_changed", "release changed")
		return
	}
	if err := store.WriteFileAtomic(s.cfg.UpdateDir, product+".current", []byte("!"+req.ID)); err != nil {
		updateUnavailable(w)
		return
	}
	auditCommitted(r, "", "", "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) serveDeviceUpdate(w http.ResponseWriter, r *http.Request) {
	if !requestHTTPS(r) {
		writeErr(w, 403, "insecure_transport", "HTTPS required")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeErr(w, 405, "method", "GET required")
		return
	}
	product, digest, download := strings.Cut(strings.TrimPrefix(r.URL.Path, deviceUpdatesPath), "/")
	if !validUpdateProduct(product) || (download && !validDigest(digest)) || r.URL.RawQuery != "" ||
		r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		writeErr(w, 400, "invalid_request", "invalid update request")
		return
	}
	deviceID, token, ok := s.authorizeDeviceCatalog(w, r)
	if !ok {
		return
	}
	defer clear(token[:])
	if _, err := s.st.DeviceCatalog(deviceID, token); err != nil {
		if errors.Is(err, store.ErrCatalogUnauthorized) {
			s.catalogLim.fail(clientIP(r), s.cfg.Now())
			s.unauthorizedDeviceCatalog(w, r)
		} else {
			updateUnavailable(w)
		}
		return
	}
	root, err := openUpdates(s.cfg.UpdateDir, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		updateUnavailable(w)
		return
	}
	var head updateHead
	var f *os.File
	if root != nil {
		defer root.Close()
		u := &s.updates
		if download {
			select {
			case u.downloads <- struct{}{}:
				defer func() { <-u.downloads }()
			default:
				writeErr(w, 429, "busy", "too many downloads")
				return
			}
		}
		u.mu.Lock()
		head, f, err = u.current(root, product, download)
		u.mu.Unlock()
		if err != nil {
			updateUnavailable(w)
			return
		}
		if f != nil {
			defer f.Close()
		}
	}
	if !download {
		if f == nil || head.stopped {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, head.signed)
		return
	}
	if f == nil || head.stopped || digest != head.signed.Manifest.SHA256 {
		writeErr(w, 404, "not_found", "update unavailable")
		return
	}
	size := head.signed.Manifest.Size
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", "attachment")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	body := io.NewSectionReader(f, head.offset, size)
	for left := size; left > 0; {
		_ = rc.SetWriteDeadline(time.Now().Add(time.Minute))
		n, err := io.CopyN(w, body, min(left, 1<<20))
		if err != nil {
			return
		}
		left -= n
	}
}
