package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"sync"
	"time"

	"lazywolf/internal/ota"
	"lazywolf/internal/store"
)

const (
	officialSyncPath   = adminUpdatesPath + "/sync"
	officialEventsPath = officialSyncPath + "/events"
	officialPrefsFile  = "official-sync.json"
)

// Only the admin's opt-in and the last completed check survive a restart.
// Neither the homepage, a device invitation nor the incoming Host grants
// permission to contact a release server.
type officialPrefs struct {
	Enabled   bool              `json:"enabled"`
	Source    string            `json:"source"`
	CheckedAt *time.Time        `json:"checked_at,omitempty"`
	Results   map[string]string `json:"results,omitempty"`
}

type officialView struct {
	officialPrefs
	Running  bool   `json:"running"`
	Product  string `json:"product,omitempty"`
	Received int64  `json:"received,omitempty"`
	Total    int64  `json:"total,omitempty"`
}

type officialJob struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

type officialSync struct {
	s      *Server
	client *http.Client
	key    ed25519.PublicKey
	live   *statusHub

	mu     sync.Mutex
	view   officialView
	active *officialJob
	closed bool
}

func newOfficialSync(s *Server) *officialSync {
	return &officialSync{s: s, client: officialHTTPClient(), key: ota.ReleaseKey(), live: newStatusHub()}
}

func (o *officialSync) restore() {
	if o.s.cfg.UpdateDir == "" {
		return
	}
	root, err := openUpdates(o.s.cfg.UpdateDir, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		o.s.cfg.Logf("console: update storage unavailable, automatic checks disabled")
		return
	}
	if root != nil {
		defer root.Close()
		for _, product := range []string{ota.Windows, ota.Android} {
			// A shutdown during a transfer must never leave a publishable file.
			name := product + ".fetching"
			if st, err := root.Lstat(name); err == nil && st.Mode().IsRegular() {
				_ = root.Remove(name)
			}
		}
		f, err := openBoundedFile(root, officialPrefsFile, 4096)
		if err == nil {
			defer f.Close()
			if o.readPrefs(f) != nil {
				o.s.cfg.Logf("console: invalid update preferences, automatic checks disabled")
			}
			return
		}
		if !errors.Is(err, os.ErrNotExist) {
			o.s.cfg.Logf("console: unreadable update preferences, automatic checks disabled")
			return
		}
	}
	// Distributors may prefill the address. This file alone never opts in.
	if data, err := os.OpenRoot(o.s.st.Dir()); err == nil {
		defer data.Close()
		if f, err := openBoundedFile(data, "official-updates.url", 1024); err == nil {
			defer f.Close()
			if b, err := io.ReadAll(io.LimitReader(f, 1025)); err == nil && len(b) <= 1024 {
				o.view.Source, _ = normalizeOfficialSource(string(bytes.TrimSpace(b)))
			}
		}
	}
}

func (o *officialSync) readPrefs(f io.Reader) error {
	var p officialPrefs
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &p) != nil {
		return os.ErrInvalid
	}
	expected, err := json.Marshal(p)
	src, srcErr := normalizeOfficialSource(p.Source)
	if err != nil || !bytes.Equal(raw, expected) || srcErr != nil || src != p.Source {
		return os.ErrInvalid
	}
	for product, result := range p.Results {
		if !validUpdateProduct(product) {
			return os.ErrInvalid
		}
		switch result {
		case "ready", "current", "conflict", "missing", "invalid", "failed", "storage":
		default:
			return os.ErrInvalid
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.view.officialPrefs = p
	return nil
}

func (o *officialSync) persist(p officialPrefs) error {
	if o.s.st.StateUncertain() {
		return os.ErrInvalid
	}
	root, err := openUpdates(o.s.cfg.UpdateDir, true)
	if err != nil {
		return err
	}
	defer root.Close()
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(o.s.cfg.UpdateDir, officialPrefsFile, raw)
}

func (o *officialSync) snapshot() officialView {
	o.mu.Lock()
	defer o.mu.Unlock()
	v := o.view
	v.Results = maps.Clone(v.Results)
	return v
}

func (o *officialSync) changed() { o.live.Notify(statusKindState) }

// Checks run only on an explicit administrator action. There is no periodic
// schedule and no timer; progress is pushed through the sync event stream.
func (o *officialSync) startLocked() {
	ctx, cancel := context.WithCancel(context.Background())
	job := &officialJob{ctx: ctx, cancel: cancel, done: make(chan struct{})}
	o.active = job
	o.view.Running = true
	o.view.Results = nil
	o.changed()
	go o.run(job, o.view.Source)
}

func (o *officialSync) run(job *officialJob, source string) {
	defer job.cancel()
	results := make(map[string]string, 2)
	for _, product := range []string{ota.Windows, ota.Android} {
		if job.ctx.Err() != nil {
			break
		}
		progress := func(n, total int64) {
			o.mu.Lock()
			defer o.mu.Unlock()
			if job.ctx.Err() == nil {
				o.view.Product, o.view.Received, o.view.Total = product, n, total
				o.changed()
			}
		}
		progress(0, 0)
		results[product] = o.download(job.ctx, source, product, progress)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.active = nil
	o.view.Running = false
	o.view.Product, o.view.Received, o.view.Total = "", 0, 0
	if !o.closed && o.view.Enabled && job.ctx.Err() == nil {
		now := o.s.cfg.Now().UTC()
		o.view.CheckedAt, o.view.Results = &now, results
		if err := o.persist(o.view.officialPrefs); err != nil {
			o.s.cfg.Logf("console: could not record last update check")
		}
	}
	o.changed()
	close(job.done)
}

func (o *officialSync) waitIdle(ctx context.Context) error {
	o.mu.Lock()
	active := o.active
	o.mu.Unlock()
	if active != nil {
		select {
		case <-active.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (o *officialSync) close() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.closed = true
	if o.active != nil {
		o.active.cancel()
	}
	o.mu.Unlock()
	_ = o.waitIdle(context.Background())
	o.client.CloseIdleConnections()
}

func (s *Server) officialAccess(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case !rememberAllowed(r):
		writeErr(w, 403, "insecure_transport", "HTTPS required")
	case r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "":
		writeErr(w, 400, "invalid_request", "invalid update request")
	case s.cfg.UpdateDir == "" || s.st.StateUncertain():
		updateUnavailable(w)
	default:
		return true
	}
	return false
}

func (s *Server) officialEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeErr(w, http.StatusMethodNotAllowed, "method", "GET required")
		return
	}
	if !s.officialAccess(w, r) {
		return
	}
	s.sessionEvents(w, r, "sync", s.official.live.Subscribe, func() any { return s.official.snapshot() })
}

func (s *Server) officialSettings(w http.ResponseWriter, r *http.Request) {
	if !s.officialAccess(w, r) {
		return
	}
	o := s.official
	if r.Method != http.MethodPost {
		writeJSON(w, 200, o.snapshot())
		return
	}
	var req struct {
		Action string `json:"action"`
		Source string `json:"source,omitempty"`
	}
	if !decode(w, r, &req, 1536) {
		return
	}
	if req.Action == "enable" {
		source, err := normalizeOfficialSource(req.Source)
		if err != nil {
			writeErr(w, 400, "update_source_invalid", "invalid update address")
			return
		}
		req.Source = source
	} else if (req.Action != "disable" && req.Action != "check") || req.Source != "" {
		writeErr(w, 400, "bad_request", "invalid update command")
		return
	}
	done, problem := o.apply(req.Action, req.Source)
	if problem != "" {
		if problem == "update_unavailable" {
			updateUnavailable(w)
		} else {
			writeErr(w, 409, problem, "update check unavailable")
		}
		return
	}
	auditCommitted(r, "", "", "")
	if done != nil {
		select {
		case <-done:
		case <-r.Context().Done():
			return
		}
	}
	writeJSON(w, 200, o.snapshot())
}

func (o *officialSync) apply(action, source string) (<-chan struct{}, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil, "update_unavailable"
	}
	if action == "disable" {
		if !o.view.Enabled {
			return nil, ""
		}
		p := officialPrefs{Source: o.view.Source}
		if o.persist(p) != nil {
			return nil, "update_unavailable"
		}
		var done <-chan struct{}
		if o.active != nil {
			done = o.active.done
			o.active.cancel()
		}
		o.view = officialView{officialPrefs: p}
		o.changed()
		return done, ""
	}
	if o.active != nil {
		return nil, "update_sync_busy"
	}
	if action == "enable" {
		p := officialPrefs{Enabled: true, Source: source}
		if o.persist(p) != nil {
			return nil, "update_unavailable"
		}
		o.view.officialPrefs = p
	} else if !o.view.Enabled {
		return nil, "update_sync_disabled"
	}
	o.startLocked()
	return nil, ""
}
