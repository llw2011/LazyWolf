package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/folderfs"
	"lazywolf/internal/folderhelper"
	"lazywolf/internal/servicecheck"
	"lazywolf/internal/store"
)

// FolderDialer opens a tunnel connection to a device-side folder helper.
type FolderDialer interface {
	DialFolderHelper(ctx context.Context, deviceID string) (net.Conn, error)
}

// FolderBackend performs one confined file operation on a device folder.
// The console must not open workspace files itself when this calls out
// through the tunnel.
type FolderBackend interface {
	Do(ctx context.Context, deviceID, root, method, helperPath, rel string, body []byte) (status int, contentType string, resp []byte, err error)
}

type folderAppView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	DeviceID string `json:"device_id"`
	Root     string `json:"root,omitempty"`
}

type folderProposalView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	DeviceID  string    `json:"device_id"`
	Root      string    `json:"root,omitempty"`
	TokenID   string    `json:"token_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func viewFolderApp(sv store.Service) folderAppView {
	return folderAppView{ID: sv.ID, Name: sv.Name, DeviceID: sv.FolderDeviceID, Root: sv.FolderRoot}
}

func viewFolderProposal(p store.FolderProposal) folderProposalView {
	return folderProposalView{ID: p.ID, Name: p.Name, DeviceID: p.DeviceID, Root: p.Root, TokenID: p.TokenID, CreatedAt: p.CreatedAt}
}

func (s *Server) listFolderApps(w http.ResponseWriter, r *http.Request) {
	out := make([]folderAppView, 0)
	for _, sv := range s.st.Services() {
		if !sv.IsFolder() {
			continue
		}
		view := viewFolderApp(sv)
		if tok, ok := agentTokenFrom(r); ok {
			if !folderUsable(tok, sv, false) {
				continue
			}
			view.Root = ""
		}
		out = append(out, view)
	}
	if !s.agentPermissionsCurrent(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type folderAppReq struct {
	Name     string `json:"name"`
	DeviceID string `json:"device_id"`
	Root     string `json:"root"`
}

func (s *Server) createFolderApp(w http.ResponseWriter, r *http.Request) {
	var req folderAppReq
	if !decode(w, r, &req, maxBody) {
		return
	}
	if tok, ok := agentTokenFrom(r); ok {
		if a, _ := r.Context().Value(auditKey{}).(*auditAttempt); a != nil {
			a.event.Action = audit.ActionFolderPropose
		}
		if !tok.CanProposeFolder(req.DeviceID) {
			writeErr(w, http.StatusForbidden, "forbidden", "token is not allowed to perform this action")
			return
		}
		if !s.agentPermissionsCurrent(w, r) {
			return
		}
		p, err := s.st.ProposeFolderAppWithVersion(req.Name, req.DeviceID, req.Root, tok.ID, tok.PermissionVersion())
		if err != nil {
			auditStoreError(r, err, req.DeviceID, "", "")
			s.storeErr(w, "propose folder app", err)
			return
		}
		auditCommitted(r, req.DeviceID, "", "")
		auditTokenID(r, tok.ID)
		s.cfg.Logf("console: folder app %q proposed for device %s", p.Name, p.DeviceID)
		view := viewFolderProposal(p)
		view.Root = ""
		writeJSON(w, http.StatusAccepted, view)
		return
	}
	sv, err := s.st.AddFolderApp(req.Name, req.DeviceID, req.Root)
	if err != nil {
		auditStoreError(r, err, req.DeviceID, "", "")
		s.storeErr(w, "create folder app", err)
		return
	}
	auditCommitted(r, req.DeviceID, sv.ID, "")
	s.cfg.Logf("console: folder app %q created on device %s", sv.Name, sv.FolderDeviceID)
	writeJSON(w, http.StatusCreated, viewFolderApp(sv))
}

func (s *Server) deleteFolderApp(w http.ResponseWriter, r *http.Request) {
	if _, ok := agentTokenFrom(r); ok {
		writeErr(w, http.StatusForbidden, "forbidden", "token is not allowed to perform this action")
		return
	}
	id := r.PathValue("id")
	sv, err := s.st.Service(id)
	if err != nil || !sv.IsFolder() {
		writeErr(w, http.StatusNotFound, "not_found", "folder app not found")
		return
	}
	if err := s.st.DeleteService(id); err != nil {
		auditStoreError(r, err, "", id, "")
		s.storeErr(w, "delete folder app", err)
		return
	}
	auditCommitted(r, sv.FolderDeviceID, sv.ID, "")
	s.cfg.Logf("console: folder app %q deleted", sv.Name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listFolderProposals(w http.ResponseWriter, r *http.Request) {
	if _, ok := agentTokenFrom(r); ok {
		writeErr(w, http.StatusForbidden, "forbidden", "token is not allowed to perform this action")
		return
	}
	ps := s.st.FolderProposals()
	out := make([]folderProposalView, 0, len(ps))
	for _, p := range ps {
		out = append(out, viewFolderProposal(p))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) confirmFolderProposal(w http.ResponseWriter, r *http.Request) {
	if _, ok := agentTokenFrom(r); ok {
		writeErr(w, http.StatusForbidden, "forbidden", "token is not allowed to perform this action")
		return
	}
	id := r.PathValue("id")
	sv, err := s.st.ConfirmFolderProposal(id)
	if err != nil {
		auditStoreError(r, err, "", "", "")
		s.storeErr(w, "confirm folder app", err)
		return
	}
	auditCommitted(r, sv.FolderDeviceID, sv.ID, "")
	s.cfg.Logf("console: folder proposal confirmed as %q", sv.Name)
	writeJSON(w, http.StatusCreated, viewFolderApp(sv))
}

func (s *Server) rejectFolderProposal(w http.ResponseWriter, r *http.Request) {
	if _, ok := agentTokenFrom(r); ok {
		writeErr(w, http.StatusForbidden, "forbidden", "token is not allowed to perform this action")
		return
	}
	id := r.PathValue("id")
	if err := s.st.RejectFolderProposal(id); err != nil {
		auditStoreError(r, err, "", "", "")
		s.storeErr(w, "reject folder proposal", err)
		return
	}
	auditCommitted(r, "", "", "")
	w.WriteHeader(http.StatusNoContent)
}

func folderUsable(tok store.AgentToken, sv store.Service, write bool) bool {
	return tok.AllowsFolder(sv, write)
}

// A request can outlive its original folder or permission selection.
func (s *Server) folderAccessCurrent(w http.ResponseWriter, r *http.Request, original store.Service, write bool) bool {
	if !s.agentPermissionsCurrent(w, r) {
		return false
	}
	tok, agent := agentTokenFrom(r)
	current, err := s.st.Service(original.ID)
	if err != nil || !current.IsFolder() || current.FolderRoot != original.FolderRoot ||
		current.FolderDeviceID != original.FolderDeviceID || (agent && !folderUsable(tok, current, write)) {
		writeErr(w, http.StatusForbidden, "forbidden", "folder access changed")
		return false
	}
	return true
}

// A check reaches the configured root through the same scoped tunnel as
// a read, but never returns names or probes write access with a test file.
func (s *Server) folderStatus(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.lookupFolder(w, r, false)
	if !ok {
		return
	}
	s.proxyFolder(w, r, sv, http.MethodGet, "/v1/status", "", nil)
}

func (s *Server) listFolderFiles(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.lookupFolder(w, r, false)
	if !ok {
		return
	}
	s.proxyFolder(w, r, sv, http.MethodGet, "/v1/files", r.URL.Query().Get("path"), nil)
}

func (s *Server) readFolderFile(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.lookupFolder(w, r, false)
	if !ok {
		return
	}
	s.proxyFolder(w, r, sv, http.MethodGet, "/v1/file", r.URL.Query().Get("path"), nil)
}

func (s *Server) writeFolderFile(w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values("Content-Range")) != 0 {
		writeErr(w, http.StatusBadRequest, "file_range", "use file-parts for ranged uploads")
		return
	}
	sv, ok := s.lookupFolder(w, r, true)
	if !ok {
		return
	}
	if r.ContentLength > folderfs.MaxFileBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "file is too large")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, folderfs.MaxFileBytes)
	body, err := io.ReadAll(r.Body)
	defer clear(body)
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "file is too large")
		return
	}
	s.proxyFolder(w, r, sv, http.MethodPut, "/v1/file", r.URL.Query().Get("path"), body)
}

func (s *Server) mkdirFolder(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.lookupFolder(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if !decode(w, r, &req, maxBody) {
		return
	}
	s.proxyFolder(w, r, sv, http.MethodPost, "/v1/mkdir", req.Path, mustJSON(map[string]string{"path": req.Path}))
}

func (s *Server) removeFolderFile(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.lookupFolder(w, r, true)
	if !ok {
		return
	}
	s.proxyFolder(w, r, sv, http.MethodDelete, "/v1/file", r.URL.Query().Get("path"), nil)
}

func (s *Server) lookupFolder(w http.ResponseWriter, r *http.Request, write bool) (store.Service, bool) {
	id := r.PathValue("id")
	sv, err := s.st.Service(id)
	if err != nil || !sv.IsFolder() {
		writeErr(w, http.StatusNotFound, "not_found", "folder app not found")
		return store.Service{}, false
	}
	if tok, ok := agentTokenFrom(r); ok && !folderUsable(tok, sv, write) {
		writeErr(w, http.StatusForbidden, "forbidden", "token is not allowed to perform this action")
		return store.Service{}, false
	}
	return sv, true
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func (s *Server) proxyFolder(w http.ResponseWriter, r *http.Request, sv store.Service, method, helperPath, rel string, body []byte) {
	tok, agent := agentTokenFrom(r)
	timeout := 30 * time.Second
	probe := helperPath == "/v1/status"
	if probe {
		timeout = 5 * time.Second
	}
	if agent {
		timeout = min(timeout, tok.ExpiresAt.Sub(s.cfg.Now()))
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	if agent {
		// Subscribe before rechecking the grant so an edit cannot fall
		// between the check and registration. No lock spans helper I/O.
		defer s.folderUploads.watch(tok.ID, tok.PermissionVersion(), cancel)()
	}
	write := !safeMethod(method)
	if !s.folderAccessCurrent(w, r, sv, write) {
		return
	}
	if ctx.Err() != nil {
		writeErr(w, http.StatusConflict, "folder_cancelled", "folder operation cancelled")
		return
	}
	status, typ, resp, err := s.folderDo(ctx, sv.FolderDeviceID, sv.FolderRoot, method, helperPath, rel, body)
	// Never release bytes fetched under a withdrawn grant. A successful
	// mutation, in contrast, may have already committed at the helper.
	if agent && (!write || err != nil) && !s.folderAccessCurrent(w, r, sv, write) {
		return
	}
	if (!write || err != nil) && errors.Is(ctx.Err(), context.Canceled) {
		writeErr(w, http.StatusConflict, "folder_cancelled", "folder operation cancelled")
		return
	}
	if err != nil {
		s.folderUnavailable(w, sv.FolderDeviceID)
		return
	}
	// A rejected device credential is not an expired console or agent login.
	if status == http.StatusUnauthorized {
		writeErr(w, http.StatusBadGateway, "helper_auth", "folder connection rejected by the device; reconnect its LazyWolf client")
		return
	}
	if probe {
		switch status {
		case http.StatusNoContent:
			writeJSON(w, http.StatusOK, map[string]string{"status": "readable"})
		case http.StatusForbidden:
			writeErr(w, http.StatusForbidden, "folder_denied", "the device cannot access this directory")
		case http.StatusNotFound:
			var reason apiError
			if json.Unmarshal(resp, &reason) == nil && reason.Error == "folder_missing" {
				writeErr(w, http.StatusNotFound, "folder_missing", "the shared directory was not found on the device")
			} else {
				writeErr(w, http.StatusBadGateway, "helper_unsupported", "this client does not support directory checks")
			}
		default:
			writeErr(w, http.StatusBadGateway, "folder_check_failed", "the device could not check this directory")
		}
		return
	}
	if write && status >= 200 && status < 300 {
		auditCommitted(r, sv.FolderDeviceID, sv.ID, "")
	}
	if typ != "" {
		w.Header().Set("Content-Type", typ)
	}
	w.WriteHeader(status)
	_, _ = w.Write(resp)
}

func (s *Server) folderUnavailable(w http.ResponseWriter, deviceID string) {
	// Only diagnose the transport after an actual failure. A previous
	// handshake cannot by itself establish that a folder is accessible.
	if runtimeRunning(s.cfg.Runtime) && !s.presence.online(deviceID) {
		writeErr(w, http.StatusBadGateway, "device_offline", "the sharing device has no open LazyWolf connection; connect LazyWolf on that computer")
		return
	}
	writeErr(w, http.StatusBadGateway, "helper_unavailable", "cannot reach folder sharing on the device; check its LazyWolf connection and Windows client updates")
}

func (s *Server) folderDo(ctx context.Context, deviceID, root, method, helperPath, rel string, body []byte) (int, string, []byte, error) {
	if s.cfg.FolderBackend != nil {
		return s.cfg.FolderBackend.Do(ctx, deviceID, root, method, helperPath, rel, body)
	}
	return s.dialFolderHelper(ctx, deviceID, root, method, helperPath, rel, body)
}

func (s *Server) folderDialer() FolderDialer {
	if d, ok := s.cfg.Runtime.(FolderDialer); ok {
		return d
	}
	return nil
}

// Transport may still read a request body after Do returns on cancellation.
// Close detaches the buffer before the owner clears it, without copying a
// second large file or holding a lock across any network operation.
type folderPayload struct {
	mu sync.Mutex
	rd *bytes.Reader
}

func (p *folderPayload) Read(dst []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rd == nil {
		return 0, io.ErrClosedPipe
	}
	return p.rd.Read(dst)
}

func (p *folderPayload) Close() error {
	p.mu.Lock()
	p.rd = nil
	p.mu.Unlock()
	return nil
}

func (s *Server) dialFolderHelper(ctx context.Context, deviceID, root, method, helperPath, rel string, body []byte) (int, string, []byte, error) {
	return s.dialDeviceHelper(ctx, deviceID, helperRequest{root: root, method: method, path: helperPath, rel: rel, body: body})
}

// The two operations share the tunnel and its fixed destination. The check
// path, verb and credential are constructed here, never supplied by an agent.
type helperRequest struct {
	root, method, path, rel string
	body                    []byte
	check                   string
}

func (s *Server) dialDeviceHelper(ctx context.Context, deviceID string, op helperRequest) (int, string, []byte, error) {
	h, err := s.newDeviceHelper(ctx, deviceID)
	if err != nil {
		return 0, "", nil, err
	}
	defer h.client.CloseIdleConnections()
	return h.request(ctx, op)
}

// Keep one transport scoped to a single device and console request. The
// permission editor can reuse its connection for the five fixed checks.
type deviceHelper struct {
	store    *store.Store
	deviceID string
	client   *http.Client
}

func (s *Server) newDeviceHelper(ctx context.Context, deviceID string) (*deviceHelper, error) {
	d := s.folderDialer()
	if d == nil {
		return nil, errors.New("no folder dialer")
	}
	tr := &http.Transport{
		// Transport detaches its dial context from request cancellation.
		// This connection cannot be reused outside the owner's deadline.
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return d.DialFolderHelper(ctx, deviceID)
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	hc := &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &deviceHelper{store: s.st, deviceID: deviceID, client: hc}, nil
}

func (h *deviceHelper) request(ctx context.Context, op helperRequest) (int, string, []byte, error) {
	derive := folderhelper.DeriveToken
	limit := int64(folderfs.MaxFileBytes + 4096)
	if op.check != "" {
		if !servicecheck.Known(op.check) {
			return 0, "", nil, errors.New("unknown service check")
		}
		op = helperRequest{check: op.check, method: http.MethodGet, path: servicecheck.Path + op.check}
		derive = folderhelper.DeriveCheckToken
		limit = 64
	}
	psk, err := h.store.DevicePSK(h.deviceID)
	if err != nil {
		return 0, "", nil, err
	}
	tok, err := derive(psk, h.store.ServerPublicKey(), h.deviceID)
	psk.Zero()
	if err != nil {
		return 0, "", nil, err
	}
	defer clear(tok[:])
	u := "http://folder-helper" + op.path
	if op.check == "" && op.path != "/v1/mkdir" {
		u += "?path=" + url.QueryEscape(op.rel)
	}
	req, err := http.NewRequestWithContext(ctx, op.method, u, nil)
	if err != nil {
		return 0, "", nil, err
	}
	if len(op.body) != 0 {
		payload := &folderPayload{rd: bytes.NewReader(op.body)}
		defer payload.Close()
		req.Body = payload
		req.ContentLength = int64(len(op.body))
	}
	req.Header.Set("Authorization", folderhelper.Bearer(tok))
	req.Header.Set(folderhelper.DeviceHeader, h.deviceID)
	if op.check == "" {
		req.Header.Set(folderhelper.RootHeader, op.root)
	}
	if op.method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return 0, "", nil, err
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), out, nil
}
