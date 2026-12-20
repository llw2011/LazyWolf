package folderhelper

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/folderfs"
	"lazywolf/internal/keys"
	"lazywolf/internal/servicecheck"
)

const (
	// Port is the device-side helper listen port on the tunnel IP.
	Port = 7662
	// RootHeader is the authorized folder root supplied by 188.
	RootHeader = "X-LazyWolf-Folder-Root"
	// DeviceHeader identifies the device, same spelling as the catalog.
	DeviceHeader = devicecatalog.DeviceHeader
	keyInfo      = "lazywolf/folder-helper/v1\x00"
	maxJSON      = 8 << 10
)

var (
	ErrAuth = errors.New("folder helper: unauthorized")
)

// DeriveToken uses HKDF-SHA256 with a purpose distinct from the device
// catalog token. The caller wipes the PSK and the returned secret.
func DeriveToken(psk keys.PresharedKey, server keys.PublicKey, deviceID string) ([32]byte, error) {
	return derive(psk, server, deviceID, keyInfo)
}

// DeriveCheckToken separates service queries from folder credentials even
// though they use the same authenticated device transport.
func DeriveCheckToken(psk keys.PresharedKey, server keys.PublicKey, deviceID string) ([32]byte, error) {
	return derive(psk, server, deviceID, "lazywolf/service-check/v1\x00")
}

func derive(psk keys.PresharedKey, server keys.PublicKey, deviceID, purpose string) ([32]byte, error) {
	defer psk.Zero()
	var token [32]byte
	if psk.IsZero() || server.IsZero() || !devicecatalog.ValidDeviceID(deviceID) {
		return token, ErrAuth
	}
	b, err := hkdf.Key(sha256.New, psk[:], server[:], purpose+deviceID, len(token))
	if err != nil {
		return token, ErrAuth
	}
	copy(token[:], b)
	clear(b)
	return token, nil
}

// Bearer encodes a helper token for the Authorization header.
func Bearer(token [32]byte) string {
	return "Bearer " + base64.RawURLEncoding.EncodeToString(token[:])
}

// ParseBearer decodes a helper Authorization value.
func ParseBearer(h string) ([32]byte, error) {
	var token [32]byte
	const p = "Bearer "
	if !strings.HasPrefix(h, p) {
		return token, ErrAuth
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(h[len(p):]))
	if err != nil || len(b) != 32 {
		return token, ErrAuth
	}
	copy(token[:], b)
	clear(b)
	return token, nil
}

// Config is the device-side helper.
type Config struct {
	DeviceID     string
	Token        [32]byte
	ServerIP     netip.Addr // only this tunnel address may connect
	DataDir      string     // client data directory; never a workspace
	Forbidden    []string
	CheckToken   [32]byte
	QueryService func(string) (string, error)
}

// Handler serves confined file operations. 188 never opens the files.
func (c Config) Handler() http.Handler { return http.HandlerFunc(c.serve) }

func (c Config) serve(w http.ResponseWriter, r *http.Request) {
	check := strings.HasPrefix(r.URL.Path, servicecheck.Path)
	expected := c.Token
	if check {
		expected = c.CheckToken
	}
	got, err := ParseBearer(r.Header.Get("Authorization"))
	if err != nil || expected == [32]byte{} || subtle.ConstantTimeCompare(got[:], expected[:]) != 1 {
		clear(got[:])
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	clear(got[:])
	if r.Header.Get(DeviceHeader) != c.DeviceID {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if c.ServerIP.IsValid() {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
			return
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.Unmap() != c.ServerIP {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
			return
		}
	}
	if check {
		name := strings.TrimPrefix(r.URL.Path, servicecheck.Path)
		if c.QueryService == nil || !c.ServerIP.IsValid() || r.Method != http.MethodGet ||
			!servicecheck.Known(name) || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.ContentLength != 0 || r.Header.Get(RootHeader) != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		status, err := c.QueryService(name)
		if err != nil || !servicecheck.ValidState(status) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, status)
		return
	}
	root := strings.TrimSpace(r.Header.Get(RootHeader))
	fsys := &folderfs.FS{Root: root, Forbidden: append(append([]string{}, c.Forbidden...), c.DataDir)}
	rel := strings.TrimSpace(r.URL.Query().Get("path"))
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
		writeFS(w, nil, fsys.Check())
	case r.Method == http.MethodGet && r.URL.Path == "/v1/files":
		ents, err := fsys.List(rel)
		writeFS(w, ents, err)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/file":
		data, err := fsys.Read(rel, folderfs.MaxFileBytes)
		if err != nil {
			writeFS(w, nil, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	case r.Method == http.MethodPut && r.URL.Path == "/v1/file":
		r.Body = http.MaxBytesReader(w, r.Body, folderfs.MaxFileBytes+1)
		data, err := io.ReadAll(r.Body)
		if err != nil {
			writeFS(w, nil, folderfs.ErrTooLarge)
			return
		}
		writeFS(w, nil, fsys.Write(rel, data, folderfs.MaxFileBytes))
	case r.Method == http.MethodPost && r.URL.Path == "/v1/mkdir":
		var req struct {
			Path string `json:"path"`
		}
		if !decode(w, r, &req) {
			return
		}
		writeFS(w, nil, fsys.Mkdir(req.Path))
	case r.Method == http.MethodDelete && r.URL.Path == "/v1/file":
		writeFS(w, nil, fsys.Remove(rel))
	default:
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
	}
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSON)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		http.Error(w, `{"error":"invalid request"}`, http.StatusBadRequest)
		return false
	}
	return true
}

func writeFS(w http.ResponseWriter, v any, err error) {
	if err == nil {
		if v == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
		return
	}
	code := http.StatusBadRequest
	msg := "invalid path"
	switch {
	case errors.Is(err, folderfs.ErrMissing):
		code, msg = http.StatusNotFound, "folder_missing"
	case errors.Is(err, os.ErrPermission), errors.Is(err, folderfs.ErrForbidden):
		code, msg = http.StatusForbidden, "folder_denied"
	case errors.Is(err, folderfs.ErrEscape), errors.Is(err, folderfs.ErrRoot):
		code, msg = http.StatusForbidden, "path_denied"
	case errors.Is(err, folderfs.ErrNotEmpty):
		code, msg = http.StatusConflict, err.Error()
	case errors.Is(err, folderfs.ErrTooLarge):
		code, msg = http.StatusRequestEntityTooLarge, err.Error()
	case errors.Is(err, folderfs.ErrIsDir), errors.Is(err, folderfs.ErrNotDir), errors.Is(err, folderfs.ErrInvalid):
		code, msg = http.StatusBadRequest, err.Error()
	case errors.Is(err, os.ErrNotExist) || os.IsNotExist(err):
		code, msg = http.StatusNotFound, "not found"
	default:
		if os.IsExist(err) {
			code, msg = http.StatusConflict, "already exists"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, `{"error":%q}`, msg)
}

// Serve accepts connections on ln until it is closed.
func Serve(ln net.Listener, cfg Config) error {
	srv := &http.Server{Handler: cfg.Handler()}
	return srv.Serve(ln)
}
