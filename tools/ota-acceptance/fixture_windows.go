//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/console"
	"lazywolf/internal/ota"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
)

const (
	prefix  = "desktop-acceptance-ota-"
	marker  = "fixture-marker.json"
	claim   = "claim-uri-private.txt"
	picture = "invite.png"
)

type fixture struct {
	repo, root, addr, id       string
	identity                   os.FileInfo
	st                         *store.Store
	console                    *console.Server
	cert                       tlscert.Result
	session                    *http.Cookie
	live                       ota.Manifest // only the command loop accesses this
	checks, downloads, written atomic.Int64
}

func localPath(path string) bool {
	if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 || filepath.Clean(path) != path {
		return false
	}
	for {
		p, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return false
		}
		attrs, err := windows.GetFileAttributes(p)
		if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false
		}
		parent := filepath.Dir(path)
		if parent == path {
			return windows.GetDriveType(p) == windows.DRIVE_FIXED
		}
		path = parent
	}
}

func newFixture(repo, addr string) (*fixture, error) {
	base := filepath.Join(repo, ".gotmp")
	if !localPath(base) {
		return nil, os.ErrInvalid
	}
	root, err := os.MkdirTemp(base, prefix)
	if err != nil {
		return nil, err
	}
	if !localPath(root) {
		return nil, os.ErrInvalid
	}
	// A Windows path-only Lstat can defer loading its file ID until
	// SameFile, which is too late to detect a directory replacement.
	handle, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	info, err := handle.Stat()
	handle.Close()
	if err != nil || !info.IsDir() {
		return nil, os.ErrInvalid
	}
	f := &fixture{repo: repo, root: root, addr: addr, identity: info}
	if err = f.setup(); err != nil {
		return nil, errors.Join(err, f.close())
	}
	return f, nil
}

func (f *fixture) setup() error {
	if err := paths.Restrict(f.root); err != nil {
		return err
	}
	server := filepath.Join(f.root, "server")
	if err := paths.Ensure(server); err != nil {
		return err
	}
	var err error
	f.st, err = store.Open(server)
	if err != nil {
		return err
	}
	// The claim schema requires an endpoint. Use only loopback. No
	// UDP socket, gateway, peer, grant or relay is created by this fixture.
	settings := f.st.Settings()
	settings.Endpoint = "127.0.0.1:51888"
	settings.RelayMode, settings.RelayListen = "off", ""
	settings.ClaimTTLMinutes = 10
	if err := f.st.UpdateSettings(settings); err != nil {
		return err
	}
	d, err := f.st.AddDevice("Android OTA")
	if err != nil {
		return err
	}
	f.id = d.ID
	hosts := []string{f.addr}
	f.cert, err = tlscert.Ensure(server, hosts, time.Now())
	if err != nil {
		return err
	}
	f.console, err = console.New(console.Config{
		Store: f.st, Hosts: hosts, TLS: true, Logf: func(string, ...any) {},
		TLSInfo:   &console.TLSInfo{CertSHA256: f.cert.Fingerprint, SPKISHA256: f.cert.Pin.String(), NotAfter: f.cert.NotAfter},
		UpdateDir: filepath.Join(f.root, "updates"), SessionIdle: time.Hour, SessionMax: time.Hour,
	})
	if err != nil {
		return err
	}
	reply := f.admin("/api/setup", "password", rand.Text())
	if reply.Code != http.StatusOK {
		return os.ErrInvalid
	}
	for _, c := range reply.Result().Cookies() {
		if c.Name == console.SessionCookie {
			f.session = c
		}
	}
	if f.session == nil {
		return os.ErrInvalid
	}
	return f.invite()
}

// The admin session stays in process memory. The TCP handler cannot dispatch
// these requests and no address is dialed by httptest.NewRequest.
func (f *fixture) admin(path, key, value string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(map[string]string{key: value})
	defer clear(raw)
	req := httptest.NewRequest("POST", "https://"+f.addr+path, bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(console.CSRFHeader, "1")
	if f.session != nil {
		req.AddCookie(f.session)
	}
	w := httptest.NewRecorder()
	f.console.Handler().ServeHTTP(w, req)
	return w
}

func (f *fixture) display() string {
	if f.addr == "127.0.0.1:17861" {
		return "claim-qr-viewer"
	}
	return picture
}

func (f *fixture) removeInvite() {
	for _, name := range []string{claim, picture, marker} {
		_ = os.Remove(filepath.Join(f.root, name))
	}
}

func (f *fixture) save(name string, data []byte) error {
	defer clear(data)
	if err := store.WriteFileAtomic(f.root, name, data); err != nil {
		return err
	}
	return paths.Restrict(filepath.Join(f.root, name))
}

func (f *fixture) invite() error {
	if len(f.st.Grants()) != 0 || len(f.st.Services()) != 0 {
		return os.ErrInvalid
	}
	token := randomToken()
	if _, err := f.st.CreateClaim(f.id, store.ClaimLink, store.HashClaimToken(token), "127.0.0.1"); err != nil {
		return err
	}
	f.removeInvite()
	uri, err := claimuri.Build("https://"+f.addr+claimuri.ClaimPath+token, f.cert.Pin.String())
	if err != nil {
		return err
	}
	if f.display() == picture {
		data, err := console.DefaultQR.EncodePNG([]byte(uri))
		if err != nil {
			return err
		}
		return f.save(picture, data)
	}
	if err := f.save(claim, []byte(uri)); err != nil {
		return err
	}
	data, err := json.Marshal(map[string]string{"format": "lazywolf-desktop-acceptance/1", "root": f.root, "run_id": randomToken()})
	if err != nil {
		return err
	}
	return f.save(marker, data)
}

func randomToken() string {
	b := make([]byte, 32)
	defer clear(b)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *fixture) close() error {
	if f.console != nil {
		f.console.Close()
	}
	if f.st != nil {
		if f.id != "" {
			_ = f.st.RevokeDevice(f.id)
		}
		f.st.Close()
	}
	base := filepath.Join(f.repo, ".gotmp")
	name := filepath.Base(f.root)
	if filepath.Dir(f.root) != base || !strings.HasPrefix(name, prefix) || !localPath(f.root) {
		return os.ErrInvalid
	}
	parent, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer parent.Close()
	now, err := parent.Lstat(name)
	if err != nil || !now.IsDir() || !os.SameFile(f.identity, now) {
		return os.ErrInvalid
	}
	return parent.RemoveAll(name)
}

// Read only the sole current Android release. Neither the operator nor the
// phone can nominate an arbitrary file, product, destination or web origin.
func currentRelease(repo string) (string, error) {
	base := filepath.Join(repo, "artifacts", "releases", "android")
	if !localPath(base) {
		return "", os.ErrInvalid
	}
	builds, err := os.ReadDir(base)
	if err != nil {
		return "", err
	}
	var dir string
	for _, b := range builds {
		if !b.IsDir() {
			continue
		}
		if dir != "" {
			return "", os.ErrInvalid
		}
		dir = filepath.Join(base, b.Name())
	}
	if dir == "" || !localPath(dir) {
		return "", os.ErrInvalid
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*.lwupdate"))
	if err != nil || len(matches) != 1 || matches[0] != filepath.Join(dir, ota.Android+".lwupdate") || !localPath(matches[0]) {
		return "", os.ErrInvalid
	}
	return matches[0], nil
}

func (f *fixture) publish() error {
	path, err := currentRelease(f.repo)
	if err != nil {
		return err
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	signed, off, err := ota.Inspect(in, ota.Android)
	m := signed.Manifest
	if err != nil || m.Rollback || m.Code <= f.live.Code {
		return os.ErrInvalid
	}
	dir := filepath.Join(f.root, "updates")
	if err := paths.Ensure(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "import-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.NewSectionReader(in, 0, off+m.Size))
	if errors.Join(err, tmp.Sync(), tmp.Close()) != nil || n != off+m.Size {
		return os.ErrInvalid
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, ota.Android+".lwupdate")); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(signed.Signature))
	// The genuine console publish handler re-verifies the copied candidate
	// and commits its own snapshot before the phone can see it.
	reply := f.admin("/api/updates/"+ota.Android+"/publish", "id", hex.EncodeToString(digest[:]))
	var confirmed ota.Manifest
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &confirmed) != nil || confirmed != m {
		return os.ErrInvalid
	}
	f.live = m
	return nil
}
