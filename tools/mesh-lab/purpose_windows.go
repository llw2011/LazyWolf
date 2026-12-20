//go:build meshlab && windows

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/console"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
)

// Admin requests are always dispatched in process. Neither USB fixture
// exposes the admin console, even to other processes on loopback.
func labAdmin(addr string, handler http.Handler) (func(string, string, any) int, error) {
	var cookie *http.Cookie
	admin := func(method, path string, body any) int {
		buf, _ := json.Marshal(body)
		defer clear(buf)
		req := httptest.NewRequest(method, "https://"+addr+path, bytes.NewReader(buf))
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set(console.CSRFHeader, "1")
		req.Header.Set("Origin", "https://"+addr)
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		for _, v := range w.Result().Cookies() {
			if v.Name == console.SessionCookie {
				cookie = v
			}
		}
		return w.Code
	}
	if admin("POST", "/api/setup", map[string]string{"password": rand.Text()}) != 200 || cookie == nil {
		return nil, errors.New("cannot prepare console session")
	}
	return admin, nil
}

// Provision only after the phone proves possession of the one-time key.
// Only the optional test shelf binds a separate loopback HTTP listener.
func runPurpose(o *options) (result error) {
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(o.usb))
	if err != nil {
		return errors.New("purpose listener unavailable")
	}
	defer ln.Close()
	ln.SetDeadline(start.Add(60 * time.Second))
	note("ready purpose USB TCP=%d", o.usb.Port())
	c, err := ln.AcceptTCP()
	if err != nil {
		return errUSB
	}
	defer c.Close()
	control := purposeControl{c, o}
	if err = control.expect("hello", nil); err != nil {
		return err
	}
	if err = ln.SetDeadline(time.Time{}); err != nil {
		return errUSB
	}

	base, err := filepath.Abs(".gotmp")
	if err != nil {
		return errors.New("no scratch directory")
	}
	resolved, err := filepath.EvalSymlinks(base)
	if err != nil || !strings.EqualFold(resolved, base) {
		return errors.New("invalid scratch directory")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return errors.New("cannot open scratch directory")
	}
	defer root.Close()
	name := "purpose-usb-" + rand.Text()
	if root.Mkdir(name, 0700) != nil {
		return errors.New("cannot create isolated store")
	}
	dir := filepath.Join(base, name)
	handle, err := root.Open(name)
	if err != nil {
		return errors.New("cannot identify isolated store")
	}
	id, err := handle.Stat()
	handle.Close()
	if err != nil {
		return errors.New("cannot identify isolated store")
	}
	defer func() {
		current, e := root.Lstat(name)
		if e != nil || !current.IsDir() || !os.SameFile(id, current) || root.RemoveAll(name) != nil {
			result = errors.Join(result, errors.New("isolated store cleanup failed"))
		} else {
			note("isolated store removed")
		}
	}()
	if paths.Restrict(dir) != nil {
		return errors.New("cannot restrict isolated store")
	}
	st, err := store.Open(dir)
	if err != nil {
		return errors.New("cannot open isolated store")
	}
	defer st.Close()
	set := st.Settings()
	set.ConnectPath = store.ConnectPathEnhanced
	set.Endpoint = "127.0.0.1:51888"
	set.RelayMode, set.RelayListen = "off", ""
	if st.UpdateSettings(set) != nil {
		return errors.New("cannot initialize enhanced mode")
	}
	d, err := st.AddDeviceForPurpose("USB phone", devicecatalog.PurposeHome)
	if err != nil {
		return errors.New("cannot create isolated device")
	}
	add := func(name string, ids []string) (store.Service, error) {
		return st.AddServiceWithGrants(store.Service{Name: name, TargetHost: "127.0.0.1", Port: 80, TargetPort: 80, Proto: store.TCP}, "", ids)
	}
	home, err := add(purposeHomeApp, []string{d.ID})
	if err != nil {
		return errors.New("cannot create home app")
	}
	var work store.Service
	if o.window {
		shelf, e := startShelf()
		if e != nil {
			return e
		}
		defer shelf.Close()
		work, err = st.AddServiceWithGrants(store.Service{Kind: store.KindBrowser, Name: o.purposeWorkApp(), TargetHost: "127.0.0.1", TargetPort: shelf.port(), Port: 80, Proto: store.TCP}, "", nil)
		defer func() {
			if result == nil && shelf.reads.Load() != 1 {
				result = errors.New("unexpected number of shelf requests")
			}
		}()
	} else {
		work, err = add(o.purposeWorkApp(), nil)
	}
	if err != nil {
		return errors.New("cannot create office app")
	}

	addr := o.usb.String()
	hosts := []string{addr}
	cert, err := tlscert.Ensure(dir, hosts, time.Now())
	if err != nil {
		return errors.New("cannot prepare isolated HTTPS")
	}
	srv, err := console.New(console.Config{Store: st, Hosts: hosts, TLS: true, Logf: func(string, ...any) {}})
	if err != nil {
		return errors.New("cannot initialize console")
	}
	defer srv.Close()
	handler := srv.Handler()
	admin, err := labAdmin(addr, handler)
	if err != nil {
		return err
	}
	token := o.purposeToken(cert.Pin.String())
	if _, err = st.CreateClaim(d.ID, store.ClaimLink, store.HashClaimToken(token), "127.0.0.1"); err != nil {
		return errors.New("cannot issue isolated invitation")
	}
	streamClosed := make(chan struct{}, 1)
	windowClosed := make(chan struct{}, 1)
	serve := func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != addr || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		get, post := r.Method == "GET", r.Method == "POST"
		switch r.URL.Path {
		case claimuri.ClaimPath + token:
			if get || post && r.Header.Get("Accept") == "application/json" {
				handler.ServeHTTP(w, r)
				return
			}
		case devicecatalog.PurposePath:
			if get || post {
				handler.ServeHTTP(w, r)
				return
			}
		case devicecatalog.Path:
			if get {
				handler.ServeHTTP(w, r)
				return
			}
		case devicecatalog.WindowPath:
			if get && o.window {
				handler.ServeHTTP(w, r)
				select {
				case windowClosed <- struct{}{}:
				default:
				}
				return
			}
		case devicecatalog.StreamPath:
			if get {
				handler.ServeHTTP(w, r)
				select {
				case streamClosed <- struct{}{}:
				default:
				}
				return
			}
		}
		http.NotFound(w, r)
	}
	server := http.Server{Handler: http.HandlerFunc(serve), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 20 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	defer server.Close()
	go server.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert.Cert}, MinVersion: tls.VersionTLS12}))
	if err = control.send("console", cert.Pin[:]); err != nil {
		return err
	}
	hasOnly := func(id string) bool {
		grants := st.Grants()
		return len(grants) == 1 && grants[0].DeviceID == d.ID && grants[0].ServiceID == id
	}
	pending := func() (string, error) {
		state, e := st.Device(d.ID)
		if e != nil || state.Status != store.StatusActive || state.Purpose != devicecatalog.PurposeHome ||
			state.PurposeRequest.ID == "" || state.PurposeRequest.Target != devicecatalog.PurposeOffice || !hasOnly(home.ID) {
			return "", errors.New("pending request changed access")
		}
		return state.PurposeRequest.ID, nil
	}
	path := "/api/devices/" + d.ID + "/purpose-decision"
	if control.expect("pending", nil) != nil {
		return errUSB
	}
	first, err := pending()
	if err != nil {
		return err
	}
	if admin("POST", path, map[string]string{"decision": "reject", "request_id": first}) != 204 || !hasOnly(home.ID) {
		return errors.New("rejection changed access")
	}
	note("rejected; home grant unchanged")
	if control.send("rejected", nil) != nil || control.expect("away", nil) != nil {
		return errUSB
	}
	select {
	case <-streamClosed:
	case <-time.After(8 * time.Second):
		return errors.New("mobile stream did not close")
	}
	second, err := pending()
	if err != nil || second == first {
		return errors.New("missing new pending request")
	}
	decision := map[string]any{"decision": "approve", "request_id": second, "service_ids": []string{work.ID}, "service_keys": []string{work.ApprovalKey()}}
	if admin("POST", path, decision) != 204 || !hasOnly(work.ID) {
		return errors.New("approval did not replace grants")
	}
	grant := store.Grant{DeviceID: d.ID, ServiceID: work.ID}
	var generation uint64
	if o.window {
		view := st.EngineView()
		generation = view.GrantGenerations[grant]
		view.Wipe()
		if generation == 0 {
			return errors.New("expected window grant generation")
		}
	}
	note("approved offline; only office grant exists")
	if control.send("approved", nil) != nil || control.expect("rejoined", nil) != nil {
		return errUSB
	}
	removeGrant := func() error {
		if admin("DELETE", "/api/grants/"+d.ID+"/"+work.ID, nil) != 204 || len(st.Grants()) != 0 {
			return errors.New("grant removal failed")
		}
		return nil
	}
	if o.window {
		if control.expect("searched", nil) != nil {
			return errUSB
		}
	}
	if err := removeGrant(); err != nil {
		return err
	}
	if o.window {
		select {
		case <-windowClosed:
		case <-time.After(12 * time.Second):
			return errors.New("window still open after withdrawal")
		}
		if _, ok := st.WatchAppGrant(d.ID, work.ID, generation); ok {
			return errors.New("old grant reused")
		}
		note("production window closed after revocation; previous grant rejected")
	}
	if control.expect("empty", nil) != nil {
		return errUSB
	}
	if admin("POST", "/api/devices/"+d.ID+"/revoke", nil) != 200 {
		return errors.New("device revocation failed")
	}
	if control.send("revoked", nil) != nil || control.expect("denied", nil) != nil {
		return errUSB
	}
	note("mobile observed grant removal and device revocation")
	return nil
}
