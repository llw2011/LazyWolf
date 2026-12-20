//go:build windows

// desktop-update-lab serves one real, signed update in an isolated Windows VM.
// By default it serves only HTTPS. -active also offers one synthetic TCP
// service over a loopback-only userspace tunnel. Neither mode starts the
// desktop, accepts a claim, registers a service or reads production profiles.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/ota"
	"lazywolf/internal/paths"
	"lazywolf/internal/tlspin"
)

const (
	profileName = "ota-lab"
	updatePath  = "/api/device/updates/" + ota.Windows
	lifetime    = 5 * time.Minute
	recheckTime = 90 * time.Second
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), lifetime)
	defer cancel()
	dir, err := os.Getwd()
	active := len(os.Args) == 2 && os.Args[1] == "-active"
	if err != nil || (!active && len(os.Args) != 1) || runMode(ctx, dir, active) != nil {
		// Never forward a request, credential, local path or nested error.
		_, _ = io.WriteString(os.Stderr, "desktop_update_lab_failed\n")
		os.Exit(1)
	}
}

func run(ctx context.Context, dir string) error {
	return runMode(ctx, dir, false)
}

func runMode(ctx context.Context, dir string, active bool) error {
	file, err := openBundle(dir)
	if err != nil {
		return err
	}
	defer file.Close()
	signed, offset, err := ota.Inspect(file, ota.Windows)
	if err != nil || signed.Manifest.Rollback {
		return ota.ErrInvalid
	}

	data := filepath.Join(dir, "mock")
	if err := os.Mkdir(data, 0700); err != nil {
		return err // Never open, overwrite, or clean an existing profile.
	}
	if !fixedDir(data) || paths.Restrict(data) != nil {
		return os.ErrInvalid
	}
	events, err := os.OpenFile(filepath.Join(data, "events.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer events.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	cert, pin, err := labCert()
	if err != nil {
		return err
	}
	f := &fixture{
		host: ln.Addr().String(), release: signed, log: json.NewEncoder(events),
		payload: io.NewSectionReader(file, offset, signed.Manifest.Size), rechecked: make(chan struct{}),
	}
	if active {
		f.active = &activeLab{}
		defer f.active.close()
	}
	if err := f.createProfile(data, pin); err != nil {
		return err
	}
	server := &http.Server{
		Handler: f, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 3 * time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	server.SetKeepAlivesEnabled(false)
	if err := f.record("ready", 0); err != nil {
		return err
	}
	ended := make(chan error, 1)
	go func() {
		ended <- server.Serve(tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		}))
	}()
	select {
	case err = <-ended:
		return err
	case <-ctx.Done():
		_ = server.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.record("timeout", 0)
	case <-f.rechecked:
		// Opening the update page checks automatically. Keep serving the
		// same metadata if the user checks again from the page itself.
		select {
		case err = <-ended:
			return err
		case <-ctx.Done():
		case <-time.After(recheckTime):
		}
		wait, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if err := server.Shutdown(wait); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	}
}

func labCert() (tls.Certificate, tlspin.Pin, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, tlspin.Pin{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, tlspin.Pin{}, err
	}
	pin, err := tlspin.FromDER(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin, err
}

type fixture struct {
	host, id  string
	auth      [32]byte
	release   ota.Signed
	payload   io.ReaderAt
	rechecked chan struct{}
	log       *json.Encoder
	logMu     sync.Mutex
	active    *activeLab
	mu        sync.Mutex
	sent      bool
}

func (f *fixture) createProfile(data string, pin tlspin.Pin) error {
	dir, err := client.Dir(data, profileName)
	if err != nil || os.Mkdir(client.Root(data), 0700) != nil || os.Mkdir(dir, 0700) != nil || !fixedDir(dir) {
		return os.ErrInvalid
	}
	server, err := keys.NewPrivateKey()
	if err != nil {
		return err
	}
	defer server.Zero()
	pub, err := server.PublicKey()
	if err != nil {
		return err
	}
	s := client.Secrets{HasPSK: true}
	defer s.Zero()
	if s.PrivateKey, err = keys.NewPrivateKey(); err != nil {
		return err
	}
	if s.PresharedKey, err = keys.NewPresharedKey(); err != nil {
		return err
	}
	var id [8]byte
	_, _ = rand.Read(id[:])
	f.id = "dev_" + hex.EncodeToString(id[:])
	token, err := devicecatalog.DeriveToken(s.PresharedKey, pub, f.id)
	if err != nil {
		return err
	}
	defer clear(token[:])
	f.auth = sha256.Sum256([]byte("Bearer " + base64.RawURLEncoding.EncodeToString(token[:])))
	p := &client.Profile{
		Schema: client.SchemaVersion, Name: profileName, ServerPublicKey: pub, PresharedKey: true,
		Address: netip.MustParsePrefix("192.0.2.2/32"), MTU: client.DefaultMTU,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")},
		DeviceID:   f.id, CatalogVersion: devicecatalog.Version,
		ConsoleOrigin: "https://" + f.host, ConsoleSPKISHA256: pin.String(),
	}
	if f.active != nil {
		if err := f.startActive(p, &s, &server); err != nil {
			return err
		}
	}
	if err := client.SaveSecrets(dir, &s); err != nil {
		return err
	}
	return client.Save(data, p)
}

func (f *fixture) record(name string, sent int64) error {
	return f.writeEvent(map[string]any{
		"event": name, "version": f.release.Manifest.Version,
		"bytes": sent, "total": f.release.Manifest.Size,
	})
}

// The TCP proof must be able to report while the HTTP download is in progress.
func (f *fixture) writeEvent(event map[string]any) error {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	if f.active != nil {
		event["time"] = time.Now().UTC()
	}
	return f.log.Encode(event)
}

func (f *fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	if r.TLS == nil || r.Host != f.host || r.Method != http.MethodGet || r.ContentLength != 0 ||
		r.Header.Get(devicecatalog.DeviceHeader) != f.id || subtle.ConstantTimeCompare(auth[:], f.auth[:]) != 1 {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	if f.active != nil && r.RequestURI == devicecatalog.Path {
		w.Header().Set("Content-Type", "application/json")
		if json.NewEncoder(w).Encode(f.active.catalog) == nil {
			_ = f.record("catalog", 0)
		}
		return
	}
	switch r.RequestURI {
	case updatePath:
		body, err := json.Marshal(f.release)
		if err != nil {
			http.Error(w, "invalid release", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if n, err := w.Write(body); err != nil || n != len(body) || http.NewResponseController(w).Flush() != nil {
			return
		}
		if f.sent {
			_ = f.record("recheck", 0)
			select {
			case <-f.rechecked:
			default:
				close(f.rechecked)
			}
			return
		}
		_ = f.record("check", 0)
	case updatePath + "/" + f.release.Manifest.SHA256:
		if f.sent {
			http.NotFound(w, r)
			return
		}
		f.download(w, r)
	default:
		http.NotFound(w, r)
	}
}

// Pace bytes, never progress percentages. Only a complete transfer is final.
func (f *fixture) download(w http.ResponseWriter, r *http.Request) {
	size := f.release.Manifest.Size
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	reader := io.NewSectionReader(f.payload, 0, size)
	buf := make([]byte, 128<<10)
	var sent int64
	start := time.Now()
	for sent < size {
		part := min(int64(len(buf)), size-sent)
		if _, err := io.ReadFull(reader, buf[:part]); err != nil {
			return
		}
		due := start.Add(time.Duration(sent+part) * time.Second / (2 << 20))
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Until(due)):
		}
		n, err := w.Write(buf[:part])
		sent += int64(n)
		if err != nil || int64(n) != part {
			_ = f.record("interrupted", sent)
			return
		}
		if sent < size && sent%(1<<20) == 0 {
			_ = f.record("progress", sent)
		}
	}
	if http.NewResponseController(w).Flush() == nil {
		f.sent = true
		_ = f.record("download", sent)
	}
}
