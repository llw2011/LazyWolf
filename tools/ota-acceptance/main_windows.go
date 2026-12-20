//go:build windows

// ota-acceptance is a disposable phone update origin. No tunnel engine,
// external destinations, service grants or network administration endpoint.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/ota"
	"lazywolf/internal/store"
)

const defaultPort = 17861
const downloadPath = "/api/device/updates/" + ota.Android

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		// Never print errors that might contain a URL, secret or response body.
		println("ota_fixture_failed")
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer) (result error) {
	fs := flag.NewFlagSet("ota-acceptance", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	port := fs.Int("port", defaultPort, "loopback TCP port, 0 for automatic")
	ttl := fs.Duration("ttl", 30*time.Minute, "fixture lifetime")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *port < 0 || *port > 65535 || *ttl < time.Minute || *ttl > time.Hour {
		return os.ErrInvalid
	}
	repo, err := os.Getwd()
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(repo, "tools", "ota-acceptance", "main_windows.go")); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *ttl)
	defer cancel()
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(*port))
	if err != nil {
		return err
	}
	defer ln.Close()
	f, err := newFixture(repo, ln.Addr().String())
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	defer func() {
		if err := f.close(); err != nil {
			_ = enc.Encode(map[string]string{"event": "cleanup_failed"})
			result = err
		} else {
			_ = enc.Encode(map[string]string{"event": "cleaned"})
		}
	}()
	server := &http.Server{
		Handler: f, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: time.Minute, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog:    log.New(io.Discard, "", 0),
	}
	listener := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{f.cert.Cert}, MinVersion: tls.VersionTLS12})
	ended := make(chan error, 1)
	go func() { ended <- server.Serve(listener) }()
	defer func() {
		cancel()
		wait, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if server.Shutdown(wait) != nil {
			_ = server.Close()
		}
	}()
	commands := make(chan string)
	go func() {
		defer close(commands)
		s := bufio.NewScanner(in)
		s.Buffer(make([]byte, 128), 128)
		for s.Scan() {
			select {
			case commands <- strings.TrimSpace(s.Text()):
			case <-ctx.Done():
				return
			}
		}
	}()
	deadline, _ := ctx.Deadline()
	if err := enc.Encode(map[string]any{"event": "ready", "root": f.root, "address": f.addr, "display": f.display(), "expires": deadline.UTC()}); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-ended:
			return err
		case cmd, ok := <-commands:
			if !ok || cmd == "stop" {
				return nil
			}
			event := "refused"
			switch cmd {
			case "status":
				event = "status"
			case "invite":
				if f.invite() == nil {
					event = "invite_ready"
				}
			case "publish":
				if f.publish() == nil {
					event = "published"
				}
			}
			d, _ := f.st.Device(f.id)
			if err := enc.Encode(map[string]any{"event": event, "claimed": d.Status == store.StatusActive,
				"version": f.live.Version, "code": f.live.Code, "size": f.live.Size,
				"checks": f.checks.Load(), "downloads": f.downloads.Load(), "bytes": f.written.Load()}); err != nil {
				return err
			}
		}
	}
}

func (f *fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.Host != f.addr || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasPrefix(r.URL.Path, claimuri.ClaimPath) && (r.Method == "GET" || r.Method == "POST" && r.Header.Get("Accept") == "application/json"):
		f.console.Handler().ServeHTTP(w, r)
		if r.Method == "POST" {
			if d, err := f.st.Device(f.id); err == nil && d.Status == store.StatusActive {
				f.removeInvite()
			}
		}
	case r.Method == "GET" && (r.URL.Path == downloadPath || strings.HasPrefix(r.URL.Path, downloadPath+"/")):
		// All credentials and digest checks remain in the production handler.
		writer := &pacedWriter{ResponseWriter: w, ctx: r.Context(), written: &f.written}
		f.console.Handler().ServeHTTP(writer, r)
		if writer.status == http.StatusOK {
			if writer.size > 0 {
				if writer.sent == writer.size {
					f.downloads.Add(1)
				}
			} else {
				f.checks.Add(1)
			}
		}
	default:
		http.NotFound(w, r)
	}
}

// Delay the actual body writes only. The app measures bytes read over TLS.
type pacedWriter struct {
	http.ResponseWriter
	ctx        context.Context
	start      time.Time
	sent, size int64
	status     int
	written    *atomic.Int64
}

func (w *pacedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *pacedWriter) WriteHeader(status int) {
	w.status = status
	if status == http.StatusOK && w.Header().Get("Content-Type") == "application/octet-stream" {
		w.size, _ = strconv.ParseInt(w.Header().Get("Content-Length"), 10, 64)
		w.start = time.Now()
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *pacedWriter) Write(p []byte) (int, error) {
	if w.size == 0 {
		return w.ResponseWriter.Write(p)
	}
	if w.size < 0 || w.size > ota.MaxPayload || w.sent+int64(len(p)) > w.size {
		return 0, errors.New("invalid download length")
	}
	due := w.start.Add(time.Duration(w.sent+int64(len(p))) * time.Second / (1 << 20))
	if delay := time.Until(due); delay > 0 {
		t := time.NewTimer(delay)
		defer t.Stop()
		select {
		case <-w.ctx.Done():
			return 0, w.ctx.Err()
		case <-t.C:
		}
	}
	n, err := w.ResponseWriter.Write(p)
	w.sent += int64(n)
	w.written.Add(int64(n))
	return n, err
}
