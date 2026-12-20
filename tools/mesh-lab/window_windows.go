//go:build meshlab && windows

package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"lazywolf/internal/homebrowser/browserlab"
)

type shelfSite struct {
	*http.Server
	addr  *net.TCPAddr
	reads atomic.Int32
}

func (s *shelfSite) port() uint16 { return uint16(s.addr.Port) }

// Use the same single GET, rendering and authenticated window stack as a
// normal host. Only the synthetic input site and test controller live here.
func startShelf() (*shelfSite, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, errors.New("test shelf listener unavailable")
	}
	s := &shelfSite{Server: &http.Server{ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second}, addr: ln.Addr().(*net.TCPAddr)}
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.RequestURI != "/" || r.Host != s.addr.String() || s.reads.Add(1) != 1 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, browserlab.Page())
	})
	go s.Serve(ln)
	return s, nil
}
