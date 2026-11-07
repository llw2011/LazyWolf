package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// warningRuntime is optional: old or non-running engines still provide the
// regular status snapshot. Implementations cap and coalesce subscriptions.
type warningRuntime interface {
	SubscribeRateWarnings() (<-chan struct{}, func())
	RateWarnings() []RateWarning
}

const warningWriteTimeout = 5 * time.Second

func (s *Server) warningEvents(w http.ResponseWriter, r *http.Request) {
	// EventSource cannot send our custom mutation header, so enforce same
	// origin explicitly even on GET. Do not grant cross-origin streams.
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		writeErr(w, http.StatusForbidden, "forbidden", "same-origin only")
		return
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	self := normalizeHost(r.Host, r.TLS != nil)
	if origin := r.Header.Get("Origin"); origin != "" {
		if !sameOrigin(origin, scheme, self, r.TLS != nil) {
			writeErr(w, http.StatusForbidden, "forbidden", "same-origin only")
			return
		}
	} else if ref := r.Header.Get("Referer"); ref != "" && !sameOrigin(ref, scheme, self, r.TLS != nil) {
		writeErr(w, http.StatusForbidden, "forbidden", "same-origin only")
		return
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return
	}
	key, ok := tokenKey(c.Value)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return
	}
	done, deadline, ok := s.sess.watch(key)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "log in first")
		return
	}
	runtime, ok := s.cfg.Runtime.(warningRuntime)
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "event stream unavailable")
		return
	}
	select {
	case <-s.closing:
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "server stopping")
		return
	default:
	}
	updates, unsubscribe := runtime.SubscribeRateWarnings()
	if updates == nil {
		writeErr(w, http.StatusServiceUnavailable, "busy", "event stream capacity reached")
		return
	}
	defer unsubscribe()
	controller := http.NewResponseController(w)
	// The server has a 30-second default WriteTimeout. Replace it for this
	// long-lived stream and bound each individual write instead.
	if err := controller.SetWriteDeadline(time.Time{}); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "streaming unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("X-Accel-Buffering", "no")
	write := func(event string, data []byte) error {
		if err := controller.SetWriteDeadline(time.Now().Add(warningWriteTimeout)); err != nil {
			return err
		}
		defer controller.SetWriteDeadline(time.Time{})
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
			return err
		}
		return controller.Flush()
	}
	snapshot := func() error {
		warnings := runtime.RateWarnings()
		if warnings == nil {
			warnings = []RateWarning{}
		}
		encoded, err := json.Marshal(warnings)
		if err != nil {
			return err
		}
		return write("warnings", encoded)
	}
	// Subscribe before taking the initial snapshot: a concurrent warning is
	// either in this snapshot or in the coalesced notification (or both).
	if err := snapshot(); err != nil {
		return
	}
	delay := deadline.Sub(s.cfg.Now())
	if delay < 0 {
		delay = 0
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.closing:
			return
		case <-done:
			_ = write("session", []byte("expired"))
			return
		case <-timer.C:
			_, deadline, ok = s.sess.watch(key)
			if !ok {
				_ = write("session", []byte("expired"))
				return
			}
			delay = deadline.Sub(s.cfg.Now())
			if delay < 0 {
				delay = 0
			}
			timer.Reset(delay)
		case <-updates:
			if _, _, ok = s.sess.watch(key); !ok {
				_ = write("session", []byte("expired"))
				return
			}
			if err := snapshot(); err != nil {
				return
			}
		}
	}
}
