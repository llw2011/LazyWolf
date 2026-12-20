package console

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"lazywolf/internal/devicecatalog"
)

// The purpose window belongs to the enrolled user, not the tunnel service.
// A watcher never acquires a catalog slot or an application policy lease.
func (s *Server) serveDevicePurposeStream(w http.ResponseWriter, r *http.Request, escaped bool) {
	if r.TLS == nil || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 ||
		len(r.Header.Values("Sec-Fetch-Site")) != 0 {
		writeErr(w, http.StatusForbidden, "device_only", "requires a secure device connection")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeErr(w, http.StatusMethodNotAllowed, "method", "device stream requires GET")
		return
	}
	if escaped || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		len(r.Header.Values(devicecatalog.AppPolicyHeader)) != 0 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "invalid purpose stream request")
		return
	}
	id, token, ok := s.authorizeDeviceCatalog(w, r)
	if !ok {
		return
	}
	defer clear(token[:])
	// authorizeDeviceCatalog only parses the headers and enforces rate limits.
	// A catalog credential cannot authenticate this stream.
	share := r.Header.Get(devicecatalog.PurposeHeader) == devicecatalog.ShareWatchHeaderValue
	snapshot := func() (any, error) {
		if share {
			return s.st.DeviceShares(id, token)
		}
		return s.st.DevicePurpose(id, token)
	}
	if _, err := snapshot(); err != nil {
		s.catalogLim.fail(clientIP(r), s.cfg.Now())
		s.unauthorizedDeviceCatalog(w, r)
		return
	}
	key, err := base64.StdEncoding.Strict().DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	if err != nil || len(key) != 16 || len(r.Header.Values("Sec-WebSocket-Key")) != 1 ||
		len(r.Header.Values("Sec-WebSocket-Extensions")) != 0 || len(r.Header.Values("Sec-WebSocket-Protocol")) != 0 {
		writeErr(w, http.StatusUpgradeRequired, "upgrade_required", "expected a device purpose stream")
		return
	}
	updates, unsubscribe := s.purposeLive.Subscribe()
	if updates == nil {
		writeErr(w, http.StatusServiceUnavailable, "busy", "purpose stream capacity reached")
		return
	}
	defer unsubscribe()
	ws, err := acceptWebSocket(w, r)
	if err != nil {
		if err == errWSNotUpgrade {
			writeErr(w, http.StatusUpgradeRequired, "upgrade_required", "expected a device purpose stream")
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "streaming unavailable")
		return
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		readPurposeControls(ws)
	}()
	s.streamOpened(id)
	defer func() {
		_ = ws.Close()
		<-closed
		s.streamClosed(id)
	}()

	// Subscribe before taking the initial snapshot, including on reconnect.
	// Only send this device's state, never a global revision or other activity.
	var last []byte
	send := func() error {
		state, err := snapshot()
		if err != nil {
			return err
		}
		// State changes are pushed from store commits; a pending request's
		// expiry is evaluated whenever the state is read, without a timer.
		body, err := json.Marshal(state)
		if err != nil || bytes.Equal(last, body) {
			return err
		}
		last = body
		return ws.WriteTextUntil(body, time.Now().Add(catalogStreamWriteTimeout))
	}
	if send() != nil {
		return
	}
	ping := time.NewTicker(catalogStreamPingInterval)
	defer ping.Stop()
	for {
		select {
		case <-s.closing:
			return
		case <-r.Context().Done():
			return
		case <-closed:
			return
		case <-ping.C:
			if ws.writeFrameDeadline(0x9, nil, time.Now().Add(catalogStreamWriteTimeout)) != nil {
				return
			}
			continue
		case <-updates:
		}
		if send() != nil {
			return
		}
	}
}

// Only a Pong extends the read deadline. Application messages (including
// writes) are not part of this one-way subscription.
func readPurposeControls(ws *wsConn) {
	deadline := func() error {
		return ws.SetReadDeadline(time.Now().Add(catalogStreamPingInterval + catalogStreamPongWait))
	}
	if deadline() != nil {
		return
	}
	for {
		op, payload, err := ws.ReadMessage()
		if err != nil || len(payload) > 125 {
			return
		}
		switch op {
		case 0x9:
			if ws.WritePongUntil(payload, time.Now().Add(catalogStreamWriteTimeout)) != nil {
				return
			}
		case 0xA:
			if deadline() != nil {
				return
			}
		default:
			return
		}
	}
}
