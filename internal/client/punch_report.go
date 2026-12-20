package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

func (t *Tunnel) startPunchReport(p *Profile, s *Secrets) {
	if t == nil || p == nil || s == nil || !t.opt.Enhanced {
		return
	}
	if p.CatalogVersion != devicecatalog.Version || p.ConsoleOrigin == "" || p.DeviceID == "" {
		return
	}
	pin, err := tlspin.Parse(p.ConsoleSPKISHA256)
	if err != nil || pin.IsZero() {
		return
	}
	token, err := devicecatalog.DeriveToken(s.PresharedKey, p.ServerPublicKey, p.DeviceID)
	if err != nil {
		return
	}
	prefix, err := devicecatalog.CanonicalAPIPrefix(p.APIPrefix)
	if err != nil {
		clear(token[:])
		return
	}
	t.punchMu.Lock()
	if t.punchHasToken {
		clear(t.punchToken[:])
	}
	t.punchOrigin = p.ConsoleOrigin
	t.punchPath = devicecatalog.PunchReportPath(prefix)
	t.punchDeviceID = p.DeviceID
	t.punchPin = p.ConsoleSPKISHA256
	t.punchToken = token
	t.punchHasToken = true
	t.punchMu.Unlock()
	// The worker is ready. Do not hold up local forwards during a slow
	// catalog request or race an earlier network event with this report.
	select {
	case t.punchEvents <- struct{}{}:
	default:
	}
}

func (t *Tunnel) reportPunchEndpointsCached() {
	if t == nil || !t.opt.Enhanced {
		return
	}
	port := t.bind.BoundPort()
	if port == 0 {
		return
	}
	t.punchMu.Lock()
	if !t.punchHasToken {
		t.punchMu.Unlock()
		return
	}
	origin := t.punchOrigin
	path := t.punchPath
	deviceID := t.punchDeviceID
	pinRaw := t.punchPin
	var token [32]byte
	copy(token[:], t.punchToken[:])
	t.punchMu.Unlock()
	defer clear(token[:])

	pin, err := tlspin.Parse(pinRaw)
	if err != nil || pin.IsZero() {
		return
	}
	eps := devicecatalog.LocalPunchEndpoints(port)
	key := strings.Join(eps, ",")
	t.punchMu.Lock()
	if key == t.punchLast && time.Since(t.punchLastAt) < 30*time.Second {
		t.punchMu.Unlock()
		return
	}
	t.punchLast = key
	t.punchLastAt = time.Now()
	t.punchMu.Unlock()

	body, err := json.Marshal(map[string][]string{"endpoints": eps})
	if err != nil {
		return
	}
	hc, err := tlspin.HTTPClient(pin, tlspin.HTTPOptions{Timeout: 8 * time.Second, MaxHeaderBytes: 16 << 10})
	if err != nil {
		return
	}
	defer hc.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
	req.Header.Set(devicecatalog.DeviceHeader, deviceID)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lazywolf-punch-report/1")
	resp, err := hc.Do(req)
	req.Header.Del("Authorization")
	if err != nil {
		t.opt.logf("client: punch report: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		t.opt.logf("client: punch report: HTTP %d", resp.StatusCode)
		return
	}
	if len(eps) > 0 {
		t.opt.logf("client: punch report: advertised %d local endpoint(s)", len(eps))
	}
}
