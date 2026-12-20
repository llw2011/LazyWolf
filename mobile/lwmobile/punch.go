package lwmobile

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
)

// Android's passive NOT_VPN callback supplies the physical addresses. PushNet
// returns a normalized, sorted, deduplicated copy; never enumerate interfaces
// via restricted netlink or advertise the tunnel's own address.
func (m *meshController) physicalSnapshot() ([]netip.Addr, uint64) {
	addrs, revision, _ := m.physical.Snapshot()
	addrs = slices.DeleteFunc(addrs, func(a netip.Addr) bool {
		return a == m.self || !a.IsGlobalUnicast()
	})
	return addrs, revision
}

// nil means no valid bind or no Android callback yet. A non-nil empty
// snapshot explicitly withdraws previously reported endpoints.
func (m *meshController) punchEndpoints(port uint16) []string {
	if port == 0 || m.physical == nil {
		return nil
	}
	local, revision := m.physicalSnapshot()
	if revision == 0 && len(local) == 0 {
		return nil
	}
	eps := make([]string, 0, min(len(local), devicecatalog.MaxPunchEndpoints))
	for _, addr := range local {
		ep := netip.AddrPortFrom(addr, port)
		if devicecatalog.Punchable(ep) {
			eps = append(eps, ep.String())
		}
		if len(eps) == devicecatalog.MaxPunchEndpoints {
			break
		}
	}
	return eps
}

// reportPunchEndpoints posts this device's local UDP candidates so co-located
// peers can hole-punch across routed LANs. No poll: callers invoke after the
// tunnel is up and on network changes.
func reportPunchEndpoints(ctx context.Context, stream devicecatalog.PeerStream, token [32]byte, eps []string) {
	defer clear(token[:])
	prefix, err := devicecatalog.CanonicalAPIPrefix(stream.APIPrefix)
	if eps == nil || ctx.Err() != nil || err != nil || token == [32]byte{} ||
		devicecatalog.ValidateOrigin(stream.Origin) != nil || !devicecatalog.ValidDeviceID(stream.DeviceID) {
		return
	}
	body, err := json.Marshal(map[string][]string{"endpoints": eps})
	if err != nil {
		return
	}
	hc, err := tlspin.HTTPClient(stream.Pin, tlspin.HTTPOptions{DialContext: stream.DialContext, Timeout: 8 * time.Second, MaxHeaderBytes: 16 << 10})
	if err != nil {
		return
	}
	defer hc.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stream.Origin+devicecatalog.PunchReportPath(prefix), bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
	req.Header.Set(devicecatalog.DeviceHeader, stream.DeviceID)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lazywolf-android-punch/1")
	resp, err := hc.Do(req)
	req.Header.Del("Authorization")
	if err != nil {
		if ctx.Err() == nil && stream.Logf != nil {
			stream.Logf("lazywolf: punch report failed")
		}
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		if stream.Logf != nil {
			stream.Logf("lazywolf: punch report: HTTP %d", resp.StatusCode)
		}
		return
	}
	if stream.Logf != nil {
		stream.Logf("lazywolf: punch report: advertised %d local endpoint(s)", len(eps))
	}
}
