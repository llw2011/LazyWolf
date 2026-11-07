package lwmobile

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

// FetchServices reads the current device's authorized virtual services over
// pinned HTTPS. It never changes the tunnel or claims a device. Run on a
// separate catalog worker, not the serial VPN lifecycle queue. The operation
// is bounded to ten seconds; the caller's PSK array is wiped on every path.
// An old profile without catalog metadata returns catalog_unsupported offline.
func FetchServices(profileJSON string, psk []byte) (string, error) {
	return fetchServices(context.Background(), profileJSON, psk)
}

func fetchServices(ctx context.Context, profileJSON string, psk []byte) (string, error) {
	defer clear(psk)
	p, err := parseProfile(profileJSON)
	if err != nil {
		return "", err
	}
	if p.CatalogVersion != devicecatalog.Version {
		return "", newErr(CodeCatalogUnsupported, "service catalog is not available for this connection")
	}
	if len(psk) != keys.Len {
		return "", newErr(CodePSK, "service catalog needs the sealed device key")
	}
	var key keys.PresharedKey
	copy(key[:], psk)
	defer key.Zero()
	if key.IsZero() {
		return "", newErr(CodePSK, "service catalog needs the sealed device key")
	}
	pin, _ := tlspin.Parse(p.ConsoleSPKISHA256) // validated with the profile
	r, err := devicecatalog.Fetch(ctx, p.ConsoleOrigin, pin, p.DeviceID, p.ServerPublicKey, key)
	if err != nil {
		code := CodeCatalogUnavailable
		switch {
		case errors.Is(err, devicecatalog.ErrUnsupported):
			code = CodeCatalogUnsupported
		case errors.Is(err, devicecatalog.ErrAuth):
			code = CodeCatalogAuth
		case errors.Is(err, devicecatalog.ErrThrottled):
			code = CodeCatalogThrottled
		case errors.Is(err, devicecatalog.ErrReply):
			code = CodeCatalogReply
		case errors.Is(err, tlspin.ErrMismatch):
			code = CodePinMismatch
		}
		return "", newErr(code, "service catalog request did not complete")
	}
	for _, service := range r.Services {
		ip, _ := netip.ParseAddr(service.VirtualIP)
		if _, ok := p.inAllowed(ip); !ok {
			return "", newErr(CodeCatalogReply, "service catalog contains an unreachable virtual service")
		}
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", newErr(CodeCatalogReply, "service catalog response could not be read")
	}
	return string(b), nil
}
