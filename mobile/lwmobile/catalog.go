package lwmobile

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"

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
	return fetchServices(context.Background(), profileJSON, psk, nil)
}

// A ServiceFeed belongs to one visible app list. No VPN, mesh policy or
// endpoint advertisement is involved. Close also discards an unused token.
type ServiceFeed struct {
	once    sync.Once
	initial string
	watch   func(context.Context, ServiceListener)
	cancel  context.CancelFunc
	token   [32]byte
}

type ServiceListener interface {
	OnCatalog(snapshot, code string)
}

func OpenServiceFeed(profileJSON string, psk []byte) (*ServiceFeed, error) {
	f := new(ServiceFeed)
	initial, err := fetchServices(context.Background(), profileJSON, psk, f)
	if err != nil {
		return nil, err
	}
	f.initial = initial
	return f, nil
}

func (f *ServiceFeed) Initial() string { return f.initial }

func (f *ServiceFeed) Start(listener ServiceListener) {
	f.once.Do(func() {
		defer clear(f.token[:])
		if listener == nil || f.watch == nil {
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		f.cancel = cancel
		f.watch(ctx, listener)
	})
}

func (f *ServiceFeed) Close() {
	f.once.Do(func() { clear(f.token[:]) })
	if f.cancel != nil {
		f.cancel()
	}
}

func catalogProfile(profileJSON string, psk []byte, key *keys.PresharedKey) (*profile, error) {
	defer clear(psk)
	p, err := parseProfile(profileJSON)
	if err != nil {
		return nil, err
	}
	if p.CatalogVersion != devicecatalog.Version {
		return nil, newErr(CodeCatalogUnsupported, "service catalog is not available for this connection")
	}
	if len(psk) != keys.Len {
		return nil, newErr(CodePSK, "service catalog needs the sealed device key")
	}
	copy(key[:], psk)
	if key.IsZero() {
		return nil, newErr(CodePSK, "service catalog needs the sealed device key")
	}
	return p, nil
}

func catalogError(err error) error {
	code := CodeCatalogUnavailable
	switch {
	case errors.Is(err, devicecatalog.ErrUnsupported):
		code = CodeCatalogUnsupported
	case errors.Is(err, devicecatalog.ErrDeviceUnauthorized):
		code = CodeDeviceDenied
	case errors.Is(err, devicecatalog.ErrAuth):
		code = CodeCatalogAuth
	case errors.Is(err, devicecatalog.ErrThrottled):
		code = CodeCatalogThrottled
	case errors.Is(err, devicecatalog.ErrReply):
		code = CodeCatalogReply
	case errors.Is(err, tlspin.ErrMismatch):
		code = CodePinMismatch
	}
	return newErr(code, "service catalog request did not complete")
}

// ConnectionPurpose reads the server's decision, requests a new purpose, or
// withdraws one specific pending request. It never changes the local profile
// or starts a VPN. Empty target and cancelID always mean a read-only refresh.
func ConnectionPurpose(profileJSON string, psk []byte, target, cancelID string) (string, error) {
	var key keys.PresharedKey
	defer key.Zero()
	p, err := catalogProfile(profileJSON, psk, &key)
	if err != nil {
		return "", err
	}
	src, err := devicecatalog.NewPurposeSource(p.ConsoleOrigin, p.APIPrefix, p.DeviceID, p.ConsoleSPKISHA256, p.ServerPublicKey, key)
	if err != nil {
		return "", catalogError(err)
	}
	defer src.Clear()
	ctx, cancel := context.WithTimeout(context.Background(), devicecatalog.Timeout)
	defer cancel()
	var state devicecatalog.PurposeState
	if target == "" && cancelID == "" {
		state, err = devicecatalog.FetchPurpose(ctx, src)
	} else {
		state, err = devicecatalog.ChangePurpose(ctx, src, target, cancelID)
	}
	if err != nil {
		return "", catalogError(err)
	}
	b, err := json.Marshal(state)
	if err != nil {
		return "", newErr(CodeCatalogReply, "connection purpose could not be read")
	}
	return string(b), nil
}

func fetchServices(ctx context.Context, profileJSON string, psk []byte, feed *ServiceFeed) (string, error) {
	var key keys.PresharedKey
	defer key.Zero()
	p, err := catalogProfile(profileJSON, psk, &key)
	if err != nil {
		return "", err
	}
	pin, _ := tlspin.Parse(p.ConsoleSPKISHA256) // validated with the profile
	// On a shared origin, the root path can belong to another application.
	// Honor the advertised mount before sending the device credential.
	r, prefix, err := devicecatalog.FetchWithBrowsers(ctx, p.ConsoleOrigin, p.APIPrefix, pin, p.DeviceID, p.ServerPublicKey, key)
	if err != nil {
		return "", catalogError(err)
	}
	initial, err := publicServices(p, r)
	if err != nil || feed == nil {
		return initial, err
	}
	feed.token, err = devicecatalog.DeriveToken(key, p.ServerPublicKey, p.DeviceID)
	if err != nil {
		return "", newErr(CodeCatalogAuth, "missing device authorization")
	}
	feed.watch = func(ctx context.Context, listener ServiceListener) {
		retry, release := appNetwork.subscribe()
		stream := devicecatalog.PeerStream{Browsers: true, Origin: p.ConsoleOrigin, APIPrefix: prefix, DeviceID: p.DeviceID, Pin: pin, Retry: retry}
		refusal := CodeCatalogAuth
		stream.OnDisconnect = func(err error) {
			if errors.Is(err, devicecatalog.ErrDeviceUnauthorized) {
				refusal = CodeDeviceDenied
			}
			// Watch delivers revocation through the empty catalog below.
			// Never turn a terminal failure or a server cooldown into a
			// network-change refresh that bypasses the subscription's wait.
			if ctx.Err() != nil || errors.Is(err, devicecatalog.ErrAuth) {
				return
			}
			switch code := codeOf(catalogError(err)); code {
			case CodeCatalogThrottled, CodePinMismatch, CodeCatalogReply:
				listener.OnCatalog("", code)
			default:
				listener.OnCatalog("", "offline")
			}
		}
		stream.OnCatalog = func(reply devicecatalog.Reply) {
			if ctx.Err() != nil {
				return
			}
			if reply.Format == "" {
				listener.OnCatalog("", refusal)
				return
			}
			snapshot, err := publicServices(p, reply)
			listener.OnCatalog(snapshot, codeOf(err))
		}
		go func(token [32]byte) {
			defer release()
			stream.Watch(ctx, token, nil)
		}(feed.token)
	}
	return initial, nil
}

func publicServices(p *profile, r devicecatalog.Reply) (string, error) {
	for _, service := range r.Services {
		ip, _ := netip.ParseAddr(service.VirtualIP)
		if _, ok := p.inAllowed(ip); !ok {
			return "", newErr(CodeCatalogReply, "service catalog contains an unreachable virtual service")
		}
	}
	// The app list is not the mesh control plane. In particular, older
	// consoles can return peers and physical endpoints to every device.
	b, err := json.Marshal(devicecatalog.Reply{
		Format: r.Format, Services: r.Services, ConnectPath: r.ConnectPath, Revision: r.Revision, Purpose: r.Purpose,
	})
	if err != nil {
		return "", newErr(CodeCatalogReply, "service catalog response could not be read")
	}
	return string(b), nil
}
