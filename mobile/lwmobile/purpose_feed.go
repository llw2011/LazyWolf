package lwmobile

import (
	"context"
	"encoding/json"
	"sync"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
)

// A PurposeFeed belongs to the connected session and pushes the latest
// purpose decision over the authenticated device WebSocket. It never
// replays a submission and keeps no PSK: only the derived purpose token.
type PurposeFeed struct {
	once      sync.Once
	clearOnce sync.Once
	initial   string
	watch     func(context.Context, PurposeListener)
	cancel    context.CancelFunc
	token     [32]byte
}

type PurposeListener interface {
	OnPurpose(stateJSON, code string)
}

// OpenPurposeFeed reads the current purpose once and prepares a live
// subscription. The caller's PSK array is wiped on every path.
func OpenPurposeFeed(profileJSON string, psk []byte) (*PurposeFeed, error) {
	var key keys.PresharedKey
	defer key.Zero()
	p, err := parseProfile(profileJSON)
	if err != nil {
		clear(psk)
		return nil, err
	}
	if p.CatalogVersion != devicecatalog.Version {
		clear(psk)
		return nil, newErr(CodeCatalogUnsupported, "connection purpose is not available for this connection")
	}
	if len(psk) != keys.Len {
		clear(psk)
		return nil, newErr(CodePSK, "connection purpose needs the sealed device key")
	}
	copy(key[:], psk)
	clear(psk)
	if key.IsZero() {
		return nil, newErr(CodePSK, "connection purpose needs the sealed device key")
	}
	token, err := devicecatalog.DerivePurposeToken(key, p.ServerPublicKey, p.DeviceID)
	if err != nil {
		return nil, newErr(CodeCatalogAuth, "missing device authorization")
	}
	src, err := devicecatalog.NewPurposeSourceWithToken(p.ConsoleOrigin, p.APIPrefix, p.DeviceID, p.ConsoleSPKISHA256, token)
	if err != nil {
		clear(token[:])
		return nil, catalogError(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), devicecatalog.Timeout)
	defer cancel()
	state, err := devicecatalog.FetchPurpose(ctx, src)
	if err != nil {
		clear(token[:])
		return nil, catalogError(err)
	}
	initial, err := json.Marshal(state)
	if err != nil {
		clear(token[:])
		return nil, newErr(CodeCatalogReply, "connection purpose could not be read")
	}
	f := &PurposeFeed{initial: string(initial), token: token}
	f.watch = func(ctx context.Context, listener PurposeListener) {
		go func(token [32]byte) {
			defer clear(token[:])
			src, err := devicecatalog.NewPurposeSourceWithToken(p.ConsoleOrigin, p.APIPrefix, p.DeviceID, p.ConsoleSPKISHA256, token)
			if err != nil {
				if ctx.Err() == nil {
					listener.OnPurpose("", codeOf(catalogError(err)))
				}
				return
			}
			retry, release := appNetwork.subscribe()
			defer release()
			src.Retry = retry
			err = devicecatalog.WatchPurpose(ctx, src, func(state devicecatalog.PurposeState) {
				if ctx.Err() != nil {
					return
				}
				b, err := json.Marshal(state)
				if err != nil {
					listener.OnPurpose("", CodeCatalogReply)
					return
				}
				listener.OnPurpose(string(b), "")
			})
			if ctx.Err() == nil && err != nil {
				listener.OnPurpose("", codeOf(catalogError(err)))
			}
		}(f.token)
	}
	return f, nil
}

func (f *PurposeFeed) Initial() string { return f.initial }

func (f *PurposeFeed) Start(listener PurposeListener) {
	f.once.Do(func() {
		defer f.clearToken()
		if listener == nil || f.watch == nil {
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		f.cancel = cancel
		f.watch(ctx, listener)
	})
}

func (f *PurposeFeed) Close() {
	f.clearToken()
	if f.cancel != nil {
		f.cancel()
	}
}

func (f *PurposeFeed) clearToken() {
	f.clearOnce.Do(func() { clear(f.token[:]) })
}
