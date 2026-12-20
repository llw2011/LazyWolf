package lwmobile

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/ota"
)

// UpdateProgress counts authenticated package bytes, not estimated elapsed time.
type UpdateProgress interface{ OnProgress(received, total int64) }

type AppUpdater struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	src      ota.Source
	selected ota.Signed
	busy     bool
}

func NewAppUpdater(profileJSON string, psk []byte) (*AppUpdater, error) {
	defer clear(psk)
	p, err := parseProfile(profileJSON)
	if err != nil || p.CatalogVersion != devicecatalog.Version || len(psk) != keys.Len {
		return nil, newErr(CodeProfile, "unsupported update profile")
	}
	var k keys.PresharedKey
	copy(k[:], psk)
	defer k.Zero()
	src, err := ota.NewSource(p.ConsoleOrigin, p.APIPrefix, p.DeviceID, p.ConsoleSPKISHA256, p.ServerPublicKey, k)
	if err != nil {
		return nil, ota.ErrInvalid
	}
	defer src.Clear()
	ctx, cancel := context.WithCancel(context.Background())
	return &AppUpdater{ctx: ctx, cancel: cancel, src: src}, nil
}

func (u *AppUpdater) Check() (string, error) {
	u.mu.Lock()
	if u.busy || u.ctx.Err() != nil {
		u.mu.Unlock()
		return "", ota.ErrUnavailable
	}
	src := u.src
	u.selected = ota.Signed{}
	u.busy = true
	u.mu.Unlock()
	defer src.Clear()
	s, err := ota.Check(u.ctx, src, ota.Android)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.busy = false
	if u.ctx.Err() != nil {
		return "", ota.ErrUnavailable
	}
	if errors.Is(err, ota.ErrNoUpdate) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	u.selected = s
	b, err := json.Marshal(s.Manifest)
	return string(b), err
}

func (u *AppUpdater) Download(directory string, progress UpdateProgress) (string, error) {
	u.mu.Lock()
	if u.busy || u.ctx.Err() != nil || u.selected.Manifest.Product != ota.Android {
		u.mu.Unlock()
		return "", ota.ErrUnavailable
	}
	src, s := u.src, u.selected
	u.busy = true
	u.mu.Unlock()
	defer src.Clear()
	file, err := ota.Download(u.ctx, src, s, directory, func(n, total int64) {
		if progress != nil {
			progress.OnProgress(n, total)
		}
	})
	u.mu.Lock()
	defer u.mu.Unlock()
	u.busy = false
	if u.ctx.Err() != nil && file != "" {
		os.Remove(file)
		return "", ota.ErrUnavailable
	}
	return file, err
}

func (u *AppUpdater) Close() {
	u.cancel()
	u.mu.Lock()
	defer u.mu.Unlock()
	u.src.Clear()
	u.selected = ota.Signed{}
}
