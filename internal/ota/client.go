package ota

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

var (
	ErrNoUpdate    = errors.New("ota: no release")
	ErrUnavailable = errors.New("ota: update unavailable")
	ErrAuth        = errors.New("ota: authorization refused")
)

// Source is short-lived. It never contains the private key or the PSK.
type Source struct {
	origin, prefix, id string
	pin                tlspin.Pin
	token              [32]byte
}

func (s *Source) Clear() { clear(s.token[:]) }

func NewSource(origin, prefix, id, spki string, server keys.PublicKey, psk keys.PresharedKey) (Source, error) {
	defer psk.Zero()
	pin, err := tlspin.Parse(spki)
	if err != nil || pin.IsZero() || devicecatalog.ValidateOrigin(origin) != nil {
		return Source{}, ErrInvalid
	}
	prefix, err = devicecatalog.CanonicalAPIPrefix(prefix)
	if err != nil {
		return Source{}, ErrInvalid
	}
	token, err := devicecatalog.DeriveToken(psk, server, id)
	if err != nil {
		return Source{}, ErrInvalid
	}
	defer clear(token[:])
	return Source{origin, prefix, id, pin, token}, nil
}

func (s *Source) get(ctx context.Context, path string, fn func(*http.Response) error) error {
	if s.token == [32]byte{} {
		return ErrAuth
	}
	hc, err := tlspin.HTTPClient(s.pin, tlspin.HTTPOptions{MaxHeaderBytes: 16 << 10})
	if err != nil {
		return ErrUnavailable
	}
	defer hc.CloseIdleConnections()
	prefixes := []string{s.prefix}
	if s.prefix == "" {
		prefixes = append(prefixes, devicecatalog.PublicAPIPrefix)
	}
	for i, prefix := range prefixes {
		req, err := http.NewRequestWithContext(ctx, "GET", s.origin+prefix+"/api/device/updates/"+path, nil)
		if err != nil {
			return ErrInvalid
		}
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(s.token[:]))
		req.Header.Set(devicecatalog.DeviceHeader, s.id)
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := hc.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrUnavailable
		}
		if resp.StatusCode == 404 && i+1 < len(prefixes) {
			resp.Body.Close()
			continue
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case 200:
			return fn(resp)
		case 204:
			return ErrNoUpdate
		case 401, 403:
			return ErrAuth
		default:
			return ErrUnavailable
		}
	}
	return ErrUnavailable
}

func Check(ctx context.Context, src Source, product string) (Signed, error) {
	return check(ctx, src, product, ReleaseKey())
}

func check(ctx context.Context, src Source, product string, key ed25519.PublicKey) (Signed, error) {
	defer src.Clear()
	if product != Windows && product != Android {
		return Signed{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var result Signed
	err := src.get(ctx, product, func(resp *http.Response) error {
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxHeader+1))
		if err != nil {
			return ErrUnavailable
		}
		result, err = decode(b, product, key)
		return err
	})
	return result, err
}

// Download never exposes an incomplete or unauthenticated file. Callers own
// the returned staging file and must re-check it when crossing an identity boundary.
func Download(ctx context.Context, src Source, s Signed, dir string, progress func(int64, int64)) (string, error) {
	return download(ctx, src, s, dir, progress, ReleaseKey())
}
func download(ctx context.Context, src Source, s Signed, dir string, progress func(int64, int64), key ed25519.PublicKey) (string, error) {
	defer src.Clear()
	m := s.Manifest
	if s.verify(m.Product, key) != nil {
		return "", ErrInvalid
	}
	if !stagingDirOK(dir) {
		return "", ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	var ready string
	err := src.get(ctx, m.Product+"/"+m.SHA256, func(resp *http.Response) error {
		if resp.ContentLength != m.Size || resp.Header.Get("Content-Encoding") != "" {
			return ErrInvalid
		}
		var err error
		ready, err = stagePayload(ctx, resp.Body, m, dir, progress, false)
		return err
	})
	return ready, err
}

func stagingDirOK(dir string) bool {
	info, err := os.Lstat(dir)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// stagePayload receives an authenticated manifest and a reader positioned at
// its payload. HTTP frames the original device endpoint by Content-Length.
// A bundle reader must prove EOF independently of its reported total size.
func stagePayload(ctx context.Context, r io.Reader, m Manifest, dir string, progress func(int64, int64), requireEOF bool) (ready string, err error) {
	f, err := os.CreateTemp(dir, "lazywolf-*.part")
	if err != nil {
		return "", ErrUnavailable
	}
	defer func() {
		f.Close()
		if ready == "" {
			os.Remove(f.Name())
		}
	}()
	h := sha256.New()
	out := io.MultiWriter(f, h)
	buf := make([]byte, 128<<10)
	var done, last int64
	if progress != nil {
		progress(0, m.Size)
	}
	for done < m.Size {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := r.Read(buf[:min(int64(len(buf)), m.Size-done)])
		if n > 0 {
			if _, e := out.Write(buf[:n]); e != nil {
				return "", ErrUnavailable
			}
			done += int64(n)
			// Emit only changes in whole percentage. Reserve completion for verified data.
			if percent := done * 100 / m.Size; progress != nil && percent > last && done < m.Size {
				last = percent
				progress(done, m.Size)
			}
		}
		if err != nil && !(err == io.EOF && done == m.Size) {
			return "", ErrUnavailable
		}
	}
	if requireEOF {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if n, err := r.Read(buf[:1]); n != 0 {
			return "", ErrInvalid
		} else if err != io.EOF {
			return "", ErrUnavailable
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return "", ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if f.Sync() != nil || f.Close() != nil {
		return "", ErrUnavailable
	}
	if m.Product == Android {
		if err := os.Rename(f.Name(), f.Name()+".apk"); err != nil {
			return "", ErrUnavailable
		}
		ready = f.Name() + ".apk"
	} else {
		ready = f.Name()
	}
	if progress != nil {
		progress(done, m.Size)
	}
	return ready, nil
}
