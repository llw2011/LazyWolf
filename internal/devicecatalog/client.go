package devicecatalog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"

	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

const Timeout = 10 * time.Second

// ErrDeviceUnauthorized is a refusal from the pinned device catalog itself.
// A generic gateway refusal also matches ErrAuth but not this error. A device
// may be missing, revoked or temporarily inconsistent, so keep its credentials.
var ErrDeviceUnauthorized = fmt.Errorf("%w (device_unauthorized)", ErrAuth)

// Fetch performs one bounded, pinned catalog read at the origin root Path.
// If that path returns HTTP 404, one compatibility request is made at the
// well-known public console prefix (PublicAPIPrefix+Path). There are no
// other retries, and no proxy, redirects, cookies or unpinned connections.
// Neither raw HTTP errors nor bodies escape.
func Fetch(ctx context.Context, origin string, pin tlspin.Pin, deviceID string, server keys.PublicKey, psk keys.PresharedKey) (Reply, error) {
	r, _, err := FetchWithPrefix(ctx, origin, "", pin, deviceID, server, psk)
	return r, err
}

// FetchWithPrefix is Fetch using a previously advertised or discovered
// API prefix. A known prefix is used alone. An empty prefix tries Path,
// then, only on HTTP 404, PublicAPIPrefix+Path. usedPrefix is "" or
// PublicAPIPrefix on success so the caller may persist it. The caller
// still owns psk and must zero it; FetchWithPrefix also zeros the
// received copy.
func FetchWithPrefix(ctx context.Context, origin, apiPrefix string, pin tlspin.Pin, deviceID string, server keys.PublicKey, psk keys.PresharedKey) (Reply, string, error) {
	defer psk.Zero()
	return fetchCatalog(ctx, origin, apiPrefix, pin, deviceID, server, psk, false)
}

// FetchWithBrowsers is for clients that can open dedicated window sessions.
func FetchWithBrowsers(ctx context.Context, origin, apiPrefix string, pin tlspin.Pin, deviceID string, server keys.PublicKey, psk keys.PresharedKey) (Reply, string, error) {
	defer psk.Zero()
	return fetchCatalog(ctx, origin, apiPrefix, pin, deviceID, server, psk, true)
}

func fetchCatalog(ctx context.Context, origin, apiPrefix string, pin tlspin.Pin, deviceID string, server keys.PublicKey, psk keys.PresharedKey, browser bool) (Reply, string, error) {
	defer psk.Zero()
	if ValidateOrigin(origin) != nil || pin.IsZero() {
		return Reply{}, "", ErrUnsupported
	}
	prefix, err := CanonicalAPIPrefix(apiPrefix)
	if err != nil {
		return Reply{}, "", ErrUnsupported
	}
	token, err := DeriveToken(psk, server, deviceID)
	if err != nil {
		return Reply{}, "", err
	}
	defer clear(token[:])
	hc, err := tlspin.HTTPClient(pin, tlspin.HTTPOptions{Timeout: Timeout, MaxHeaderBytes: 16 << 10})
	if err != nil {
		return Reply{}, "", ErrUnavailable
	}
	defer hc.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	paths := []string{CatalogPath(prefix)}
	if prefix == "" {
		paths = append(paths, CatalogPath(PublicAPIPrefix))
	}
	var last error
	for i, path := range paths {
		reply, status, err := fetchOnce(ctx, hc, origin, path, deviceID, token, browser)
		if err == nil {
			used := ""
			if path != Path {
				used = PublicAPIPrefix
			}
			return reply, used, nil
		}
		last = err
		// Only a root-path 404 may fall through to the well-known prefix.
		if prefix != "" || i > 0 || status != http.StatusNotFound {
			return Reply{}, "", err
		}
	}
	if last == nil {
		last = ErrUnavailable
	}
	return Reply{}, "", last
}

func fetchOnce(ctx context.Context, hc *http.Client, origin, path, deviceID string, token [32]byte, browser bool) (Reply, int, error) {
	defer clear(token[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
	if err != nil {
		return Reply{}, 0, ErrUnsupported
	}
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
	req.Header.Set(PurposeHeader, "1")
	if browser {
		declareWindows(req.Header)
	}
	req.Header.Set(DeviceHeader, deviceID)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lazywolf-device-catalog/1")
	resp, err := hc.Do(req)
	req.Header.Del("Authorization")
	if err != nil {
		if errors.Is(err, tlspin.ErrMismatch) {
			return Reply{}, 0, tlspin.ErrMismatch
		}
		return Reply{}, 0, ErrUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		if resp.StatusCode == http.StatusUnauthorized && catalogRefusal(resp) {
			return Reply{}, resp.StatusCode, ErrDeviceUnauthorized
		}
		return Reply{}, resp.StatusCode, ErrAuth
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return Reply{}, resp.StatusCode, ErrUnsupported
	case http.StatusTooManyRequests:
		return Reply{}, resp.StatusCode, ErrThrottled
	default:
		return Reply{}, resp.StatusCode, ErrUnavailable
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" {
		return Reply{}, resp.StatusCode, ErrReply
	}
	if resp.ContentLength > MaxReplySize {
		return Reply{}, resp.StatusCode, ErrReply
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxReplySize+1))
	defer clear(b)
	if err != nil || len(b) > MaxReplySize || !json.Valid(b) {
		return Reply{}, resp.StatusCode, ErrReply
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var reply Reply
	if dec.Decode(&reply) != nil || dec.Decode(new(any)) != io.EOF || reply.validateFor(browser) != nil {
		return Reply{}, resp.StatusCode, ErrReply
	}
	return reply, resp.StatusCode, nil
}

// Only accept the console's exact challenge and unambiguous JSON error.
// A proxy on the pinned origin may also issue its own 401 or login page.
func catalogRefusal(resp *http.Response) bool {
	const maxBody = 1024
	challenge := resp.Header.Values("WWW-Authenticate")
	if len(challenge) != 1 || challenge[0] != `Bearer realm="lazywolf-device-catalog"` || resp.ContentLength > maxBody {
		return false
	}
	ct := resp.Header.Values("Content-Type")
	if len(ct) != 1 {
		return false
	}
	if mt, _, err := mime.ParseMediaType(ct[0]); err != nil || mt != "application/json" {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	defer clear(b)
	if err != nil || len(b) > maxBody || !utf8.Valid(b) || !json.Valid(b) {
		return false
	}
	// Decoding directly to a struct accepts duplicate and case-folded keys.
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	var code, message bool
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false
		}
		value, err := dec.Token()
		text, ok := value.(string)
		if err != nil || !ok {
			return false
		}
		switch {
		case key == "error" && !code && text == "device_unauthorized":
			code = true
		case key == "message" && !message:
			message = true
		default:
			return false
		}
	}
	return code
}
