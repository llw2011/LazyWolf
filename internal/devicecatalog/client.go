package devicecatalog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

const Timeout = 10 * time.Second

// Fetch performs one bounded read. No retries, proxy, redirects, cookies or
// unpinned connections are used. Neither raw HTTP errors nor bodies escape.
func Fetch(ctx context.Context, origin string, pin tlspin.Pin, deviceID string, server keys.PublicKey, psk keys.PresharedKey) (Reply, error) {
	defer psk.Zero()
	if ValidateOrigin(origin) != nil || pin.IsZero() {
		return Reply{}, ErrUnsupported
	}
	token, err := DeriveToken(psk, server, deviceID)
	if err != nil {
		return Reply{}, err
	}
	defer clear(token[:])
	hc, err := tlspin.HTTPClient(pin, tlspin.HTTPOptions{Timeout: Timeout, MaxHeaderBytes: 16 << 10})
	if err != nil {
		return Reply{}, ErrUnavailable
	}
	defer hc.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+Path, nil)
	if err != nil {
		return Reply{}, ErrUnsupported
	}
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
	req.Header.Set(DeviceHeader, deviceID)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lazywolf-device-catalog/1")
	resp, err := hc.Do(req)
	req.Header.Del("Authorization")
	if err != nil {
		if errors.Is(err, tlspin.ErrMismatch) {
			return Reply{}, tlspin.ErrMismatch
		}
		return Reply{}, ErrUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return Reply{}, ErrAuth
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return Reply{}, ErrUnsupported
	case http.StatusTooManyRequests:
		return Reply{}, ErrThrottled
	default:
		return Reply{}, ErrUnavailable
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" {
		return Reply{}, ErrReply
	}
	if resp.ContentLength > MaxReplySize {
		return Reply{}, ErrReply
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxReplySize+1))
	defer clear(b)
	if err != nil || len(b) > MaxReplySize || !json.Valid(b) {
		return Reply{}, ErrReply
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var reply Reply
	if dec.Decode(&reply) != nil || dec.Decode(new(any)) != io.EOF || reply.Validate() != nil {
		return Reply{}, ErrReply
	}
	return reply, nil
}
