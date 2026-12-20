package ota

import (
	"context"
	"crypto/ed25519"
	"io"
)

// CheckBundle reads only the signed header of a Windows .lwupdate. Size is
// the length of the complete bundle, even when r is a range response.
// Use Newer with the installed version before offering an update.
func CheckBundle(ctx context.Context, r io.Reader, size int64) (Signed, error) {
	return checkBundle(ctx, r, size, ReleaseKey())
}

func checkBundle(ctx context.Context, r io.Reader, size int64, key ed25519.PublicKey) (Signed, error) {
	if err := ctx.Err(); err != nil {
		return Signed{}, err
	}
	if r == nil || size <= 12 || size > MaxPayload+maxHeader+12 {
		return Signed{}, ErrInvalid
	}
	s, header, err := ReadHeaderWithKey(bundleStream{ctx, r}, Windows, key)
	if ctx.Err() != nil {
		return Signed{}, ctx.Err()
	}
	if err != nil || s.Manifest.Rollback || int64(len(header))+s.Manifest.Size != size {
		return Signed{}, ErrInvalid
	}
	return s, nil
}

// DownloadBundle requires a fresh, complete stream starting at the magic.
// Match the exact release selected at check time, even if the source now
// offers a different valid signature. Progress counts only payload bytes.
func DownloadBundle(ctx context.Context, r io.Reader, size int64, s Signed, dir string, progress func(int64, int64)) (string, error) {
	return downloadBundle(ctx, r, size, s, dir, progress, ReleaseKey())
}

func downloadBundle(ctx context.Context, r io.Reader, size int64, s Signed, dir string, progress func(int64, int64), key ed25519.PublicKey) (string, error) {
	got, err := checkBundle(ctx, r, size, key)
	if err != nil {
		return "", err
	}
	if got != s {
		return "", ErrInvalid
	}
	if !stagingDirOK(dir) {
		return "", ErrUnavailable
	}
	return stagePayload(ctx, bundleStream{ctx, r}, s.Manifest, dir, progress, true)
}

// The caller owns the underlying transport and its read deadline. Check
// cancellation between reads, including partial reads of the header.
type bundleStream struct {
	ctx context.Context
	r   io.Reader
}

func (b bundleStream) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := b.r.Read(p)
	if n == 0 && err == nil && len(p) != 0 {
		return 0, io.ErrNoProgress
	}
	return n, err
}
