package hostsetup

import (
	"context"
	"io"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/ota"
)

// The largest LWOTA01 header has a 12-byte prefix and 8192 JSON bytes.
const desktopHeaderLimit = 12 + 8192

// CheckOfficial only authenticates the Windows manifest. The caller decides
// whether it is newer than the current client and when to start a download.
func CheckOfficial(ctx context.Context) (ota.Signed, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	body, size, err := openOfficialDesktop(ctx, true)
	if err != nil {
		return ota.Signed{}, err
	}
	defer body.Close()
	return ota.CheckBundle(ctx, body, size)
}

// DownloadOfficial fetches the complete bundle and rechecks the exact
// manifest selected at check time before staging any payload bytes.
func DownloadOfficial(ctx context.Context, s ota.Signed, dir string, progress func(int64, int64)) (string, error) {
	if s.Manifest.Rollback || ota.Verify(s, ota.Windows) != nil {
		return "", ota.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	body, size, err := openOfficialDesktop(ctx, false)
	if err != nil {
		return "", err
	}
	defer body.Close()
	return ota.DownloadBundle(ctx, body, size, s, dir, progress)
}

func openOfficialDesktop(ctx context.Context, check bool) (io.ReadCloser, int64, error) {
	// Authorize the complete embedded setup URL *before* deriving a sibling
	// path. Generic builds contain no origin and must never contact one.
	if !CanDownload() {
		return nil, 0, ota.ErrUnavailable
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		DialContext:            dialer.DialContext,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return requestDesktopBundle(ctx, tr, officialURL, check)
}

// Direct RoundTrip never follows redirects. The fresh transport has neither
// a proxy nor access to any device credentials, cookies or client certs.
func requestDesktopBundle(ctx context.Context, tr http.RoundTripper, setup string, check bool) (io.ReadCloser, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, setup, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil ||
		req.URL.ForceQuery || req.URL.RawQuery != "" || req.URL.Fragment != "" || req.URL.RawPath != "" ||
		!strings.HasPrefix(req.URL.Path, "/lazywolf/") || path.Clean(req.URL.Path) != req.URL.Path || path.Base(req.URL.Path) != Filename {
		return nil, 0, ota.ErrInvalid
	}
	req.URL.Path = "/lazywolf/updates/v1/" + ota.Windows + ".lwupdate"
	req.Header.Set("User-Agent", "")
	req.Header.Set("Accept-Encoding", "identity")
	if check {
		req.Header.Set("Range", "bytes=0-"+strconv.Itoa(desktopHeaderLimit-1))
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, ota.ErrUnavailable
	}
	size, err := desktopBundleSize(res, check)
	if err != nil {
		res.Body.Close()
		return nil, 0, err
	}
	return res.Body, size, nil
}

func desktopBundleSize(res *http.Response, check bool) (int64, error) {
	switch res.StatusCode {
	case http.StatusNotFound, http.StatusNoContent:
		return 0, ota.ErrNoUpdate
	case http.StatusOK, http.StatusPartialContent:
	default:
		return 0, ota.ErrUnavailable
	}
	size := res.ContentLength
	ranges := res.Header.Values("Content-Range")
	if res.Uncompressed || len(res.Header.Values("Content-Encoding")) != 0 || size <= 12 || size > ota.MaxPayload+desktopHeaderLimit {
		return 0, ota.ErrInvalid
	}
	if res.StatusCode == http.StatusOK {
		// Some static hosts ignore Range. CheckBundle still reads only the
		// header and the caller closes this response without draining it.
		if len(ranges) != 0 {
			return 0, ota.ErrInvalid
		}
		return size, nil
	}
	if !check || len(ranges) != 1 || size > desktopHeaderLimit {
		return 0, ota.ErrInvalid
	}
	raw, ok := strings.CutPrefix(ranges[0], "bytes 0-"+strconv.FormatInt(size-1, 10)+"/")
	total, err := strconv.ParseInt(raw, 10, 64)
	if !ok || err != nil || strconv.FormatInt(total, 10) != raw || total < size || total > ota.MaxPayload+desktopHeaderLimit {
		return 0, ota.ErrInvalid
	}
	return total, nil
}
