package browserhost

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"lazywolf/internal/homebrowser"
)

// One broker belongs to one explicitly granted site. The landing page goes
// through the existing, stricter HTML loader. All subsequent requests start
// with an empty header set, even if the page submitted credentials to Fetch.
const (
	maxAsset   = 2 << 20
	siteBudget = 16 << 20
)

type site struct {
	policy homebrowser.Policy
	target netip.AddrPort
	slots  chan struct{}
	mu     sync.Mutex
	left   int
}

func newSite(p homebrowser.Policy) (*site, error) {
	target, err := endpoint(p)
	if err != nil || !p.Dynamic() {
		return nil, homebrowser.ErrInvalidSession
	}
	return &site{policy: p, target: target, slots: make(chan struct{}, 4), left: siteBudget}, nil
}

// Load resources only from the final origin, never the old HTTP endpoint
// after an upgrade. Give the renderer just the path for relative references.
func dynamicPage(ctx context.Context, p homebrowser.Policy) ([]byte, *site, string, error) {
	if !p.Dynamic() {
		return nil, nil, "", homebrowser.ErrInvalidSession
	}
	b, final, err := windowPage(ctx, p)
	if err != nil {
		return nil, nil, "", err
	}
	if !p.Allows(final.String()) {
		// The only allowed origin change is from unpinned HTTP to HTTPS.
		if p.CertificateSHA256() != "" || final.Scheme != "https" {
			clear(b)
			return nil, nil, "", homebrowser.ErrInvalidSession
		}
		create := homebrowser.NewDynamicPolicy
		if p.Dashboard() {
			create = homebrowser.NewDashboardPolicy
		}
		p, err = create(final.Scheme + "://" + final.Host + "/")
		if err != nil {
			clear(b)
			return nil, nil, "", homebrowser.ErrInvalidSession
		}
	}
	origin, err := newSite(p)
	if err != nil {
		clear(b)
		return nil, nil, "", err
	}
	return b, origin, final.EscapedPath(), nil
}

func accepts(kind, media string) bool {
	switch kind {
	case "Script":
		return media == "text/javascript" || media == "application/javascript"
	case "Stylesheet":
		return media == "text/css"
	case "Image":
		return media == "image/png" || media == "image/jpeg" || media == "image/webp" || media == "image/gif"
	case "Font":
		return media == "font/woff" || media == "font/woff2"
	case "Fetch", "XHR":
		return media == "application/json" || media == "text/plain"
	}
	return false
}

// load receives a path and optional query from the isolated virtual origin.
// Never resolve a page-controlled URI reference against the real address.
func (s *site) load(ctx context.Context, path, kind string) (string, []byte, error) {
	if len(path) > 4096 || !strings.HasPrefix(path, "/") || strings.Contains(path, "#") {
		return "", nil, errPage
	}
	switch kind {
	case "Script", "Stylesheet", "Image", "Font", "Fetch", "XHR":
	default:
		return "", nil, errPage
	}
	raw := s.policy.StartURL() + path[1:]
	if !s.policy.Allows(raw) {
		return "", nil, errPage
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return "", nil, errPage
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil || req.URL.RequestURI() != path {
		return "", nil, errPage
	}
	// Reserve the body budget before reading. Failed or interrupted reads also
	// count. The single overflow byte distinguishes a full body from truncation.
	s.mu.Lock()
	limit := min(s.left, maxAsset)
	s.left -= limit
	s.mu.Unlock()
	if limit == 0 {
		return "", nil, errPage
	}
	used := 0
	defer func() {
		s.mu.Lock()
		s.left += limit - used
		s.mu.Unlock()
	}()
	res, err := requestSite(req, s.target, &s.policy)
	if err != nil {
		// A dashboard must not deliver an earlier chart after the origin
		// fails certificate verification. Never pass leaf details on.
		if s.policy.Dashboard() && errors.Is(err, ErrPageTLS) {
			return "", nil, errors.Join(homebrowser.ErrRevoked, ErrPageTLS)
		}
		return "", nil, errPage
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Uncompressed || res.ContentLength > int64(limit) ||
		len(res.Header.Values("Content-Encoding")) != 0 || len(res.Header.Values("Content-Disposition")) != 0 ||
		len(res.Header.Values("Content-Type")) != 1 {
		return "", nil, errPage
	}
	media, params, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || !accepts(kind, media) || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") {
		return "", nil, errPage
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	used = min(len(b), limit)
	text := kind != "Image" && kind != "Font"
	if err != nil || len(b) == 0 || len(b) > limit || ctx.Err() != nil || text && !utf8.Valid(b) {
		clear(b)
		return "", nil, errPage
	}
	if text {
		media += "; charset=utf-8"
	}
	return media, b, nil
}
