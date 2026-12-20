package browserhost

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"lazywolf/internal/homebrowser"
)

// CertificateError is returned to the administrator before sending a GET.
// Its string form must be safe to log. Only the review prompt needs details.
type CertificateError struct {
	Host        string `json:"host"`
	Port        uint16 `json:"port"`
	SHA256      string `json:"sha256"`
	ValidUntil  string `json:"valid_until"`
	Expired     bool   `json:"expired"`
	NotYetValid bool   `json:"not_yet_valid"`
	Changed     bool   `json:"changed"`
}

func (*CertificateError) Error() string { return ErrPageTLS.Error() }
func (*CertificateError) Unwrap() error { return ErrPageTLS }

func certificateReview(target netip.AddrPort, leaf *x509.Certificate, pin string) *CertificateError {
	sum := sha256.Sum256(leaf.Raw)
	digest := hex.EncodeToString(sum[:])
	now := time.Now()
	return &CertificateError{
		Host: target.Addr().String(), Port: target.Port(), SHA256: digest,
		ValidUntil: leaf.NotAfter.UTC().Format(time.DateOnly),
		Expired:    now.After(leaf.NotAfter), NotYetValid: now.Before(leaf.NotBefore),
		Changed: pin != "" && pin != digest,
	}
}

// The exception is bound to a specific HTTPS origin and the entire
// end-entity certificate. Even a replacement using the same key must be
// reviewed again. A certificate accepted while valid cannot silently expire.
func verifyLeaf(target netip.AddrPort, p homebrowser.Policy, state tls.ConnectionState) error {
	pin := p.CertificateSHA256()
	if pin == "" || len(state.PeerCertificates) == 0 {
		return ErrPageTLS
	}
	review := certificateReview(target, state.PeerCertificates[0], pin)
	if review.Changed || review.NotYetValid || review.Expired != p.AllowExpiredCertificate() {
		return review
	}
	return nil
}

// The landing page and every dynamic resource use the same dial and TLS
// policy. No shared transport, session cache, proxy, DNS or auto-redirects.
func requestSite(req *http.Request, target netip.AddrPort, p *homebrowser.Policy) (*http.Response, error) {
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "LazyWolf")
	tr := &http.Transport{
		DisableCompression: true, DisableKeepAlives: true,
		MaxResponseHeaderBytes: 32 << 10, TLSHandshakeTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != target.String() {
				return nil, errPage
			}
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", target.String())
		},
	}
	if p != nil && req.URL.Scheme == "https" {
		// Older LAN appliances sometimes have TLS 1.2 and AES-GCM but
		// no ECDHE. Restrict RSA key exchange to this isolated transport.
		// TLS 1.3 is unaffected. Never enable TLS 1.0/1.1, CBC or 3DES.
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			},
		}
	}
	if p != nil && p.CertificateSHA256() != "" {
		if req.URL.Scheme != "https" || !p.Allows(req.URL.String()) {
			return nil, ErrPageTLS
		}
		tr.TLSClientConfig.InsecureSkipVerify = true // replaced by exact leaf pin and validity checks below
		tr.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
			return verifyLeaf(target, *p, state)
		}
	}
	defer tr.CloseIdleConnections()
	res, err := tr.RoundTrip(req)
	if err == nil {
		return res, nil
	}
	var review *CertificateError
	if errors.As(err, &review) {
		return nil, review
	}
	var cert *tls.CertificateVerificationError
	if errors.As(err, &cert) {
		if p != nil && len(cert.UnverifiedCertificates) != 0 {
			return nil, certificateReview(target, cert.UnverifiedCertificates[0], "")
		}
		return nil, ErrPageTLS
	}
	if errors.Is(err, ErrPageTLS) {
		return nil, ErrPageTLS
	}
	return nil, ErrPageUnreachable
}
