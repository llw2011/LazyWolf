package tlspin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"
)

// ProbeTimeout bounds a Probe when the caller context has no deadline.
const ProbeTimeout = 5 * time.Second

// Probe dials address, completes a TLS handshake with ServerName, and
// returns the leaf certificate. The Web PKI is not used: the caller
// wants the presented key, which is later pinned. A short handshake
// timeout still applies if ctx has none.
func Probe(ctx context.Context, address, serverName string) (*x509.Certificate, error) {
	if serverName == "" {
		return nil, fmt.Errorf("tlspin: probe %s: no server name", address)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ProbeTimeout)
		defer cancel()
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{},
		Config: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, // pin is the check; we only need the leaf
			MinVersion:         tls.VersionTLS12,
		},
	}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("tlspin: probe %s: %w", address, err)
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("tlspin: probe %s: not a TLS connection", address)
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("tlspin: probe %s: no certificate", address)
	}
	return certs[0], nil
}
