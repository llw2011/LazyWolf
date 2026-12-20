// Package relaypair pairs a home service with a separately administered relay.
// It does not issue device or application permissions or change active routes.
package relaypair

import (
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/tlspin"
)

const invitePrefix = "lazywolf://relay/v1#"

var (
	ErrRejected    = errors.New("relay pairing rejected")
	ErrAddress     = errors.New("invalid relay address")
	ErrMismatch    = errors.New("relay address differs from pairing code")
	ErrIdentity    = errors.New("relay identity mismatch")
	ErrUnavailable = errors.New("relay unavailable")
	ErrUnconfirmed = errors.New("relay did not confirm pairing")
)

// Target is safe to retain after a successful exchange. It contains no credential.
type Target struct {
	Address string
	Pin     tlspin.Pin
}

// Address accepts an ordinary DNS name or IPv4 address. The protocol is
// dedicated TLS, not a URL to fetch, and never permits a path or userinfo.
func Address(input string) (string, error) {
	value := strings.TrimSpace(input)
	if value == "" || len(value) > 260 {
		return "", ErrAddress
	}
	if !strings.Contains(value, ":") {
		value += ":443"
	}
	host, port, err := net.SplitHostPort(value)
	n, portErr := strconv.Atoi(port)
	if err != nil || strings.ContainsAny(value, "[]") || claimuri.CheckHost(host) != nil ||
		portErr != nil || n < 1 || n > 65535 || port != strconv.Itoa(n) {
		return "", ErrAddress
	}
	if ip, err := netip.ParseAddr(host); err == nil && (ip.IsUnspecified() || ip.IsMulticast() || ip.String() == "255.255.255.255") {
		return "", ErrAddress
	}
	return net.JoinHostPort(strings.ToLower(host), port), nil
}

func (t Target) valid() bool {
	addr, err := Address(t.Address)
	return err == nil && addr == t.Address && !t.Pin.IsZero()
}

// Invitation contains a single-use credential. Only Code and Link export it.
// Exchange the whole invitation through a trusted channel.
type Invitation struct {
	target Target
	token  [32]byte
}

func (i Invitation) String() string   { return "[relay invitation]" }
func (i Invitation) GoString() string { return i.String() }
func (i Invitation) Target() Target   { return i.target }

func (s *Service) Invite(replace HostKey, ttl time.Duration) (Invitation, error) {
	token, err := s.registry.Issue(replace, ttl)
	if err != nil {
		return Invitation{}, err
	}
	return Invitation{target: s.target, token: token}, nil
}

func (i Invitation) Code() string {
	if !i.target.valid() || i.token == [32]byte{} {
		return ""
	}
	data := append([]byte{}, i.target.Pin[:]...)
	data = append(data, i.token[:]...)
	data = append(data, i.target.Address...)
	defer clear(data)
	return "LW1-" + base64.RawURLEncoding.EncodeToString(data)
}

func (i Invitation) Link() string {
	if code := i.Code(); code != "" {
		return invitePrefix + code
	}
	return ""
}

// Parse accepts a pasted invitation or detached code. A manually entered
// address must match the address in the code before opening any connection.
func Parse(input, manual string) (Invitation, error) {
	if len(input) > 512 {
		return Invitation{}, ErrRejected
	}
	code := strings.TrimPrefix(strings.TrimSpace(input), invitePrefix)
	if !strings.HasPrefix(code, "LW1-") || strings.ContainsAny(code, "\n\r") {
		return Invitation{}, ErrRejected
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(code[4:])
	defer clear(data)
	if err != nil || len(data) <= 64 {
		return Invitation{}, ErrRejected
	}
	var i Invitation
	copy(i.target.Pin[:], data[:32])
	copy(i.token[:], data[32:64])
	i.target.Address = string(data[64:])
	if !i.target.valid() || i.token == [32]byte{} {
		return Invitation{}, ErrRejected
	}
	if strings.TrimSpace(manual) != "" {
		address, err := Address(manual)
		if err != nil {
			return Invitation{}, err
		}
		if address != i.target.Address {
			return Invitation{}, ErrMismatch
		}
	}
	return i, nil
}
