package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"

	"lazywolf/internal/endpoint"
	"lazywolf/internal/keys"
	"lazywolf/internal/relay"
	"lazywolf/internal/secret"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/tunnel"
)

const (
	serviceProfileLabel = "lazywolf-client-service/v1"
	serviceProfileMagic = "LWSP1"
	serviceKeyBytes     = 2*keys.Len + relay.SecretSize
	maxServiceBlob      = 2 * maxProfileSize
)

var errServiceProfile = errors.New("client: invalid or unavailable managed profile")

type serviceMetadata struct {
	Profile Profile   `json:"profile"`
	Extra   []Forward `json:"extra,omitempty"`
}

// Keep key material out of the JSON codec and its string allocations.
// The DPAPI plaintext is magic || metadata || private || PSK || relay.
// Missing optional keys use a fixed all-zero slot.
type serviceProfile struct {
	serviceMetadata
	keys  Secrets
	hello [relay.SecretSize]byte
}

func (m *serviceProfile) zero() {
	m.keys.Zero()
	clear(m.hello[:])
}

func (m *serviceProfile) validate() error {
	p := &m.Profile
	if p.Validate() != nil || len(p.Endpoints) == 0 || m.keys.PrivateKey.IsZero() ||
		m.keys.HasPSK != p.PresharedKey || m.keys.HasPSK == m.keys.PresharedKey.IsZero() ||
		len(p.Forwards)+len(m.Extra) > MaxForwards {
		return errServiceProfile
	}
	switch p.Path {
	case "", tunnel.PathForceDirect:
		if len(directEndpoints(p.Endpoints)) == 0 {
			return errServiceProfile
		}
	case tunnel.PathForceRelayTLS:
		if p.RelayURL == "" {
			return errServiceProfile
		}
	default:
		return errServiceProfile
	}
	if p.RelayURL == "" {
		if p.RelaySPKISHA256 != "" || m.hello != [relay.SecretSize]byte{} {
			return errServiceProfile
		}
	} else {
		pin, err := tlspin.Parse(p.RelaySPKISHA256)
		_, scheme := endpoint.StripRelayScheme(p.RelayURL)
		if err != nil || pin.IsZero() || scheme || endpoint.Check(p.RelayURL) != nil || m.hello == [relay.SecretSize]byte{} {
			return errServiceProfile
		}
	}
	// Legacy sealed snapshots may include device targets. Check syntax
	// and collisions on a disposable copy. At runtime only explicit
	// virtual services from the current catalog may get a listener.
	check := *p
	if p.CatalogVersion != 0 {
		for _, f := range m.Extra {
			if ip := f.Target.Addr(); ip.Is4() && ip.IsPrivate() {
				check.AllowedIPs = WithDeviceRoutes(check.AllowedIPs, netip.PrefixFrom(ip, 32))
			}
		}
	}
	if _, err := check.RunForwards(m.Extra, false); err != nil {
		return errServiceProfile
	}
	return nil
}

// SealServiceProfile runs as the current profile owner. It reads but
// never changes the user profile. The caller MUST protect the returned
// machine-DPAPI blob with a non-inheriting ACL before writing any bytes,
// including temporary files. Anyone who can read it on this PC can
// decrypt it. Grant read access only to the service SID and trusted
// administrators/SYSTEM. Never send the blob to another machine.
func SealServiceProfile(dataDir, name string, extra []Forward) ([]byte, error) {
	p, err := Load(dataDir, name)
	if err != nil {
		return nil, errServiceProfile
	}
	dir, err := Dir(dataDir, name)
	if err != nil {
		return nil, errServiceProfile
	}
	m := serviceProfile{serviceMetadata: serviceMetadata{Profile: *p, Extra: extra}}
	defer m.zero()
	m.keys, err = LoadSecrets(dir)
	if err != nil {
		return nil, errServiceProfile
	}
	if p.RelayURL != "" {
		hello, err := LoadRelaySecret(dir)
		if err != nil {
			return nil, errServiceProfile
		}
		copy(m.hello[:], hello)
		clear(hello)
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	meta, err := json.Marshal(m.serviceMetadata)
	if err != nil || len(meta) > maxProfileSize {
		return nil, errServiceProfile
	}
	plain := make([]byte, len(serviceProfileMagic)+len(meta)+serviceKeyBytes)
	defer clear(plain)
	n := copy(plain, serviceProfileMagic)
	n += copy(plain[n:], meta)
	n += copy(plain[n:], m.keys.PrivateKey[:])
	n += copy(plain[n:], m.keys.PresharedKey[:])
	copy(plain[n:], m.hello[:])
	return secret.ProtectMachine(plain, serviceProfileLabel)
}

func openServiceProfile(blob []byte) (*serviceProfile, error) {
	if len(blob) == 0 || len(blob) > maxServiceBlob {
		return nil, errServiceProfile
	}
	plain, err := secret.Unprotect(blob, serviceProfileLabel)
	if err != nil {
		return nil, errServiceProfile
	}
	defer clear(plain)
	n := len(plain) - serviceKeyBytes
	if n <= len(serviceProfileMagic) || n > maxProfileSize+len(serviceProfileMagic) ||
		!bytes.HasPrefix(plain, []byte(serviceProfileMagic)) {
		return nil, errServiceProfile
	}
	m := new(serviceProfile)
	dec := json.NewDecoder(bytes.NewReader(plain[len(serviceProfileMagic):n]))
	dec.DisallowUnknownFields()
	if dec.Decode(&m.serviceMetadata) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errServiceProfile
	}
	m.keys.HasPSK = m.Profile.PresharedKey
	n += copy(m.keys.PrivateKey[:], plain[n:])
	n += copy(m.keys.PresharedKey[:], plain[n:])
	copy(m.hello[:], plain[n:])
	if err := m.validate(); err != nil {
		m.zero()
		return nil, err
	}
	return m, nil
}

// ValidateServiceProfile performs an offline check, without opening any
// sockets, consulting a user profile, or writing live state.
func ValidateServiceProfile(blob []byte) error {
	m, err := openServiceProfile(blob)
	if err != nil {
		return err
	}
	m.zero()
	return nil
}
