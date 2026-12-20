package lwmobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/endpoint"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

var errPSKOut = newErr(CodePSK, "pskOut must be a 32-byte array")
var errRelayOut = newErr(CodePSK, "relayOut must be a 32-byte array")

// claimErr codes a claim failure (by the error before noEcho, which may
// replace the text) and applies noEcho.
func claimErr(code string, err error, input, pinText string, more ...string) error {
	switch claimclient.FailureOf(err) {
	case claimclient.FailureUnused:
		code = CodeClaimUnavailable
	case claimclient.FailureUncertain:
		code = CodeClaimUncertain
	case claimclient.FailureGone:
		code = CodeClaimGone
	case claimclient.FailureThrottled:
		code = CodeClaimThrottled
	case claimclient.FailureOldServer:
		code = CodeClaimOldServer
	case claimclient.FailureReply:
		code = CodeClaimReply
	}
	switch {
	case errors.Is(err, claimclient.ErrPinConflict):
		code = CodePinConflict
	case errors.Is(err, tlspin.ErrMismatch):
		code = CodePinMismatch
	}
	return withCode(code, noEcho(err, input, pinText, more...))
}

// noEcho is the last guard on claim errors: if one would repeat the
// caller's input (or a pin field that holds a pasted link), a fixed
// message replaces it. A real pin is no secret and may be shown.
func noEcho(err error, input, pinText string, more ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	inputs := append([]string{input}, more...)
	if claimuri.LooksLikeClaim(pinText) {
		inputs = append(inputs, pinText)
	}
	for _, in := range inputs {
		if s := strings.TrimSpace(in); len(s) >= 8 && strings.Contains(msg, s) {
			return fmt.Errorf("%w: the claim input was refused (not repeated here: it may hold a one-time token)", claimclient.ErrClaim)
		}
	}
	return err
}

type claimInfo struct {
	Host     string `json:"host"`     // host:port of the console
	Hostname string `json:"hostname"` // without the port
	Pin      string `json:"pin"`
	PinShort string `json:"pin_short"` // first 8 hex digits, for the screen
	Link     string `json:"link"`      // redacted: no token
}

func resolveClaimInput(input, pinText string) (string, error) {
	linkText, pin, err := claimclient.ResolveInput(input, pinText)
	if err != nil {
		return "", claimErr(CodeClaimInput, err, input, pinText)
	}
	link, err := claimclient.ParseLink(linkText)
	if err != nil {
		return "", claimErr(CodeClaimInput, err, input, pinText, linkText)
	}
	p := pin.String()
	b, err := json.Marshal(claimInfo{Host: link.Host, Hostname: link.Hostname, Pin: p, PinShort: p[:8], Link: link.Redacted()})
	if err != nil {
		return "", withCode(CodeClaimInput, err)
	}
	return string(b), nil
}

func claim(ctx context.Context, input, pinText, name string, privateKey, pskOut, relayOut []byte) (_ string, err error) {
	defer func() {
		if err != nil {
			clear(pskOut)
			clear(relayOut)
		}
	}()
	if len(pskOut) != keys.Len {
		return "", errPSKOut
	}
	if len(relayOut) != keys.Len {
		return "", errRelayOut
	}
	if len(privateKey) != keys.Len {
		return "", errPriv
	}
	if err := validName(name); err != nil {
		return "", recode(CodeName, err)
	}
	linkText, pin, err := claimclient.ResolveInput(input, pinText)
	if err != nil {
		return "", claimErr(CodeClaimInput, err, input, pinText)
	}
	link, err := claimclient.ParseLink(linkText)
	if err != nil {
		return "", claimErr(CodeClaimInput, err, input, pinText, linkText)
	}
	var k keys.PrivateKey
	defer k.Zero()
	copy(k[:], privateKey)
	if k.IsZero() {
		return "", errPriv
	}
	keys.Clamp((*[keys.Len]byte)(&k))
	copy(privateKey, k[:]) // the clamped key is the one the app seals
	pub, err := k.PublicKey()
	if err != nil {
		return "", errorf(CodeClaim, "%w: deriving the public key: %v; the link is still unused", claimclient.ErrClaim, err)
	}
	hc, err := claimclient.NewHTTPClient(pin, claimclient.DefaultTimeout)
	if err != nil {
		return "", claimErr(CodeClaim, link.Scrub(err), input, pinText, linkText)
	}
	r, err := claimclient.ClaimKey(ctx, hc, link, pub)
	if err != nil {
		return "", claimErr(CodeClaim, link.Scrub(err), input, pinText, linkText)
	}
	defer r.Zero()
	p := profile{
		Schema: schemaVersion, Name: name, DeviceID: r.DeviceID, DeviceName: r.DeviceName,
		Address: r.Address, DNS: r.DNS, MTU: r.MTU, ServerPublicKey: r.ServerPublicKey,
		PresharedKey: true, AllowedIPs: r.AllowedIPs, PersistentKeepalive: r.PersistentKeepalive,
		Endpoints: usableEndpoints(claimclient.Endpoints(link.Hostname, r.Endpoints)), ConsoleSPKISHA256: pin.String(),
	}
	if p.MTU == 0 {
		p.MTU = defaultMTU
	}
	if r.Relay != nil {
		p.RelayURL = r.Relay.URL
		p.RelaySPKISHA256 = r.Relay.SPKISHA256
	}
	if r.Path != "" {
		p.Path = r.Path
	}
	// Only a recognized capability enables catalog access. Derive its origin
	// from the pinned request we actually made, never a server-supplied URL or
	// a WireGuard endpoint. Old and future capabilities keep the VPN usable.
	if r.CatalogVersion == devicecatalog.Version {
		p.ConsoleOrigin = "https://" + link.Host
		p.CatalogVersion = devicecatalog.Version
		p.APIPrefix = r.APIPrefix
	}
	if err := p.validate(); err != nil {
		return "", errorf(CodeClaimReply, "%w: the console accepted this device but its reply cannot be used here (%v); ask the admin to revoke the device and issue a new link",
			claimclient.ErrClaim, err)
	}
	b, err := json.Marshal(&p)
	if err != nil {
		return "", withCode(CodeClaimReply, err)
	}
	copy(pskOut, r.PresharedKey[:])
	clear(relayOut)
	if r.Relay != nil {
		copy(relayOut, r.Relay.Secret)
	}
	return string(b), nil
}

// usableEndpoints drops endpoints the client cannot use (IPv6 literals,
// bad syntax) and duplicates, keeping the order, at most maxEndpoints.
func usableEndpoints(in []string) []string {
	out := []string{}
	for _, e := range in {
		if len(out) == maxEndpoints {
			break
		}
		if endpoint.Check(e) != nil {
			continue
		}
		dup := false
		for _, o := range out {
			dup = dup || strings.EqualFold(o, e)
		}
		if !dup {
			out = append(out, e)
		}
	}
	return out
}
