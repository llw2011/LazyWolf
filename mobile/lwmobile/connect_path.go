package lwmobile

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/tunnel"
)

// EnhancedPlan is the console connect_path snapshot for one connect.
type EnhancedPlan struct {
	PathForce  string               `json:"path_force"`
	Mode       string               `json:"mode"`
	APIPrefix  string               `json:"api_prefix,omitempty"`
	DeviceCIDR string               `json:"device_cidr,omitempty"`
	Peers      []devicecatalog.Peer `json:"peers,omitempty"`
}

// ResolveEnhancedPlan returns the mode and transport, never device routes.
// Android currently consumes shared services through the server's VIPs.
func ResolveEnhancedPlan(profileJSON string, psk []byte) (string, error) {
	plan, err := resolveEnhancedPlan(context.Background(), profileJSON, psk)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(plan)
	if err != nil {
		return "", withCode(CodeProfile, err)
	}
	return string(b), nil
}

func resolveEnhancedPlan(ctx context.Context, profileJSON string, psk []byte) (EnhancedPlan, error) {
	defer clear(psk)
	p, err := parseProfile(profileJSON)
	if err != nil {
		return EnhancedPlan{}, err
	}
	plan := EnhancedPlan{PathForce: tunnel.PathForceDirect, Mode: "direct"}
	if strings.TrimSpace(p.Path) == tunnel.PathForceRelayTLS {
		plan.PathForce = tunnel.PathForceRelayTLS
	}
	if p.CatalogVersion != devicecatalog.Version {
		return plan, nil
	}
	if len(psk) != keys.Len {
		return EnhancedPlan{}, newErr(CodePSK, "connect path needs the sealed device key")
	}
	var key keys.PresharedKey
	copy(key[:], psk)
	defer key.Zero()
	if key.IsZero() {
		return EnhancedPlan{}, newErr(CodePSK, "connect path needs the sealed device key")
	}
	pin, _ := tlspin.Parse(p.ConsoleSPKISHA256)
	r, prefix, err := devicecatalog.FetchWithPrefix(ctx, p.ConsoleOrigin, p.APIPrefix, pin, p.DeviceID, p.ServerPublicKey, key)
	if err != nil {
		return plan, nil
	}
	if strings.TrimSpace(r.ConnectPath) == "enhanced" {
		// Older consoles can send the entire device list even without a
		// capability header. No device-level grants cross the JNI boundary.
		plan.Mode = "enhanced"
		plan.APIPrefix = prefix
	}
	return plan, nil
}

// ApplyEnhancedRoutes remains callable by older hosts. Never extend a
// profile with a device subnet supplied by the catalog.
func ApplyEnhancedRoutes(profileJSON, deviceCIDR string) (string, error) {
	p, err := parseProfile(profileJSON)
	if err != nil {
		return "", err
	}
	cidr := strings.TrimSpace(deviceCIDR)
	if cidr != "" {
		if pref, err := netip.ParsePrefix(cidr); err != nil || !pref.Addr().Is4() {
			return "", errorf(CodeProfile, "device_cidr is not a valid IPv4 prefix")
		}
	}
	p.AllowedIPs = p.viewerRoutes()
	if len(p.AllowedIPs) == 0 {
		return "", errorf(CodeProfile, "profile has no supported service routes")
	}
	b, err := json.Marshal(p)
	if err != nil {
		return "", withCode(CodeProfile, err)
	}
	return string(b), nil
}
