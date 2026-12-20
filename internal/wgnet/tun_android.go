//go:build android

package wgnet

// NetTun and the gVisor channel endpoint are Windows/desktop-only. Android
// uses a real VpnService TUN through mobile/lwmobile, so this package still
// exports PathBind and UDPBind without pulling gVisor into the AAR.
