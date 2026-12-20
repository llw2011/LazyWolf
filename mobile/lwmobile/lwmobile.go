// Package lwmobile is the gomobile binding of the LazyWolf Android app
// (docs/android-design.md). It is a thin
// layer over internal/tunnel (the shared tunnel core), internal/claimclient
// (the client-key claim) and internal/endpoint; it never imports
// internal/client (gVisor, DPAPI, Windows paths) and never stores
// anything: Kotlin keeps the profile JSON and seals the keys with the
// Android Keystore.
//
// Build: gomobile bind -target=android/arm64 -androidapi 28
// -javapkg local.lazywolf.go ./mobile/lwmobile. Java sees the package
// functions as static methods of local.lazywolf.go.lwmobile.Lwmobile.
//
// Byte arrays: gobind passes []byte by reference (the Java array is
// copied in and copied back), so Go can wipe or fill the caller's array
// but never keeps the slice after the call returns.
//
// Errors: every error message starts with "lwmobile[<code>]: " where
// <code> is one of the Code constants (Java: the static final String
// fields Lwmobile.CodeXxx); ErrorCode extracts it. Kotlin branches on the code, never
// on the English text, which may change.
//
// Threads: Claim, Start and Stop may block (network, or waiting for an
// in-flight attempt); serialize them on a dedicated background executor
// (or a coroutine dispatcher with a lifecycle mutex), never on the main
// thread or directly from VpnService.onRevoke (post Stop to the executor).
// Start itself never waits for the network.
package lwmobile

import (
	"context"
	"log"

	"golang.zx2c4.com/wireguard/conn"

	"lazywolf/internal/endpoint"
	"lazywolf/internal/tunnel"
	"lazywolf/internal/version"
)

// EventSink receives status changes; the app implements it. OnStatus is
// called on a Go goroutine, one call at a time, with the same JSON as
// Status. Changes that happen during a call are coalesced into one more
// call; it must not call back into Start or Stop synchronously.
type EventSink interface {
	OnStatus(statusJSON string)
}

// std is the process-wide engine behind the exported functions.
var std = newEngine(deps{
	openTUN: openTUN,
	closeFD: closeFD,
	newBind: conn.NewDefaultBind,
	resolve: endpoint.Resolve,
	start:   startTunnel,
	logf:    log.Printf, // gomobile routes the log package to logcat
})

// Version is the LazyWolf version and commit of this library.
func Version() string { return version.Version + " (" + version.Commit + ")" }

// SetEventSink sets (nil: clears) the status receiver. It receives the
// current status once right away.
func SetEventSink(s EventSink) { std.setSink(s) }

// ResolveClaimInput checks a scanned or pasted claim (a lazywolf://claim
// code, or an https link plus pin) without any network access and returns
// JSON for the confirmation screen: {"host","hostname","pin","pin_short",
// "link"} where link is redacted (no token). pin may be empty for a
// claim code; if given it must be the same pin.
func ResolveClaimInput(input, pin string) (string, error) {
	return resolveClaimInput(input, pin)
}

// ValidateProfile checks a saved non-secret profile without opening a TUN or
// contacting the server. Kotlin calls it before persisting and after loading;
// errors use CodeProfile and never repeat the profile or its fields' values.
func ValidateProfile(profileJSON string) error {
	_, err := parseProfile(profileJSON)
	return err
}

// Claim claims the device with the client-key protocol (client-key/1 consoles).
// privateKey is the 32-byte key the app generated (SecureRandom); Go
// clamps it in place (the app seals that clamped key), sends only the
// public key and wipes its own copies. On success the 32-byte pskOut is
// filled with the preshared key and the profile JSON (no key material) is
// returned; on failure pskOut and relayOut are zeroed. When the console
// delivers a relay object, relayOut receives the 32-byte HELLO secret and
// the profile JSON carries relay_url / relay_spki_sha256 (never the secret).
// relayOut must be a 32-byte array. name is the local profile name
// (1-32 of a-z 0-9 _ -). Errors never repeat the link or its token.
//
// The caller must seal privateKey and relayOut with the Keystore only AFTER
// Claim returns (privateKey bytes change during the call), and should say so
// in a comment at the call site. Blocking (network): background thread only.
func Claim(input, pin, name string, privateKey, pskOut, relayOut []byte) (string, error) {
	return claim(context.Background(), input, pin, name, privateKey, pskOut, relayOut)
}

// Start brings the tunnel up on tunFd (ParcelFileDescriptor.detachFd()).
// From this call on the fd belongs to Go: it is closed by Stop, and by
// Start itself or a later failed attempt when the tunnel cannot start.
// privateKey and psk (empty = the profile has none) are copied and the
// caller's arrays are zeroed, also on error.
//
// Start checks its arguments and the profile synchronously (an error
// means nothing was started; the fd is closed) and returns. It never
// waits for the network: endpoint DNS and the core's start run on a Go
// goroutine and report through the EventSink / Status ("starting", then
// "running", "waiting_network" or "failed" with "error_code").
//
// With no usable network yet (NetworkChanged has not reported an IPv4
// address, or no endpoint resolves) the status is "waiting_network": the
// next NetworkChanged with a non-empty set tries again (event driven, no
// timers). An endpoint inside the tunnel's own ranges (10.66.66.0/24,
// 10.66.67.0/24) is skipped; if all are, Start (IP literals) or the
// attempt (names) fails with CodeLoop. Endpoints inside other allowed_ips
// (a home LAN) are used: the app's own UDP bypasses its VPN, so they only
// get a log line. Call from a background thread (see the package doc).
func Start(tunFd int, profileJSON string, privateKey, psk []byte) error {
	return std.start(tunFd, profileJSON, privateKey, psk)
}

// StartRelayTLS starts the tunnel on the TLS relay path using the
// profile's relay_url / relay_spki_sha256 and relaySecret (32 bytes).
// Use it for a saved relay-tls transport, independent of sharing mode.
// Same ownership rules as Start.
func StartRelayTLS(tunFd int, profileJSON string, privateKey, psk, relaySecret []byte) error {
	return std.startTransport(tunFd, profileJSON, privateKey, psk, relaySecret, tunnel.PathForceRelayTLS, nil)
}

// StartWithSocketGuardRelayTLS is StartRelayTLS for the filtered Unix-packet transport.
func StartWithSocketGuardRelayTLS(fd int, profileJSON string, privateKey, psk, relaySecret []byte, guard SocketGuard) error {
	packet, err := packetDescriptor(fd)
	if err != nil || packet && guard == nil {
		if fd >= 0 {
			closeFD(fd)
		}
		clear(privateKey)
		clear(psk)
		clear(relaySecret)
		return newErr(CodeFD, "unsupported VPN descriptor or missing socket guard")
	}
	if !packet {
		return StartRelayTLS(fd, profileJSON, privateKey, psk, relaySecret)
	}
	return std.startTransport(fd, profileJSON, privateKey, psk, relaySecret, tunnel.PathForceRelayTLS, guard)
}

// NetworkChanged reports available non-VPN networks' addresses as a comma
// separated list (joinToString(",")); "" means no network. IPv6 entries
// are accepted and ignored. Call it from the NetworkCallback (it
// delivers the current network right after registration).
func NetworkChanged(addrs string) error { return std.networkChanged(addrs) }

// Stop ends the current tunnel: the device, the TUN fd and the UDP socket
// are closed when it returns. Concurrent calls wait for the same cleanup;
// Stop without a tunnel is a no-op. Start is refused until cleanup has
// finished and may be called again afterwards. If an attempt is in flight
// Stop cancels it and waits for it to return: its DNS lookup ends at once
// on the cancel, so the wait is
// local work only (milliseconds), but it is a wait: call Stop from a
// background thread, never the main thread or onRevoke directly.
func Stop() { std.stop() }

// Status returns the current status JSON: {"state": "stopped" |
// "waiting_network" | "starting" | "running" | "failed", "error",
// "error_code" (a Code constant), "profile", "endpoint", "index", "count", "addr", "connected",
// "gave_up", "no_network", "last_handshake", "next_retry", "retries",
// "rx_bytes", "tx_bytes"}. Byte counts are nonnegative int64, saturated at
// MaxInt64: inner IP bytes successfully downloaded to/uploaded from the TUN,
// excluding WireGuard transport overhead. They reset on an accepted Start and
// remain available after Stop. Traffic changes coalesce one event per 500ms;
// an idle session has no traffic timer.
// It never contains key material.
func Status() string { return std.status() }
