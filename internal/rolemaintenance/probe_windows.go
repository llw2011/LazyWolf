//go:build windows

package rolemaintenance

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/portowner"
	"lazywolf/internal/relay"
)

// Service arguments only identify which local listener to exclude. They
// never supply a URL, a dial address or a command to launch.
func consoleOptions(args []string) (uint16, bool) {
	addr := "127.0.0.1:7660"
	allowLAN, insecure := false, false
	for i := 0; i < len(args); i++ {
		key, v, assigned := strings.Cut(strings.TrimPrefix(args[i], "-"), "=")
		switch key {
		case "-console", "console":
			if !assigned {
				i++
				if i == len(args) {
					return 0, false
				}
				v = args[i]
			}
			addr = v
		case "-allow-lan", "allow-lan":
			allowLAN = !assigned || v == "true" || v == "1"
		case "-insecure-http", "insecure-http":
			insecure = !assigned || v == "true" || v == "1"
		}
	}
	_, raw, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint16(n), !allowLAN || insecure
}

func inspectHostPorts(ctx context.Context, pid uint32, console uint16, plain bool) (string, Runtime) {
	ports, err := portowner.ListeningTCP(pid)
	if err != nil || len(ports) == 0 || len(ports) > 4 {
		return "", Runtime{}
	}
	var version string
	var embedded Runtime
	for _, p := range ports {
		if p == console {
			if len(ports) == 1 {
				embedded.State = Stopped
			}
			if !plain {
				version, _ = probeLocal(ctx, pid, p, true)
			}
			continue
		}
		// A second socket may also be a short-lived local browser proxy.
		// The relay is confirmed by its protocol, never by port number.
		if _, ok := probeLocal(ctx, pid, p, false); ok {
			embedded = Runtime{State: Running, Port: p}
		}
	}
	return version, embedded
}

func probeLocal(ctx context.Context, pid uint32, port uint16, console bool) (string, bool) {
	if ctx.Err() != nil || !portowner.OwnsLoopbackProbe(pid, port) {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 650*time.Millisecond)
	defer cancel()
	address := "127.0.0.1:" + strconv.Itoa(int(port))
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return "", false
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	if raw.SetDeadline(deadline) != nil || !portowner.OwnsLoopbackProbe(pid, port) {
		return "", false
	}
	proto := "http/1.1"
	if !console {
		proto = relay.ALPN
	}
	// Local hosts and relays use self-signed certificates. This limited
	// display probe checks the kernel owner instead of trusting a CA. It
	// has no credentials, redirect support, proxy or administrative rights.
	conn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{proto},
	})
	if conn.HandshakeContext(ctx) != nil {
		return "", false
	}
	state := conn.ConnectionState()
	if !console {
		// No LWRP HELLO or application data. A clean close abandons the
		// handshake without registering a device or failing authentication.
		_ = conn.CloseWrite()
		return "", state.Version >= tls.VersionTLS13 && state.NegotiatedProtocol == relay.ALPN && portowner.OwnsLoopbackProbe(pid, port)
	}
	if state.NegotiatedProtocol != "" && state.NegotiatedProtocol != proto {
		return "", false
	}
	if _, err := io.WriteString(conn, "GET /healthz HTTP/1.1\r\nHost: "+address+"\r\nConnection: close\r\n\r\n"); err != nil {
		return "", false
	}
	response, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 8192)), nil)
	if err != nil || response.StatusCode != http.StatusOK {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65))
	if err != nil || len(body) > 64 || !portowner.OwnsLoopbackProbe(pid, port) {
		return "", false
	}
	v, ok := strings.CutPrefix(strings.TrimSpace(string(body)), "ok ")
	if !ok || !versionPattern.MatchString(v) {
		return "", false
	}
	return v, false
}
