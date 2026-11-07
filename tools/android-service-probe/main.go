// android-service-probe checks authorized HTTP headers and a denied TCP service
// from Android's shell UID, which traverses the VPN (the VPN app itself does not).
// It accepts only numeric virtual-service addresses, sends no credentials,
// follows no redirects and never consumes or prints an HTTP response body.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
)

type result struct {
	OK                   bool   `json:"ok"`
	Stage                string `json:"stage"`
	FailureCode          string `json:"failure_code"`
	DefaultHostStatus    int    `json:"default_host_status"`
	DefaultHostMethod    string `json:"default_host_method"`
	HTTPHostOverride     bool   `json:"http_host_override"`
	AllowedHTTPStatus    int    `json:"allowed_http_status"`
	AllowedMethod        string `json:"allowed_method"`
	DeniedBlocked        bool   `json:"denied_blocked"`
	AllowedRecheckStatus int    `json:"allowed_recheck_status"`
	AllowedRecheckMethod string `json:"allowed_recheck_method"`
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func main() {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	os.Exit(execute(os.Args[1:], os.Stdout, dialer.DialContext))
}

func execute(args []string, output io.Writer, dial dialFunc) int {
	flags := flag.NewFlagSet("android-service-probe", flag.ContinueOnError)
	// Reject arbitrary flag values without repeating the command line.
	flags.SetOutput(new(discardWriter))
	allow := flags.String("allow", "", "authorized virtual HTTP address")
	deny := flags.String("deny", "", "unauthorized virtual TCP address")
	httpHost := flags.String("http-host", "", "optional original loopback HTTP Host")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return writeResult(output, result{Stage: "validation"}, errors.New("probe_invalid_arguments"))
	}
	a, aerr := virtualAddress(*allow)
	d, derr := virtualAddress(*deny)
	if aerr != nil || derr != nil || a == d {
		return writeResult(output, result{Stage: "validation"}, errors.New("probe_invalid_targets"))
	}
	if *httpHost != "" && !validHTTPHost(*httpHost) {
		return writeResult(output, result{Stage: "validation"}, errors.New("probe_invalid_http_host"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r, err := runProbes(ctx, a, d, *httpHost, dial)
	return writeResult(output, r, err)
}

// All exit paths use stdout JSON. Only allowlisted codes can escape; never
// serialize an HTTP/network error, input argument, header or response body.
func writeResult(output io.Writer, r result, err error) int {
	exitCode := 0
	if err != nil {
		r.OK = false
		exitCode = 1
		switch err.Error() {
		case "probe_invalid_arguments", "probe_invalid_targets", "probe_invalid_http_host", "probe_denied_reachable", "probe_timeout",
			"probe_http_unavailable", "probe_http_status", "probe_request":
			r.FailureCode = err.Error()
		default:
			r.FailureCode = "probe_failed"
		}
	}
	if json.NewEncoder(output).Encode(r) != nil {
		return 1
	}
	return exitCode
}

type discardWriter struct{}

func (*discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func virtualAddress(s string) (netip.AddrPort, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil || !a.Addr().Is4() || a.Port() == 0 || a.String() != s ||
		!netip.MustParsePrefix("10.66.67.0/24").Contains(a.Addr()) || a.Addr().As4()[3] == 0 || a.Addr().As4()[3] == 255 {
		return netip.AddrPort{}, errors.New("probe_invalid_targets")
	}
	return a, nil
}

func validHTTPHost(host string) bool {
	a, err := netip.ParseAddrPort(host)
	return err == nil && a.Addr() == netip.MustParseAddr("127.0.0.1") && a.Port() != 0 && a.String() == host
}

func runProbes(ctx context.Context, allowed, denied netip.AddrPort, httpHost string, dial dialFunc) (result, error) {
	r := result{Stage: "default_http", HTTPHostOverride: httpHost != ""}
	transport := &http.Transport{Proxy: nil, DialContext: dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8 << 10}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	status, method, err := httpHeaders(ctx, client, allowed, "")
	r.DefaultHostStatus, r.DefaultHostMethod = status, method
	r.AllowedHTTPStatus, r.AllowedMethod = status, method
	// A backend Host restriction is reported separately, never advertised as
	// successful direct-VIP browsing. Network failures are still fatal.
	if err != nil && !(httpHost != "" && err.Error() == "probe_http_status") {
		return r, err
	}
	if httpHost != "" {
		r.Stage = "allow_http"
		status, method, err = httpHeaders(ctx, client, allowed, httpHost)
		r.AllowedHTTPStatus, r.AllowedMethod = status, method
		if err != nil {
			return r, err
		}
	}
	r.Stage = "deny_tcp"
	deniedContext, cancel := context.WithTimeout(ctx, 3*time.Second)
	connection, err := dial(deniedContext, "tcp4", denied.String())
	cancel()
	if err == nil {
		connection.Close()
		return r, errors.New("probe_denied_reachable")
	}
	if ctx.Err() != nil {
		return r, errors.New("probe_timeout")
	}
	r.DeniedBlocked = true
	// A broken whole tunnel is not evidence of a working deny rule.
	r.Stage = "allow_recheck"
	status, method, err = httpHeaders(ctx, client, allowed, httpHost)
	r.AllowedRecheckStatus, r.AllowedRecheckMethod = status, method
	if err != nil {
		return r, err
	}
	r.Stage = "complete"
	r.OK = true
	return r, nil
}

func httpHeaders(ctx context.Context, client *http.Client, target netip.AddrPort, httpHost string) (int, string, error) {
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		req, err := http.NewRequestWithContext(ctx, method, "http://"+target.String()+"/", nil)
		if err != nil {
			return 0, method, errors.New("probe_request")
		}
		req.Header.Set("User-Agent", "LazyWolf-Acceptance/1")
		// Change the HTTP Host header only. URL/Dial destination stays the VIP.
		if httpHost != "" {
			req.Host = httpHost
		}
		if method == http.MethodGet {
			req.Header.Set("Range", "bytes=0-0")
		}
		response, err := client.Do(req)
		if err != nil {
			return 0, method, errors.New("probe_http_unavailable")
		}
		// Close immediately after headers: no Read/Copy/Decode of the body.
		response.Body.Close()
		if method == http.MethodHead && (response.StatusCode == 405 || response.StatusCode == 501) {
			continue
		}
		if response.StatusCode != http.StatusOK && !(method == http.MethodGet && response.StatusCode == http.StatusPartialContent) {
			return response.StatusCode, method, errors.New("probe_http_status")
		}
		return response.StatusCode, method, nil
	}
	return 0, "", errors.New("probe_http_status")
}
