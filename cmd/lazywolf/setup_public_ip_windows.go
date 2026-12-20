//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows/registry"

	"lazywolf/internal/relaycheck"
)

const (
	setupOrayURL  = "https://ddns.oray.com/checkip"
	setup3322URL  = "https://ip.3322.net/"
	setupIP111URL = "https://ip111.cn/"
)

// IP111 serves a web page. Only accept its unique domestic result.
// Never follow any iframe, link or script, or search for arbitrary IPs.
var setupIP111Domestic = regexp.MustCompile(`<div class="card-header">\s*从国内测试\s*</div>\s*<div class="card-body">\s*<p>\s*([0-9.]{7,15})<br/>`)

type setupIPResult struct {
	source    string
	ip, local netip.Addr
	peer      netip.Addr
	route     netip.Addr // actual local address of the reach POST, for display only
}

// A proxy may report its own exit, even when the TCP socket is bound to
// a public interface. Go uses the environment proxy, so also withhold a
// comparison when Windows has a separate explicit proxy or PAC configured.
func setupProxyConfigured() bool {
	for _, key := range []string{"HTTPS_PROXY", "ALL_PROXY"} {
		if os.Getenv(key) != "" {
			return true
		}
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", registry.QUERY_VALUE)
	if err != nil {
		return true
	}
	defer k.Close()
	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if enabled != 0 || err != nil && err != registry.ErrNotExist {
		return true
	}
	n, _, err := k.GetValue("AutoConfigURL", nil)
	return n > 2 || err != nil && err != registry.ErrNotExist
}

func (r setupIPResult) compare(adapters []setupAddress, proxy bool) string {
	if r.source != "official" && r.source != "pair" {
		return "unknown"
	}
	if proxy || !r.local.Is4() || setupIPClass(r.ip) != "public" {
		return "unknown"
	}
	kind, selected := setupNetworkInfo(adapters)
	if kind == "multiple" || selected != r.local.String() {
		return "unknown"
	}
	if r.local != r.ip {
		return "different"
	}
	if kind != "public" {
		return "unknown"
	}
	for _, a := range adapters {
		if a.ip != r.ip && setupIPClass(a.ip) == "public" {
			return "unknown"
		}
	}
	return "match"
}

// A single RoundTrip never follows redirects or retains cookies. Never
// forward the installer URL, adapter details or any other local metadata.
func requestSetupIP(ctx context.Context, transport http.RoundTripper, endpoint string) setupIPResult {
	const orayPrefix = "Current IP Address: "
	media, prefix := "text/plain", ""
	switch endpoint {
	case setupOrayURL:
		media, prefix = "text/html", orayPrefix
	case setupIP111URL:
		media = "text/html"
	}
	var local, remote atomic.Pointer[net.TCPAddr]
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			addr, _ := info.Conn.LocalAddr().(*net.TCPAddr)
			local.Store(addr)
			server, _ := info.Conn.RemoteAddr().(*net.TCPAddr)
			remote.Store(server)
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil || req.URL.Scheme != "https" || ctx.Err() != nil {
		return setupIPResult{}
	}
	req.Header.Set("Accept", media)
	req.Header.Set("User-Agent", "")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return setupIPResult{}
	}
	defer resp.Body.Close()
	contentType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	if resp.StatusCode != http.StatusOK || !strings.EqualFold(strings.TrimSpace(contentType), media) {
		return setupIPResult{}
	}
	max := len(prefix) + len("255.255.255.255\r\n")
	if endpoint == setupIP111URL {
		max = 16 << 10
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(max+1)))
	if err != nil || len(body) > max || ctx.Err() != nil {
		return setupIPResult{}
	}
	value := string(body)
	if endpoint == setupIP111URL {
		match := setupIP111Domestic.FindStringSubmatch(value)
		if match == nil || strings.Count(value, "从国内测试") != 1 {
			return setupIPResult{}
		}
		value = match[1]
	} else {
		// Oray returns one literal line despite its HTML content type.
		line, ok := strings.CutPrefix(value, prefix)
		if !ok {
			return setupIPResult{}
		}
		value = line
		if line, ok := strings.CutSuffix(value, "\n"); ok {
			value = strings.TrimSuffix(line, "\r")
		}
	}
	ip, err := netip.ParseAddr(value)
	if err != nil || setupIPClass(ip) != "public" {
		return setupIPResult{}
	}
	result := setupIPResult{ip: ip}
	if a := local.Load(); a != nil {
		result.local = a.AddrPort().Addr().Unmap()
	}
	if a := remote.Load(); a != nil {
		result.peer = a.AddrPort().Addr().Unmap()
	}
	return result
}

func lookupSetupIP(ctx context.Context, transport http.RoundTripper, officialURL string, allow3322 func() bool) setupIPResult {
	if ctx.Err() != nil {
		return setupIPResult{}
	}
	if officialURL != "" {
		first, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		result := requestSetupIP(first, transport, officialURL)
		cancel()
		if result.ip.IsValid() {
			result.source = "official"
			return result
		}
	}
	if ctx.Err() != nil {
		return setupIPResult{}
	}
	// Use the third source only when one of the first two fails or stalls.
	// Keep the same total deadline even on a completely blocked network.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan setupIPResult, 3)
	pending := 0
	start := func(source, endpoint string) {
		pending++
		go func() {
			var r setupIPResult
			if source != "3322" || allow3322() {
				r = requestSetupIP(ctx, transport, endpoint)
				r.source = source
			}
			results <- r
		}()
	}
	start("oray", setupOrayURL)
	start("3322", setup3322URL)
	timer := time.NewTimer(950 * time.Millisecond)
	defer timer.Stop()
	delayed := timer.C
	var found setupIPResult
	for pending > 0 {
		select {
		case r := <-results:
			pending--
			switch {
			case !r.ip.IsValid():
				if delayed != nil && ctx.Err() == nil {
					delayed = nil
					start("ip111", setupIP111URL)
				}
				continue
			case !found.ip.IsValid():
				found = r
			case r.ip != found.ip:
				return setupIPResult{source: "conflict"}
			default:
				found.source = "pair"
				if r.local != found.local {
					found.local = netip.Addr{}
				}
			}
		case <-delayed:
			delayed = nil
			start("ip111", setupIP111URL)
		case <-ctx.Done():
			return found
		}
	}
	return found
}

// Display the socket used by this action, even when multiple gateways
// prevent comparison. Never substitute an earlier GET for a missing POST.
func (r setupIPResult) displayRoute(reach string, proxy bool) string {
	if proxy || setupIPClass(r.ip) != "public" {
		return "-"
	}
	var addr netip.Addr
	switch reach {
	case "lookup":
		if r.source == "official" || r.source == "pair" {
			addr = r.local
		}
	case "ok", "control", "device", "firewall", "blocked", "misrouted":
		if r.source == "official" {
			addr = r.route
		}
	}
	if setupIPClass(addr) == "none" {
		return "-"
	}
	return addr.String()
}

func (r setupIPResult) writeReport(w io.Writer, comparison, reach string, proxy bool) int {
	ip := "-"
	if r.ip.IsValid() {
		ip = r.ip.String()
	} else if r.source != "conflict" {
		r.source, comparison = "unknown", "unknown"
	}
	if _, err := fmt.Fprintf(w, "LWIP4\n%s\n%s\n%s\n%s\n%s\n", r.source, ip, comparison, reach, r.displayRoute(reach, proxy)); err != nil {
		return 1
	}
	return 0
}

func setupTransport() *http.Transport {
	dialer := &net.Dialer{}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", address)
		},
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 8192,
	}
}

// A fallback IP is useful to display, but never an instruction to dial it.
// Only check the peer seen by the official HTTPS site, on its own origin.
func (r setupIPResult) reachStatus(officialURL string, proxy bool, check func(context.Context, http.RoundTripper, string, netip.Addr) string) string {
	base, ok := strings.CutSuffix(officialURL, "/lazywolf/home/ip")
	if !ok || base == "" || r.source != "official" || !relaycheck.IsPublic(r.ip) {
		return "unknown"
	}
	if proxy {
		return "proxy"
	}
	// A NAT loopback (successful or not) cannot prove external reachability.
	if r.ip == r.peer {
		return "same"
	}
	// Allow a human to finish the Windows prompt. CheckWhenReady starts
	// its much shorter network deadline only after explicit confirmation.
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	defer cancel()
	return check(ctx, setupTransport(), base+"/lazywolf/home/reach", r.ip)
}

// Trace the POST itself. On a multihomed PC neither the preferred adapter
// nor a previous IP lookup establishes which route this request used.
// Only consult a deny rule as a hint after an authenticated negative result.
// Windows can create such a rule while its prompt is still open.
func (r *setupIPResult) verifyRoute(ctx context.Context, probe func(context.Context) string, policy func(context.Context) string) string {
	var local atomic.Pointer[net.TCPAddr]
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			addr, _ := info.Conn.LocalAddr().(*net.TCPAddr)
			local.Store(addr)
		},
	})
	result := probe(ctx)
	r.route = netip.Addr{}
	if addr := local.Load(); addr != nil {
		r.route = addr.AddrPort().Addr().Unmap()
	}
	if result == "blocked" && policy(ctx) == "block" {
		return "firewall"
	}
	return result
}

// Only the default-port action in the signed installer requests a callback.
// Silent installs and ordinary address lookup do not open a listener.
func writeSetupPublicIP(w io.Writer, reach bool) int {
	origin := os.Getenv("LAZYWOLF_SETUP_IP_ORIGIN")
	official := setupOfficialIPURL(origin, setupOriginSHA256)
	if reach && official == "" {
		return setupIPResult{}.writeReport(w, "unknown", "unknown", true)
	}
	if reach {
		// The website worker is never installed as part of a home host.
		// In particular, don't open firewall-sensitive listeners on itself.
		local, failed := setupKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+reachServiceName)
		if local {
			return setupIPResult{}.writeReport(w, "unknown", "self", true)
		}
		if failed {
			return setupIPResult{}.writeReport(w, "unknown", "unknown", true)
		}
	}
	result, comparison, proxy := detectSetupIP(official)
	if !reach {
		return result.writeReport(w, comparison, "lookup", proxy)
	}
	check := func(ctx context.Context, tr http.RoundTripper, endpoint string, expected netip.Addr) string {
		return result.verifyRoute(ctx, func(ctx context.Context) string {
			return relaycheck.CheckWhenReady(ctx, tr, endpoint, expected, func(wait context.Context) string {
				return setupReachReady(wait, w, setupFirewallStatus, waitForSetupConfirmation)
			})
		}, setupFirewallStatus)
	}
	status := result.reachStatus(official, proxy, check)
	return result.writeReport(w, comparison, status, proxy)
}

func detectSetupIP(official string) (setupIPResult, string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	results := make(chan setupIPResult, 1)
	go func() {
		// Reserve the last 300 ms for the adapter comparison, even if only
		// one HTTPS lookup returns before the network deadline.
		network, stop := context.WithTimeout(ctx, 3200*time.Millisecond)
		defer stop()
		transport := setupTransport()
		transport.Proxy = http.ProxyFromEnvironment
		results <- lookupSetupIP(network, transport, official, reserveSetup3322)
	}()
	var result setupIPResult
	select {
	case result = <-results:
	case <-ctx.Done():
	}
	if !result.ip.IsValid() {
		return result, "unknown", true
	}
	type route struct {
		comparison string
		proxy      bool
	}
	done := make(chan route, 1)
	go func() {
		proxy := setupProxyConfigured()
		addrs, _ := setupAdapters()
		done <- route{result.compare(addrs, proxy), proxy}
	}()
	select {
	case info := <-done:
		return result, info.comparison, info.proxy
	case <-ctx.Done():
		return result, "unknown", true
	}
}
