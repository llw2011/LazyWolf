//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type setupRoundTrip func(*http.Request) (*http.Response, error)

func (f setupRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type setupTestConn struct {
	net.Conn
	local net.IP
}

func (c setupTestConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: c.local}
}

func (c setupTestConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(9, 9, 9, 9)}
}

const setupProbeOfficialURL = "https://downloads.example.org:8443/lazywolf/home/ip"
const setupProbeIP111 = `<div class="card-header">从国内测试</div><div class="card-body"><p>8.8.8.8<br/>中国</p>`

func setupProbeReply(t *testing.T, r *http.Request, body string) (*http.Response, error) {
	t.Helper()
	url := r.URL.String()
	accept := "text/plain"
	if url == setupOrayURL || url == setupIP111URL {
		accept = "text/html"
	}
	if r.Method != http.MethodGet || r.Body != nil || len(r.Header) != 2 ||
		r.Header.Get("Accept") != accept || r.Header.Get("User-Agent") != "" {
		t.Errorf("unexpected request metadata for %s", url)
	}
	if expiry, ok := r.Context().Deadline(); !ok || url == setupProbeOfficialURL && time.Until(expiry) > 1500*time.Millisecond {
		t.Errorf("missing request bound for %s", url)
		return nil, context.DeadlineExceeded
	}
	trace := httptrace.ContextClientTrace(r.Context())
	if trace == nil || trace.GotConn == nil {
		t.Errorf("missing connection trace for %s", url)
		return nil, errors.New("no trace")
	}
	local := net.IPv4(8, 8, 8, 8)
	if body == "other interface" {
		local = net.IPv4(10, 1, 2, 3)
		body = "8.8.8.8"
	}
	trace.GotConn(httptrace.GotConnInfo{Conn: setupTestConn{local: local}})
	status := http.StatusOK
	header := http.Header{"Content-Type": {accept + "; charset=utf-8"}}
	switch body {
	case "error":
		return nil, errors.New("unavailable")
	case "timeout":
		<-r.Context().Done()
		return nil, r.Context().Err()
	case "redirect":
		status = http.StatusFound
		header.Set("Location", "https://other.example.org/")
		header.Set("Set-Cookie", "unused=1")
		body = "8.8.8.8"
	case "wrong type":
		switch url {
		case setupIP111URL:
			header.Set("Content-Type", "text/plain")
			body = setupProbeIP111
		case setupOrayURL:
			header.Set("Content-Type", "text/plain")
			body = "Current IP Address: 8.8.8.8"
		default:
			header.Set("Content-Type", "text/html")
			body = "8.8.8.8"
		}
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestSetupPublicIPProbe(t *testing.T) {
	const good = "8.8.8.8"
	const oray = "Current IP Address: " + good
	const unknown = "LWIP4\nunknown\n-\nunknown\nlookup\n-\n"
	const pair = "LWIP4\npair\n8.8.8.8\nmatch\nlookup\n8.8.8.8\n"
	const onlyOray = "LWIP4\noray\n8.8.8.8\nunknown\nlookup\n-\n"
	const only3322 = "LWIP4\n3322\n8.8.8.8\nunknown\nlookup\n-\n"
	const conflict = "LWIP4\nconflict\n-\nunknown\nlookup\n-\n"
	const verified = "LWIP4\nofficial\n8.8.8.8\nmatch\nlookup\n8.8.8.8\n"
	const onlyIP111 = "LWIP4\nip111\n8.8.8.8\nunknown\nlookup\n-\n"
	const foreign = `<div class="card-header">从国外测试</div><div class="card-body"><p>8.8.4.4<br/>美国</p>`
	const spaced = "<div class=\"card-header\">从国内测试</div>\r\n <div class=\"card-body\"> \n <p>8.8.8.8<br/>中国</p>"
	for _, tc := range []struct {
		name, official, oray, ip3322, ip111, output string
	}{
		{"official", good + "\r\n", "", "", "", verified},
		{"generic", "", oray + "\r\n", good + "\n", "", pair},
		{"official on other interface", "other interface", "", "", "", "LWIP4\nofficial\n8.8.8.8\nunknown\nlookup\n10.1.2.3\n"},
		{"different interfaces", "", oray, "other interface", "", "LWIP4\npair\n8.8.8.8\nunknown\nlookup\n-\n"},
		{"redirect", "redirect", oray, good, "", pair},
		{"error", "error", oray, good, "", pair},
		{"timeout", "timeout", oray, good, "", pair},
		{"private", "10.1.2.3", oray, good, "", pair},
		{"shared", "100.64.0.1", oray, good, "", pair},
		{"special", "192.0.2.7", oray, good, "", pair},
		{"IPv6", "2001:4860:4860::8888", oray, good, "", pair},
		{"mapped IPv6", "::ffff:8.8.8.8", oray, good, "", pair},
		{"too long", strings.Repeat("8", 128), oray, good, "", pair},
		{"second line", good + "\n" + good, oray, good, "", pair},
		{"extra newline", good + "\n\r\n", oray, good, "", pair},
		{"not plain", "wrong type", oray, good, "", pair},
		{"conflict", "", oray, "8.8.4.4", "", conflict},
		{"3322 disabled", "", oray + "\n", "", "error", onlyOray},
		{"3322 disabled after failure", "error", "error", "", "error", unknown},
		{"3322 unavailable", "", oray, "error", "error", onlyOray},
		{"3322 wrong type", "", oray, "wrong type", "error", onlyOray},
		{"3322 prefixed", "", oray, oray, "error", onlyOray},
		{"Oray unavailable", "", "error", good, "error", only3322},
		{"Oray wrong type", "", "wrong type", good, "error", only3322},
		{"Oray bare address", "", good, good, "error", only3322},
		{"Oray missing space", "", "Current IP Address:" + good, good, "error", only3322},
		{"Oray markup", "", "<p>" + oray + "</p>", good, "error", only3322},
		{"Oray trailing space", "", oray + " ", good, "error", only3322},
		{"Oray extra newline", "", oray + "\n\n", good, "error", only3322},
		{"Oray second line", "", oray + "\n" + good, good, "error", only3322},
		{"invalid addresses", "error", "Current IP Address: 10.1.2.3", "127.0.0.1", "error", unknown},
		{"both blocked", "", "error", "redirect", "error", unknown},
		{"IP111 only", "", "error", "error", setupProbeIP111, onlyIP111},
		{"IP111 with cooldown", "", oray, "", spaced, pair},
		{"IP111 with Oray", "", oray, "error", setupProbeIP111, pair},
		{"IP111 with 3322", "error", "error", good, setupProbeIP111, pair},
		{"IP111 conflict", "", oray, "error", strings.Replace(setupProbeIP111, good, "8.8.4.4", 1), conflict},
		{"IP111 wrong type", "", "error", "error", "wrong type", unknown},
		{"IP111 foreign only", "", "error", "error", foreign, unknown},
		{"IP111 domestic only counts", "", "error", "error", foreign + setupProbeIP111, onlyIP111},
		{"IP111 duplicate domestic", "", "error", "error", setupProbeIP111 + setupProbeIP111, unknown},
		{"IP111 oversized", "", "error", "error", setupProbeIP111 + strings.Repeat(" ", 16<<10), unknown},
		{"IP111 plain address", "", "error", "error", good, unknown},
		{"IP111 missing body", "", "error", "error", strings.Replace(setupProbeIP111, "card-body", "other", 1), unknown},
		{"IP111 missing break", "", "error", "error", strings.Replace(setupProbeIP111, "<br/>", "", 1), unknown},
		{"IP111 private", "", "error", "error", strings.Replace(setupProbeIP111, good, "192.168.1.2", 1), unknown},
		{"IP111 IPv6", "", "error", "error", strings.Replace(setupProbeIP111, good, "::ffff:8.8.8.8", 1), unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
				defer cancel()
				var officialURL string
				if tc.official != "" {
					officialURL = setupProbeOfficialURL
				}
				var mu sync.Mutex
				waitingOfficial := officialURL != ""
				start := time.Now()
				pending := map[string]string{
					setupProbeOfficialURL: tc.official, setupOrayURL: tc.oray,
					setup3322URL: tc.ip3322, setupIP111URL: tc.ip111,
				}
				transport := setupRoundTrip(func(r *http.Request) (*http.Response, error) {
					url := r.URL.String()
					mu.Lock()
					body := pending[url]
					if body == "" || url != setupProbeOfficialURL && waitingOfficial {
						mu.Unlock()
						t.Errorf("unexpected request %s", url)
						return nil, errors.New("unexpected request")
					}
					if url == setupIP111URL && time.Since(start) != 0 {
						t.Errorf("IP111 should start immediately after a failure, elapsed=%v", time.Since(start))
					}
					delete(pending, url)
					mu.Unlock()
					resp, err := setupProbeReply(t, r, body)
					if url == setupProbeOfficialURL {
						mu.Lock()
						waitingOfficial = false
						start = time.Now()
						mu.Unlock()
					}
					return resp, err
				})
				allow3322 := func() bool {
					if tc.oray == "" {
						t.Error("checked 3322 after official success")
					}
					return tc.ip3322 != ""
				}
				result := lookupSetupIP(ctx, transport, officialURL, allow3322)
				mu.Lock()
				for url, body := range pending {
					if body != "" {
						t.Errorf("skipped %s", url)
					}
				}
				mu.Unlock()
				adapters := []setupAddress{{netip.MustParseAddr(good), 1, true}}
				var out bytes.Buffer
				if result.writeReport(&out, result.compare(adapters, false), "lookup", false) != 0 || out.String() != tc.output {
					t.Errorf("got %q, want %q", out.String(), tc.output)
				}
			})
		})
	}
}

func TestSetupPublicIPSlowFallback(t *testing.T) {
	const good = "8.8.8.8"
	const oray = "Current IP Address: " + good
	const late = 1400 * time.Millisecond
	const deadline = 2 * time.Second
	for _, tc := range []struct {
		name, oray, ip3322, ip111 string
		timeout, elapsed          time.Duration
		source, ip                string
	}{
		{"Oray timed out", "timeout", good, "error", deadline, deadline, "3322", good},
		{"3322 timed out", oray, "timeout", "error", deadline, deadline, "oray", good},
		{"IP111 verifies Oray", oray, "timeout", setupProbeIP111, deadline, deadline, "pair", good},
		{"IP111 verifies 3322", "timeout", good, setupProbeIP111, deadline, deadline, "pair", good},
		{"IP111 after failure and stall", "timeout", "error", setupProbeIP111, deadline, deadline, "ip111", good},
		{"IP111 timed out after pair", oray, good, "timeout", deadline, deadline, "pair", good},
		{"late dissent after agreement", oray, "8.8.4.4", setupProbeIP111, deadline, late, "conflict", ""},
		{"conflict cancels outstanding lookup", oray, good, strings.Replace(setupProbeIP111, good, "8.8.4.4", 1), deadline, 950 * time.Millisecond, "conflict", ""},
		{"expired before IP111", oray, "timeout", "", 500 * time.Millisecond, 500 * time.Millisecond, "oray", good},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
				defer cancel()
				start := time.Now()
				var ip111Called atomic.Bool
				transport := setupRoundTrip(func(r *http.Request) (*http.Response, error) {
					elapsed := time.Since(start)
					url := r.URL.String()
					if url == setupIP111URL {
						want := 950 * time.Millisecond
						if tc.ip3322 == "error" {
							want = 0
						}
						if ip111Called.Swap(true) || tc.ip111 == "" || elapsed != want {
							t.Errorf("unexpected IP111 request after %v", elapsed)
						}
						return setupProbeReply(t, r, tc.ip111)
					}
					// Both primary lookups must start before virtual time advances.
					if elapsed != 0 {
						t.Errorf("delayed request for %s after %v", url, elapsed)
					}
					switch url {
					case setupOrayURL:
						return setupProbeReply(t, r, tc.oray)
					case setup3322URL:
						if tc.oray != "timeout" && tc.ip3322 != "timeout" {
							select {
							case <-time.After(late):
							case <-r.Context().Done():
								return nil, r.Context().Err()
							}
						}
						return setupProbeReply(t, r, tc.ip3322)
					default:
						t.Errorf("unexpected request %s", url)
						return nil, errors.New("unexpected request")
					}
				})
				got := lookupSetupIP(ctx, transport, "", func() bool { return true })
				if ip111Called.Load() != (tc.ip111 != "") || time.Since(start) != tc.elapsed {
					t.Errorf("IP111 called=%v, elapsed=%v, want %v", ip111Called.Load(), time.Since(start), tc.elapsed)
				}
				if got.source != tc.source || got.ip.IsValid() != (tc.ip != "") || tc.ip != "" && got.ip.String() != tc.ip {
					t.Errorf("got %+v, want %s %q", got, tc.source, tc.ip)
				}
			})
		})
	}
}

func TestSetupPublicIPComparison(t *testing.T) {
	public := setupAddress{netip.MustParseAddr("8.8.8.8"), 1, true}
	private := setupAddress{netip.MustParseAddr("10.1.2.3"), 2, true}
	other := setupAddress{netip.MustParseAddr("8.8.4.4"), 3, false}
	for _, tc := range []struct {
		local    netip.Addr
		adapters []setupAddress
		proxy    bool
		want     string
	}{
		{public.ip, []setupAddress{public}, false, "match"},
		{public.ip, []setupAddress{public}, true, "unknown"},
		{private.ip, []setupAddress{private}, false, "different"},
		{private.ip, []setupAddress{private}, true, "unknown"},
		{public.ip, []setupAddress{private}, false, "unknown"},
		{public.ip, []setupAddress{public, private}, false, "unknown"},
		{public.ip, []setupAddress{public, other}, false, "unknown"},
		{public.ip, []setupAddress{{public.ip, 1, false}}, false, "unknown"},
		{netip.Addr{}, []setupAddress{public}, false, "unknown"},
		{public.ip, nil, false, "unknown"},
	} {
		for _, source := range []string{"official", "pair", "oray", "3322", "ip111"} {
			want := tc.want
			if source == "oray" || source == "3322" || source == "ip111" {
				want = "unknown"
			}
			result := setupIPResult{source: source, ip: public.ip, local: tc.local}
			if got := result.compare(tc.adapters, tc.proxy); got != want {
				t.Errorf("%s: got %s, expected %s for %+v", source, got, want, tc)
			}
		}
	}
}

func TestSetupLookupRouteOnMultipleGateways(t *testing.T) {
	preferred := setupAddress{netip.MustParseAddr("10.1.2.3"), 1, true}
	for _, local := range []string{"192.168.1.2", "100.64.1.2", "8.8.8.8"} {
		used := setupAddress{netip.MustParseAddr(local), 2, true}
		adapters := []setupAddress{preferred, used}
		for _, source := range []string{"official", "pair"} {
			r := setupIPResult{source: source, ip: netip.MustParseAddr("8.8.8.8"), local: used.ip, route: preferred.ip}
			for _, proxy := range []bool{false, true} {
				want := local
				if proxy {
					want = "-"
				}
				var out bytes.Buffer
				if r.writeReport(&out, r.compare(adapters, proxy), "lookup", proxy) != 0 ||
					out.String() != "LWIP4\n"+source+"\n8.8.8.8\nunknown\nlookup\n"+want+"\n" {
					t.Errorf("%s proxy=%t: incorrect comparison or route %q", source, proxy, out.String())
				}
			}
		}
	}
}

func TestSetupPublicIPBoundaries(t *testing.T) {
	var out bytes.Buffer
	if cmdServiceIO([]string{"setup-public-ip", "https://other.example.org/"}, &out, &out) != 2 || out.Len() != 0 {
		t.Fatal("unexpected arguments accepted or echoed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	transport := setupRoundTrip(func(*http.Request) (*http.Response, error) {
		t.Error("request after cancellation")
		return nil, errors.New("unexpected request")
	})
	for _, url := range []string{"", setupProbeOfficialURL} {
		if got := lookupSetupIP(ctx, transport, url, func() bool { return true }); got.ip.IsValid() {
			t.Error("accepted response after cancellation")
		}
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	duringOfficial := setupRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != setupProbeOfficialURL {
			t.Error("fallback after cancellation")
		}
		cancel()
		return setupProbeReply(t, r, "8.8.8.8")
	})
	if got := lookupSetupIP(ctx, duringOfficial, setupProbeOfficialURL, func() bool { return true }); got.ip.IsValid() {
		t.Error("accepted response after cancellation during official request")
	}
}
