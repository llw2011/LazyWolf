package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"lazywolf/internal/ota"
)

func TestOfficialTransportSource(t *testing.T) {
	for input, want := range map[string]string{
		" https://UPDATES.example.com ":             "https://updates.example.com/",
		"https://updates.example.com:8443/v1/Win-2": "https://updates.example.com:8443/v1/Win-2/",
		"https://a.example.com/releases/v_1.0/":     "https://a.example.com/releases/v_1.0/",
	} {
		if got, err := normalizeOfficialSource(input); err != nil || got != want {
			t.Errorf("%q became %q, %v", input, got, err)
		}
	}
	for _, input := range []string{
		"", "http://a.example.com/", "file:///updates", "https://name@a.example.com/",
		"https://single", "https://127.0.0.1", "https://8.8.8.8", "https://[::1]",
		"https://127.1", "https://0x7f.0x1", "https://name.local", "https://name.home.arpa",
		"https://name.LOCALHOST", "https://name.lan", "https://a.example.com.",
		"https://a.example.com:/", "https://a.example.com:00080", "https://a.example.com:65536",
		"https://a.example.com/a?some=value", "https://a.example.com/?", "https://a.example.com/#",
		"https://a.example.com/a/../b", "https://a.example.com/./", "https://a.example.com//",
		"https://a.example.com/releases/windows-amd64.lwupdate", "https://a.example.com/android-arm64.LWUPDATE/",
		"https://a.example.com/lazywolf-official-feed.zip", "https://a.example.com/Setup.exe", "https://a.example.com/client.apk",
		"https://a.example.com/%2e%2e", "https://a.example.com/a\\b", "https://a.example.com/a b",
		"https://a.example.com/" + strings.Repeat("x", 512),
	} {
		if s, err := normalizeOfficialSource(input); err == nil || s != "" {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestOfficialTransportDialRestrictions(t *testing.T) {
	client := officialHTTPClient()
	if client.CheckRedirect == nil {
		t.Fatal("missing redirect policy")
	}
	for _, src := range []string{"http://127.0.0.1:1/", "https://127.0.0.1:1/"} {
		if _, err := client.Get(src); !errors.Is(err, errOfficialSource) {
			t.Fatal("transport accepted a local endpoint")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := officialDial(ctx, "tcp", "127.0.0.1:443"); !errors.Is(err, context.Canceled) {
		t.Fatal("dial ignored cancellation")
	}
	for _, target := range []string{"localhost:443", "127.0.0.1:443", "a.intranet:443", "[::1]:443"} {
		if _, err := officialDial(t.Context(), "tcp", target); !errors.Is(err, errOfficialSource) {
			t.Fatalf("failed to reject %q before resolver", target)
		}
	}
	global := netip.MustParseAddr("8.8.8.8")
	if officialAddresses(nil, nil) || !officialAddresses([]netip.Addr{global, netip.MustParseAddr("2606:4700:4700::1111")}, nil) {
		t.Fatal("public DNS result rejected or empty result accepted")
	}
	local := []net.Addr{&net.IPNet{IP: net.IP(global.AsSlice())}}
	if officialAddresses([]netip.Addr{global}, local) {
		t.Fatal("accepted address on local interface")
	}
	for _, host := range []string{
		"0.1.2.3", "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.30.2.1", "169.254.169.254",
		"100.64.1.2", "168.63.129.16", "192.0.2.1", "198.18.0.1", "203.0.113.27", "224.0.0.1",
		"240.0.0.1", "255.255.255.255", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1",
		"64:ff9b::7f00:1", "2001:db8::1", "2002:7f00:1::", "3fff::1",
	} {
		if officialAddresses([]netip.Addr{global, netip.MustParseAddr(host)}, nil) {
			t.Errorf("mixed public and special response allowed: %s", host)
		}
	}
}

func TestOfficialTransportBundle(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data, signed := updateBundle(t, key, ota.Windows, "1.0.1", false, strings.Repeat("w", 500000))
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != "GET" || r.RequestURI != "/releases/windows-amd64.lwupdate" ||
			r.Header.Get("Accept-Encoding") != "identity" || r.UserAgent() != "" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected request headers or path")
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	}))
	defer server.Close()
	client := server.Client()
	u, _ := url.Parse(server.URL)
	client.Jar, _ = cookiejar.New(nil)
	client.Jar.SetCookies(u, []*http.Cookie{{Name: "test", Value: "must-not-send", Path: "/"}})
	source := server.URL + "/releases/"
	var out bytes.Buffer
	var total, last int64
	events := 0
	got, err := fetchOfficial(t.Context(), client, source, ota.Windows, pub, func(s ota.Signed) (io.Writer, error) {
		if s != signed {
			t.Fatal("accept saw an unexpected release")
		}
		return &out, nil
	}, func(n, size int64) {
		if n != int64(out.Len()) || size != int64(len(data)) || n > size || events > 0 && n <= last {
			t.Fatalf("incorrect progress %d/%d after %d", n, size, last)
		}
		events++
		total, last = size, n
	})
	if err != nil || got != signed || !bytes.Equal(out.Bytes(), data) || hits.Load() != 1 || events < 3 || total != last {
		t.Fatalf("download failed, events=%d err=%v", events, err)
	}
	got, err = fetchOfficial(t.Context(), client, source, ota.Windows, pub, func(ota.Signed) (io.Writer, error) {
		return nil, nil
	}, func(int64, int64) { t.Fatal("skipped body reported progress") })
	if err != nil || got != signed {
		t.Fatal("could not skip an authenticated package")
	}
	block := errors.New("candidate occupied")
	_, err = fetchOfficial(t.Context(), client, source, ota.Windows, pub, func(ota.Signed) (io.Writer, error) {
		return nil, block
	}, nil)
	if !errors.Is(err, block) {
		t.Fatal("candidate error lost")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err = fetchOfficial(ctx, client, source, ota.Windows, pub, func(ota.Signed) (io.Writer, error) {
		return io.Discard, nil
	}, func(done, size int64) {
		if done > 0 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("did not honor cancellation")
	}
}

func TestOfficialTransportRejects(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	b, _ := updateBundle(t, key, ota.Android, "1.0.1", false, "payload")
	badPayload := bytes.Clone(b)
	badPayload[len(badPayload)-1] ^= 1
	badHeader := bytes.Clone(b)
	badHeader[8] = 1
	wrongKey, _ := updateBundle(t, other, ota.Android, "1.0.1", false, "payload")
	wrongPlatform, _ := updateBundle(t, key, ota.Windows, "1.0.1", false, "payload")
	rollback, _ := updateBundle(t, key, ota.Android, "1.0.1", true, "payload")
	for _, tc := range []struct {
		name string
		body []byte
		want error
	}{
		{"corrupt", badPayload, ota.ErrInvalid}, {"bad-header", badHeader, ota.ErrInvalid},
		{"truncated", b[:len(b)-1], ota.ErrInvalid}, {"overlong", append(bytes.Clone(b), 0), ota.ErrInvalid},
		{"wrong-key", wrongKey, ota.ErrInvalid}, {"platform", wrongPlatform, ota.ErrInvalid},
		{"rollback", rollback, ota.ErrInvalid}, {"compressed", b, ota.ErrInvalid},
		{"cutoff", b, ota.ErrInvalid}, {"unknown-size", b, ota.ErrInvalid},
		{"missing", nil, errOfficialMissing}, {"redirect", nil, ota.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/android-arm64.lwupdate" {
					t.Error("followed redirect")
				}
				switch tc.name {
				case "redirect":
					http.Redirect(w, r, "/other", http.StatusFound)
					return
				case "missing":
					http.NotFound(w, r)
					return
				case "compressed":
					w.Header().Set("Content-Encoding", "gzip")
				case "cutoff":
					w.Header().Set("Content-Length", strconv.Itoa(len(tc.body)))
					_, _ = w.Write(tc.body[:len(tc.body)-1])
					return
				case "unknown-size":
					w.(http.Flusher).Flush()
					_, _ = w.Write(tc.body)
					return
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(tc.body)))
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()
			accepted := false
			_, err := fetchOfficial(t.Context(), srv.Client(), srv.URL+"/", ota.Android, pub, func(ota.Signed) (io.Writer, error) {
				accepted = true
				return io.Discard, nil
			}, func(done, total int64) {
				if done == total {
					t.Error("invalid package reached 100%")
				}
			})
			if !errors.Is(err, tc.want) || accepted != (tc.name == "corrupt" || tc.name == "cutoff") {
				t.Fatalf("unexpected error or staging attempt: %v %t", err, accepted)
			}
		})
	}
}
