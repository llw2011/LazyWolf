package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/ota"
	"lazywolf/internal/tlspin"
)

func TestOnlyTestShelfAndRememberTargetAfterGrantRemoval(t *testing.T) {
	c := new(check)
	c.profile.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.66.67.0/24")}
	shelf := devicecatalog.Service{ID: "svc_1234567890123456", Name: "TestShelf", VirtualIP: "10.66.67.2", Port: 80, Proto: "tcp"}
	catalog := func(services ...devicecatalog.Service) devicecatalog.Reply {
		return devicecatalog.Reply{ConnectPath: "enhanced", Services: services}
	}
	if c.authorize(catalog(), true) == nil || c.authorize(catalog(shelf, shelf), false) == nil {
		t.Fatal("accepted an untested denial or overbroad grant")
	}
	for _, change := range []func(*devicecatalog.Service){
		func(s *devicecatalog.Service) { s.Name = "Other" },
		func(s *devicecatalog.Service) { s.Port = 8080 },
		func(s *devicecatalog.Service) { s.Proto = "udp" },
		func(s *devicecatalog.Service) { s.Browser = true },
		func(s *devicecatalog.Service) { s.VirtualIP = "10.66.66.2" },
	} {
		other := shelf
		change(&other)
		if c.authorize(catalog(other), false) == nil {
			t.Fatal("accepted an out-of-scope service")
		}
	}
	if c.authorize(catalog(shelf), false) != nil || c.authorize(catalog(shelf), true) == nil ||
		c.authorize(catalog(), true) != nil || c.shelf != shelf {
		t.Fatal("revocation must remove the grant but retain the previous test target")
	}
	changed := shelf
	changed.VirtualIP = "10.66.67.3"
	if c.authorize(catalog(changed), false) == nil || c.authorize(catalog(shelf), false) != nil {
		t.Fatal("reconnect and restore must return to the same target")
	}
}

func TestRejectUnpinnedInputAndUnknownCommands(t *testing.T) {
	c := new(check)
	if err := c.claim(context.Background(), "https://127.0.0.1/claim/invalid"); err == nil || err.Error() != "invitation" {
		t.Fatal("expected a fixed error without the invitation")
	}
	if err := c.step(context.Background(), "invalid"); err == nil || err.Error() != "command" {
		t.Fatal("expected a fixed error without echoing input")
	}
}

func TestRelayCheckManualAndQR(t *testing.T) {
	const addr = "127.0.0.1:39744"
	token := strings.Repeat("a", claimclient.TokenLen)
	link := "https://" + addr + "/claim/" + token
	pin := strings.Repeat("ab", 32)
	code, err := claimuri.Build(link, pin)
	if err != nil {
		t.Fatal("bad test invitation")
	}
	manual := "MANUAL " + link + " " + pin
	for _, line := range []string{code, manual} {
		l, p, err := parseInvitation(line, addr)
		if err != nil || l.Host != addr || p.String() != pin {
			t.Fatal("failed to parse pinned invitation")
		}
		if _, _, err := parseInvitation(line, "127.0.0.1:39743"); err == nil {
			t.Fatal("accepted the control address")
		}
	}
	for _, line := range []string{link, "MANUAL " + link, manual + " extra", "MANUAL " + code + " " + pin,
		strings.Replace(manual, pin, strings.Repeat("0", 64), 1), strings.Replace(manual, "https:", "http:", 1)} {
		if _, _, err := parseInvitation(line, addr); err == nil || strings.Contains(err.Error(), token) {
			t.Fatal("accepted or echoed an invalid invitation")
		}
	}
}

func updateFixture(t *testing.T, handle http.HandlerFunc) *check {
	t.Helper()
	srv := httptest.NewTLSServer(handle)
	t.Cleanup(srv.Close)
	c := &check{addr: srv.Listener.Addr().String(), pin: tlspin.Of(srv.Certificate())}
	c.profile.APIPrefix = "/lazywolf"
	c.profile.DeviceID = "dev_0123456789abcdef"
	c.profile.ServerPublicKey[0] = 1
	c.profile.PresharedKey[0] = 2
	t.Cleanup(c.profile.Zero)
	return c
}

func TestRelayCheckNoUpdateRequiresAuthorizedEmptyResponses(t *testing.T) {
	var win, android atomic.Int32
	var revoked atomic.Bool
	c := updateFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" || r.Header.Get(devicecatalog.DeviceHeader) == "" {
			t.Error("device authentication missing")
		}
		switch r.URL.Path {
		case "/lazywolf/api/device/updates/" + ota.Windows:
			win.Add(1)
		case "/lazywolf/api/device/updates/" + ota.Android:
			android.Add(1)
		default:
			t.Error("unexpected update path")
		}
		if revoked.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	for _, step := range []string{"NOUPDATE", "NOWINDOWS", "NOANDROID"} {
		if err := c.step(t.Context(), step); err != nil {
			t.Fatal(err)
		}
	}
	if win.Load() != 2 || android.Load() != 2 || c.step(t.Context(), "WINDOWS") == nil {
		t.Fatal("wrong platforms or missing release accepted")
	}
	revoked.Store(true)
	if c.step(t.Context(), "NOUPDATE") == nil {
		t.Fatal("device denial treated as an unpublished release")
	}
}

func TestRelayCheckExpectedDigest(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	m := ota.Manifest{SHA256: digest}
	if matchesRelease(m, "") || matchesRelease(m, strings.Repeat("ab", 31)+"ac") || !matchesRelease(m, strings.ToUpper(digest)) {
		t.Fatal("expected an explicit matching digest")
	}
	m.Rollback = true
	if matchesRelease(m, digest) {
		t.Fatal("accepted a rollback release")
	}
}

func TestRelayCheckPublishedReleaseFixtures(t *testing.T) {
	run := flag.Lookup("test.run")
	if os.Getenv("LAZYWOLF_OTA_FIXTURES") != "1" || run == nil || run.Value.String() == "" {
		t.Skip("requires focused signed fixture test")
	}
	for _, tc := range []struct {
		dir, command, product string
	}{{"desktop", "WINDOWS", ota.Windows}, {"android", "ANDROID", ota.Android}} {
		t.Run(tc.command, func(t *testing.T) {
			files, err := filepath.Glob(filepath.Join("..", "..", "..", "artifacts", "releases", tc.dir, "*", tc.product+".lwupdate"))
			if err != nil || len(files) != 1 {
				t.Fatal("expected one current signed release")
			}
			f, err := os.Open(files[0])
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.Close() })
			signed, offset, err := ota.Inspect(f, tc.product)
			want := signed.Manifest
			if err != nil || want.Rollback || want.Version != filepath.Base(filepath.Dir(files[0])) {
				t.Fatal("signed release did not match acceptance baseline")
			}
			stage := t.TempDir()
			for _, key := range []string{"TMP", "TEMP", "TMPDIR"} {
				t.Setenv(key, stage)
			}
			var corrupt atomic.Bool
			c := updateFixture(t, func(w http.ResponseWriter, r *http.Request) {
				check := "/lazywolf/api/device/updates/" + want.Product
				switch r.URL.Path {
				case check:
					_ = json.NewEncoder(w).Encode(signed)
				case check + "/" + want.SHA256:
					w.Header().Set("Content-Length", strconv.FormatInt(want.Size, 10))
					start := offset
					if corrupt.Load() {
						start--
					}
					_, _ = io.Copy(w, io.NewSectionReader(f, start, want.Size))
				default:
					t.Error("wrong update route")
					http.NotFound(w, r)
				}
			})
			c.hashes = map[string]string{tc.product: strings.Repeat("0", 64)}
			if err := c.step(t.Context(), tc.command); err == nil || err.Error() != "update-unexpected-release" {
				t.Fatal("did not reject unexpected signed release")
			}
			c.hashes[tc.product] = want.SHA256
			for _, bad := range []bool{false, true} {
				corrupt.Store(bad)
				err := c.step(t.Context(), tc.command)
				if (err != nil) != bad {
					t.Fatalf("unexpected download outcome for corrupt=%t: %v", bad, err)
				}
				if files, err := os.ReadDir(stage); err != nil || len(files) != 0 {
					t.Fatal("download staging not empty")
				}
			}
		})
	}
}
