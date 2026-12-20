package store

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// downgrade rewrites a current state.json as an older schema version (by
// dropping the fields that version does not define).
func downgrade(t *testing.T, data []byte, version int) []byte {
	t.Helper()
	out := withoutRelaySettings(data)
	out = regexp.MustCompile(`,\s*"deleted_devices": \[\]`).ReplaceAll(out, nil)
	out = regexp.MustCompile(`,\s*"agent_tokens": \[\]`).ReplaceAll(out, nil)
	out = regexp.MustCompile(`,\s*"folder_proposals": \[\]`).ReplaceAll(out, nil)
	out = regexp.MustCompile(`,\s*"claim_ttl_minutes": \d+`).ReplaceAll(out, nil)
	out = regexp.MustCompile(`,\s*"claims": \[\]`).ReplaceAll(out, nil)
	cur := []byte(`"version": ` + strconv.Itoa(SchemaVersion) + `,`)
	if !bytes.Contains(out, cur) || bytes.Contains(out, []byte("claim")) {
		t.Fatalf("cannot downgrade state (claims present?)")
	}
	return bytes.Replace(out, cur, []byte(`"version": `+strconv.Itoa(version)+`,`), 1)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func claimStore(t *testing.T) (*Store, string, *clock) {
	t.Helper()
	s, dir := open(t)
	c := &clock{t: time.Date(2026, 10, 25, 4, 0, 0, 0, time.UTC)}
	s.now = c.now
	set := s.Settings()
	set.Endpoint = "vpn.example.com:51888"
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	return s, dir, c
}

func token(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func TestMigrateV3(t *testing.T) {
	s, dir := open(t)
	mustDevice(t, s, "pc", false)
	path := filepath.Join(dir, FileName)
	data, _ := os.ReadFile(path)
	v3 := downgrade(t, data, 3)
	if err := os.WriteFile(path, v3, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := Inspect(dir); r.StateErr != nil || r.SchemaOnDisk != 3 || r.OpenClaims != 0 {
		t.Fatalf("Inspect: %+v", r)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(s2.Warnings(), "\n"); !strings.Contains(w, "v3 to v12 (adds claims, endpoint and claim TTL, deleted-device tombstones, agent access tokens, control-token device and service allowlists, authorized folder apps, relay mode and listen settings, connect path (direct or enhanced), invitation purpose and approvals;") {
		t.Errorf("no migration warning: %q", w)
	}
	if got := s2.Settings(); got.ClaimTTLMinutes != DefaultClaimTTLMinutes || got.Endpoint != "" {
		t.Errorf("settings after migration: %+v", got)
	}

	// A v3 file must not carry v4 fields.
	for _, bad := range [][]byte{
		bytes.Replace(v3, []byte(`"service_cidr"`), []byte(`"claim_ttl_minutes": 15, "service_cidr"`), 1),
		bytes.Replace(v3, []byte(`"service_cidr"`), []byte(`"endpoint": "a.b:1", "service_cidr"`), 1),
	} {
		if bytes.Equal(bad, v3) {
			t.Fatal("replace failed")
		}
		if err := os.WriteFile(path, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
			t.Errorf("v3 with v4 fields: %v", err)
		}
	}
}

func TestEndpointValidation(t *testing.T) {
	for ep, ok := range map[string]bool{
		"vpn.example.com:51888": true, "1.2.3.4:1": true, "[2001:db8::1]:51888": true, "localhost:65535": true,
		"": false, "vpn.example.com": false, "vpn.example.com:0": false, "vpn.example.com:65536": false,
		"vpn.example.com:01": false, "0.0.0.0:51888": false, "[fe80::1%eth0]:1": false, "bad_host:1": false,
		"-a.com:1": false, "a..b:1": false, "a b:1": false, "2001:db8::1:51888": false, "host:port": false,
		"x.com:1\n": false,
	} {
		if err := ValidateEndpoint(ep); (err == nil) != ok {
			t.Errorf("ValidateEndpoint(%q) = %v, want ok=%v", ep, err, ok)
		}
	}
	s, _ := open(t)
	set := s.Settings()
	for _, ttl := range []int{0, -1, MaxClaimTTLMinutes + 1} {
		bad := set
		bad.ClaimTTLMinutes = ttl
		if err := s.UpdateSettings(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("TTL %d accepted", ttl)
		}
	}
	set.Endpoint = "nope"
	if err := s.UpdateSettings(set); !errors.Is(err, ErrInvalid) {
		t.Error("bad endpoint accepted")
	}
}

func TestSetEndpointIfEmpty(t *testing.T) {
	s, _ := open(t)
	applied, changed, err := s.SetEndpointIfEmpty("family.example.net:51888")
	if err != nil || !changed || applied != "family.example.net:51888" || s.Settings().Endpoint != applied {
		t.Fatalf("first fill: applied=%q changed=%v err=%v", applied, changed, err)
	}
	applied, changed, err = s.SetEndpointIfEmpty("other.example.net:51888")
	if err != nil || changed || applied != "family.example.net:51888" || s.Settings().Endpoint != applied {
		t.Fatalf("must not overwrite: applied=%q changed=%v err=%v", applied, changed, err)
	}
	if _, _, err := s.SetEndpointIfEmpty("bad"); err != nil {
		t.Fatalf("existing value rejected a later bad suggestion: %v", err)
	}
}

func TestClaimLifecycle(t *testing.T) {
	s, dir, clk := claimStore(t)
	d := mustDevice(t, s, "laptop", false)
	tok := token(t)
	c, err := s.CreateClaim(d.ID, ClaimLink, HashClaimToken(tok), "192.168.1.5")
	if err != nil {
		t.Fatal(err)
	}
	if c.Status(clk.now()) != ClaimOpen || !c.ExpiresAt.Equal(clk.now().Add(15*time.Minute)) {
		t.Fatalf("claim %+v", c)
	}
	if _, err := s.ConsumeLinkClaim(HashClaimToken(token(t)), randKey(t), "x"); !errors.Is(err, ErrClaimUnknown) {
		t.Fatalf("wrong token: %v", err)
	}
	if _, err := s.ConsumeQRClaim(c.ID, randKey(t), "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("QR consume of a link claim: %v", err)
	}
	if _, err := s.ConsumeLinkClaim(HashClaimToken(tok), "not a key", "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad key: %v", err)
	}
	pub := randKey(t)
	dl, err := s.ConsumeLinkClaim(HashClaimToken(tok), pub, "192.168.1.7")
	if err != nil {
		t.Fatal(err)
	}
	if dl.PSK.IsZero() || dl.Device.Status != StatusActive || dl.Device.PublicKey != pub || dl.Settings.Endpoint == "" ||
		dl.ServerPublicKey != s.ServerPublicKey() || dl.Claim.UsedFrom != "192.168.1.7" {
		t.Fatalf("delivery: device %+v claim %+v", dl.Device, dl.Claim)
	}
	if psk, _ := s.DevicePSK(d.ID); psk != dl.PSK {
		t.Fatal("delivered PSK differs from the stored one")
	}
	dl.PSK.Zero()
	if got, _ := s.Device(d.ID); got.Status != StatusActive || got.PublicKey != pub {
		t.Fatalf("device %+v", got)
	}
	if _, err := s.ConsumeLinkClaim(HashClaimToken(tok), randKey(t), "x"); !errors.Is(err, ErrClaimUsed) {
		t.Fatalf("second consume: %v", err)
	}
	if _, err := s.RevokeClaim(c.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoke used: %v", err)
	}
	if _, err := s.CreateClaim(d.ID, ClaimQR, "", "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("claim for an active device: %v", err)
	}

	// Persisted: only the hash is on disk, and the used state survives.
	data, _ := os.ReadFile(filepath.Join(dir, FileName))
	if bytes.Contains(data, []byte(tok)) || !bytes.Contains(data, []byte(HashClaimToken(tok))) {
		t.Fatal("state.json must hold the token hash, not the token")
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s2.Claim(c.ID); got.UsedAt == nil {
		t.Fatal("used claim reopened as unused")
	}
}

func TestRelayClaimRequiresLiveEnhancedSettings(t *testing.T) {
	s, _ := open(t)
	d := mustDevice(t, s, "relay-only", false)
	hash, pub := HashClaimToken(token(t)), randKey(t)
	if _, err := s.CreateRelayClaim(d.ID, hash, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("direct-only settings accepted a relay claim")
	}
	set := s.Settings()
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRelayClaim(d.ID, hash, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("relay claim accepted without a relay credential")
	}
	secret, err := s.EnsureRelaySecret()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	if _, err := s.CreateClaim(d.ID, ClaimLink, hash, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("an ordinary invitation bypassed the endpoint requirement")
	}
	if _, err := s.CreateClaim(d.ID, ClaimQR, "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("a QR config bypassed the endpoint requirement")
	}
	if _, err := s.CreateRelayClaim(d.ID, hash, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeLinkClaim(hash, pub, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("ordinary consumption bypassed the endpoint requirement")
	}
	set.ConnectPath = ConnectPathDirect
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if _, key, err := s.ConsumeRelayClaim(hash, pub, ""); !errors.Is(err, ErrInvalid) || key != nil {
		t.Fatal("relay consumption continued after disabling enhanced mode")
	}
	set.ConnectPath = ConnectPathEnhanced
	if err := s.UpdateSettings(set); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRelaySecret(nil); err != nil {
		t.Fatal(err)
	}
	if _, key, err := s.ConsumeRelayClaim(hash, pub, ""); !errors.Is(err, ErrInvalid) || key != nil {
		t.Fatal("relay consumption continued after clearing the credential")
	}
	if err := s.SetRelaySecret(secret); err != nil {
		t.Fatal(err)
	}
	dl, key, err := s.ConsumeRelayClaim(hash, pub, "")
	if err != nil {
		t.Fatal(err)
	}
	defer dl.PSK.Zero()
	defer clear(key)
	if !bytes.Equal(key, secret) || dl.Settings.Endpoint != "" || dl.Device.Status != StatusActive {
		t.Fatal("incorrect relay-only delivery")
	}
	if _, key, err := s.ConsumeRelayClaim(hash, pub, ""); !errors.Is(err, ErrClaimUsed) || key != nil {
		t.Fatal("relay invitation replayed")
	}
}

func TestClaimExpirySupersedeRevoke(t *testing.T) {
	s, _, clk := claimStore(t)
	d := mustDevice(t, s, "phone", false)
	tok := token(t)
	if _, err := s.CreateClaim(d.ID, ClaimLink, HashClaimToken(tok), ""); err != nil {
		t.Fatal(err)
	}
	clk.add(15 * time.Minute)
	if _, err := s.ConsumeLinkClaim(HashClaimToken(tok), randKey(t), "x"); !errors.Is(err, ErrClaimExpired) {
		t.Fatalf("expired: %v", err)
	}
	if got, _ := s.Device(d.ID); got.Status != StatusPending {
		t.Fatal("expired claim activated the device")
	}

	// A new claim supersedes the open one.
	t1, t2 := token(t), token(t)
	c1, _ := s.CreateClaim(d.ID, ClaimLink, HashClaimToken(t1), "")
	c2, err := s.CreateClaim(d.ID, ClaimQR, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeLinkClaim(HashClaimToken(t1), randKey(t), "x"); !errors.Is(err, ErrClaimRevoked) {
		t.Fatalf("superseded: %v", err)
	}
	if n := OpenClaims(s.Claims(), clk.now()); n != 1 {
		t.Fatalf("open claims %d", n)
	}
	if got, err := s.RevokeClaim(c2.ID); err != nil || got.Status(clk.now()) != ClaimRevoked {
		t.Fatalf("revoke: %+v %v", got, err)
	}
	if _, err := s.ConsumeQRClaim(c2.ID, randKey(t), "x"); !errors.Is(err, ErrClaimRevoked) {
		t.Fatalf("revoked QR: %v", err)
	}
	if _, err := s.RevokeClaim(c1.ID); err != nil { // closed: no-op
		t.Fatal(err)
	}

	// Revoking the device revokes its open claim.
	if _, err := s.CreateClaim(d.ID, ClaimLink, HashClaimToken(t2), ""); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeLinkClaim(HashClaimToken(t2), randKey(t), "x"); !errors.Is(err, ErrClaimRevoked) {
		t.Fatalf("after device revoke: %v", err)
	}
	if n := OpenClaims(s.Claims(), clk.now()); n != 0 {
		t.Fatalf("open claims %d", n)
	}

	// Closed claims are pruned after a week, on the next create.
	clk.add(8 * 24 * time.Hour)
	d2 := mustDevice(t, s, "tablet", false)
	if _, err := s.CreateClaim(d2.ID, ClaimQR, "", ""); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Claims()); n != 1 {
		t.Fatalf("%d claims after pruning", n)
	}
}

func TestClaimNeedsEndpoint(t *testing.T) {
	s, _ := open(t)
	d := mustDevice(t, s, "pc", false)
	if _, err := s.CreateClaim(d.ID, ClaimQR, "", ""); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "endpoint") {
		t.Fatalf("no endpoint: %v", err)
	}
	if _, err := s.CreateClaim("dev_none", ClaimQR, "", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
}

func TestConcurrentConsume(t *testing.T) {
	s, _, _ := claimStore(t)
	d := mustDevice(t, s, "pc", false)
	tok := token(t)
	if _, err := s.CreateClaim(d.ID, ClaimLink, HashClaimToken(tok), ""); err != nil {
		t.Fatal(err)
	}
	var ok, used atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		pub := randKey(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			dl, err := s.ConsumeLinkClaim(HashClaimToken(tok), pub, "x")
			switch {
			case err == nil:
				dl.PSK.Zero()
				ok.Add(1)
			case errors.Is(err, ErrClaimUsed):
				used.Add(1)
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || used.Load() != 49 {
		t.Fatalf("%d succeeded, %d saw used", ok.Load(), used.Load())
	}
}
