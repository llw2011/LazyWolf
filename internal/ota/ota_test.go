package ota

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/tlspin"
)

func fixture(t *testing.T, product string) (Signed, ed25519.PublicKey, []byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := bytes.Repeat([]byte("fixture"), 86000)
	src, err := os.CreateTemp(t.TempDir(), "src")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err = src.Write(b); err != nil {
		t.Fatal(err)
	}
	m := Manifest{Product: product, Version: "1.2.3", Code: 1002003}
	if product == Android {
		m.Code = 88
	}
	var out bytes.Buffer
	s, err := Pack(&out, src, m, key)
	if err != nil {
		t.Fatal(err)
	}
	return s, pub, b, out.Bytes()
}

func TestOTAPackageTrustAndFormat(t *testing.T) {
	if len(ReleaseKey()) != ed25519.PublicKeySize {
		t.Fatal("missing release public key")
	}
	for _, v := range []string{"0.0.0", "1.2", "-1.0.0", "001.2.3", "1.2.1000", "1.2.3-dev"} {
		if WindowsCode(v) != 0 {
			t.Error("accepted", v)
		}
	}
	s, key, payload, bundle := fixture(t, Windows)
	if !Newer(s, "1.2.2") || Newer(s, "1.2.3") || Newer(s, "1.3.0") || Newer(s, "") {
		t.Fatal("version ordering")
	}
	if Verify(s, Windows) == nil || s.verify(Android, key) == nil {
		t.Fatal("accepted wrong signer or target")
	}
	altered := s
	altered.Signature += "\n"
	if altered.verify(Windows, key) == nil {
		t.Fatal("noncanonical signature accepted")
	}
	altered = s
	altered.Manifest.Rollback = true
	if Newer(altered, "1.2.2") {
		t.Fatal("legacy rollback bundle offered as an upgrade")
	}
	if altered.verify(Windows, key) == nil {
		t.Fatal("rollback flag is unsigned")
	}
	original, _ := json.Marshal(s)
	for _, data := range [][]byte{append([]byte(`{"extra":0,`), original[1:]...), append([]byte(`{"signature":"x",`), original[1:]...), bytes.Repeat([]byte(" "), maxHeader+1)} {
		if _, err := decode(data, Windows, key); err == nil {
			t.Fatal("noncanonical manifest")
		}
	}
	file := filepath.Join(t.TempDir(), "test.lwupdate")
	inspect := func(b []byte) error {
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		got, n, err := InspectWithKey(f, Windows, key)
		if err == nil && (got != s || !bytes.Equal(b[n:], payload)) {
			t.Fatal("payload mismatch")
		}
		return err
	}
	if err := inspect(bundle); err != nil {
		t.Fatal(err)
	}
	for _, corrupt := range [][]byte{bundle[:8], bundle[:len(bundle)-1], append(bytes.Clone(bundle), 0)} {
		if inspect(corrupt) == nil {
			t.Fatal("malformed size")
		}
	}
	for _, i := range []int{0, 8, 22, len(bundle) - 1} {
		corrupt := bytes.Clone(bundle)
		corrupt[i] ^= 1
		if inspect(corrupt) == nil {
			t.Fatal("modified bundle accepted", i)
		}
	}
}

func TestOTAAuthenticatedClientAndProgress(t *testing.T) {
	const id = "dev_0123456789abcdef"
	server, psk := keys.PublicKey{1}, keys.PresharedKey{2}
	token, _ := devicecatalog.DeriveToken(psk, server, id)
	for _, mode := range []string{"ok", "wrongDigest", "short", "cancel", "redirect", "revoked", "empty", "wrongKey", "wrongPin"} {
		t.Run(mode, func(t *testing.T) {
			s, key, data, _ := fixture(t, Android)
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(devicecatalog.DeviceHeader) != id || r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) {
					t.Error("missing device auth")
					w.WriteHeader(401)
					return
				}
				if strings.HasPrefix(r.URL.Path, "/api/") {
					http.NotFound(w, r)
					return
				}
				path := "/lazywolf/api/device/updates/" + Android
				switch r.URL.Path {
				case path:
					switch mode {
					case "redirect":
						http.Redirect(w, r, "/should-never-follow", 302)
					case "revoked":
						w.WriteHeader(403)
					case "empty":
						w.WriteHeader(204)
					default:
						_ = json.NewEncoder(w).Encode(s)
					}
				case path + "/" + s.Manifest.SHA256:
					payload := bytes.Clone(data)
					if mode == "wrongDigest" {
						payload[10] ^= 1
					}
					w.Header().Set("Content-Length", strconv.Itoa(len(data)))
					if mode == "short" {
						payload = payload[:len(payload)/2]
					}
					_, _ = w.Write(payload)
				default:
					t.Error("unexpected request")
					w.WriteHeader(404)
				}
			}))
			defer ts.Close()
			pin := tlspin.Of(ts.Certificate())
			if mode == "wrongPin" {
				pin[0] ^= 1
			}
			src, err := NewSource(ts.URL, "", id, pin.String(), server, psk)
			if err != nil {
				t.Fatal(err)
			}
			defer src.Clear()
			if mode == "wrongKey" {
				key = ReleaseKey()
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got, err := check(ctx, src, Android, key)
			if want := map[string]error{"redirect": ErrUnavailable, "wrongPin": ErrUnavailable, "wrongKey": ErrInvalid, "revoked": ErrAuth, "empty": ErrNoUpdate}[mode]; want != nil {
				if !errors.Is(err, want) {
					t.Fatalf("check %v; want %v", err, want)
				}
				return
			}
			if err != nil || got != s {
				t.Fatalf("check %v", err)
			}
			dir := t.TempDir()
			var events []int64
			result, err := download(ctx, src, got, dir, func(n, total int64) {
				if total != int64(len(data)) || n > total || len(events) > 0 && n <= events[len(events)-1] {
					t.Error("progress sequence")
				}
				events = append(events, n)
				if mode == "cancel" && n > 0 {
					cancel()
				}
			}, key)
			if len(events) < 2 || events[0] != 0 {
				t.Fatal("missing byte progress")
			}
			done := events[len(events)-1] == int64(len(data))
			if mode == "ok" {
				b, e := os.ReadFile(result)
				if err != nil || e != nil || !bytes.Equal(b, data) || !strings.HasSuffix(result, ".apk") || !done || len(events) < 3 {
					t.Fatalf("download %v; read %v", err, e)
				}
			} else {
				files, e := os.ReadDir(dir)
				if e != nil || len(files) > 0 || err == nil || done || result != "" {
					t.Fatal("failed download left data or reported completion")
				}
			}
		})
	}
}
