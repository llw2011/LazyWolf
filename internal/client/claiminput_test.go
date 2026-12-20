package client

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/secret"
	"lazywolf/internal/tlspin"
)

const testToken = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd" + "e"

func TestResolveClaimInput(t *testing.T) {
	pinHex := strings.Repeat("0a", 32)
	pin, _ := tlspin.Parse(pinHex)
	other := strings.Repeat("ab", 32)
	link := "https://192.168.210.188:7660/claim/" + testToken
	code, err := claimuri.Build(link, pinHex)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, in, pin string
		ok            bool
		is            error
		want          string
	}{
		{"link+pin", link, pinHex, true, nil, ""},
		{"link+pin upper", "  " + link + "\n", strings.ToUpper(pinHex), true, nil, ""},
		{"link no pin", link, "", false, ErrNoPin, "needs -tls-spki-sha256"},
		{"link zero pin", link, strings.Repeat("0", 64), false, ErrNoPin, "all-zero"},
		{"code", code, "", true, nil, ""},
		{"code spaces", " \t" + code + "\r\n", "  ", true, nil, ""},
		{"code same pin", code, strings.ToUpper(pinHex), true, nil, ""},
		{"code other pin", code, other, false, ErrPinConflict, "code " + pinHex + ", flag " + other},
		{"code bad pin", code, "nothex", false, ErrBadPinFlag, "-tls-spki-sha256 value is not a valid pin"},
		{"code zero pin", code, strings.Repeat("0", 64), false, ErrBadPinFlag, "not a valid pin (all zero)"},
		{"code short pin", code, pinHex[:10], false, ErrBadPinFlag, "leave the flag out"},
		{"upper prefix", strings.Replace(code, "lazywolf://claim?", "LAZYWOLF://CLAIM?", 1), pinHex, true, nil, ""},
		{"mixed prefix", strings.Replace(code, "lazywolf://claim?", "LazyWolf://Claim?", 1), "", true, nil, ""},
		{"upper query", strings.ToUpper(code), "", false, claimuri.ErrInvalid, "claim code"},
		{"upper key", strings.Replace(code, "&spki=", "&SPKI=", 1), "", false, claimuri.ErrInvalid, "unknown parameter"},
		{"bad version", strings.Replace(code, "v=1", "v=2", 1), "", false, claimuri.ErrInvalid, "unsupported version"},
		{"no spki", strings.Split(code, "&spki=")[0], "", false, claimuri.ErrInvalid, "parameters"},
		{"zero spki", strings.Replace(code, pinHex, strings.Repeat("0", 64), 1), "", false, claimuri.ErrInvalid, "spki"},
		{"ipv6 link", "lazywolf://claim?v=1&u=" + url.QueryEscape("https://[fd00::5]:7660/claim/"+testToken) + "&spki=" + pinHex, "", false, claimuri.ErrInvalid, ""},
		{"idn link", "lazywolf://claim?v=1&u=" + url.QueryEscape("https://wölf.lan:7660/claim/"+testToken) + "&spki=" + pinHex, "", false, claimuri.ErrInvalid, ""},
		{"http link", "lazywolf://claim?v=1&u=" + url.QueryEscape("http://192.168.210.188:7660/claim/"+testToken) + "&spki=" + pinHex, "", false, claimuri.ErrInvalid, ""},
		{"too long", code + "&" + strings.Repeat("x", claimuri.MaxLen), "", false, claimuri.ErrInvalid, "longer than"},
	} {
		gotLink, gotPin, err := ResolveClaimInput(c.in, c.pin)
		if err != nil && strings.Contains(err.Error(), testToken) {
			t.Fatalf("%s: error leaks the token: %v", c.name, err)
		}
		if c.ok {
			if err != nil || gotLink != link || gotPin != pin {
				t.Fatalf("%s: %q %s %v", c.name, gotLink, gotPin, err)
			}
			continue
		}
		if err == nil || gotLink != "" || !gotPin.IsZero() || !errors.Is(err, c.is) || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: link %q pin %s err %v", c.name, gotLink, gotPin, err)
		}
	}
	// A link or code pasted into -tls-spki-sha256, on both input paths:
	// refused, and the error repeats neither the token nor the input.
	for _, in := range []string{link, code} {
		for _, pinText := range []string{link, code, " " + code + " ", strings.Replace(code, "lazywolf://claim?", "LAZYWOLF://CLAIM?", 1)} {
			_, _, err := ResolveClaimInput(in, pinText)
			want := ErrBadPinFlag
			if in == link {
				want = ErrNoPin
			}
			if !errors.Is(err, want) {
				t.Fatalf("pasted pin (input %.10s): %v", in, err)
			}
			msg := err.Error()
			if strings.Contains(msg, testToken) || strings.Contains(msg, testToken[:12]) || strings.Contains(msg, strings.TrimSpace(pinText)) || strings.Contains(msg, "192.168.210.188") {
				t.Fatalf("pasted pin echoed: %v", err)
			}
		}
	}
	if _, err := ParseClaimPin(code); !errors.Is(err, ErrNoPin) || strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), code) {
		t.Fatalf("ParseClaimPin(code): %v", err)
	}
	if !IsClaimURI(" LazyWolf://x") || IsClaimURI(link) || IsClaimURI("lazywolf") {
		t.Fatal("IsClaimURI")
	}
}

// TestClaimFromCode claims through a lazywolf://claim code (pin taken
// from its spki), as the CLI does; a conflicting or broken code is
// refused before any connection.
func TestClaimFromCode(t *testing.T) {
	if !secret.Supported() {
		t.Skip("DPAPI not available")
	}
	r := newKeyRig(t)
	code, err := claimuri.Build(r.link(), r.pin.String())
	if err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	for _, c := range []struct{ in, pin string }{
		{code, otherPin(t).String()},
		{strings.Replace(code, "v=1", "v=9", 1), ""},
		{r.link(), ""},
	} {
		link, _, err := ResolveClaimInput(c.in, c.pin)
		noKeyRigToken(t, r, err)
		if err == nil || link != "" {
			t.Fatal("refused input resolved")
		}
	}
	if gets, posts, _ := r.counts(); gets+posts != 0 {
		t.Fatalf("refused inputs reached the console: GET %d, POST %d", gets, posts)
	}
	if ents, _ := os.ReadDir(data); len(ents) != 0 {
		t.Fatalf("refused inputs left files: %v", ents)
	}
	link, pin, err := ResolveClaimInput(code, "")
	if err != nil || link != r.link() || pin != r.pin {
		t.Fatalf("resolve: %v", err)
	}
	res, err := Claim(context.Background(), data, "home", link, pin, ClaimOptions{})
	noKeyRigToken(t, r, err)
	if err != nil {
		t.Fatal(err)
	}
	if !res.ClientKey || res.Profile.ConsoleSPKISHA256 != r.pin.String() || strings.Contains(res.Link, r.token) {
		t.Fatalf("result %+v", res)
	}
	if gets, posts, _ := r.counts(); gets != 1 || posts != 1 {
		t.Fatalf("GET %d, POST %d", gets, posts)
	}
}
