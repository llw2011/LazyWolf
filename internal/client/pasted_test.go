package client

import (
	"strings"
	"testing"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/paths"
)

// Profile inputs that may receive a pasted claim link or code refuse it
// with a fixed message; ordinary typos are still repeated.
func TestPastedClaimNotEchoed(t *testing.T) {
	tok := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde"
	link := "https://192.168.210.188:7660/claim/" + tok
	code, err := claimuri.Build(link, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, code} {
		p0 := &Profile{Endpoints: []string{"127.0.0.1:51820"}}
		_, e1 := ParseForward(p)
		_, e2 := p0.RemoveForward(p)
		_, e3 := paths.Resolve(p)
		for i, err := range []error{ValidName(p), e1, e2, p0.RemoveEndpoint(p), CheckEndpoint(p), p0.AddEndpoint(p, false), e3} {
			if err == nil || !strings.Contains(err.Error(), "claim link or claim code") ||
				strings.Contains(err.Error(), tok[:12]) || strings.Contains(err.Error(), "192.168.210.188") {
				t.Errorf("check %d: %v", i, err)
			}
		}
	}
	p0 := &Profile{}
	if _, err := ParseForward("bogus"); err == nil || !strings.Contains(err.Error(), `forward "bogus"`) {
		t.Errorf("ParseForward typo: %v", err)
	}
	if err := p0.RemoveEndpoint("h:1"); err == nil || !strings.Contains(err.Error(), `endpoint "h:1" not found`) {
		t.Errorf("RemoveEndpoint typo: %v", err)
	}
	if _, err := p0.RemoveForward("8080"); err == nil || !strings.Contains(err.Error(), `forward "8080" not found`) {
		t.Errorf("RemoveForward typo: %v", err)
	}
}
