package homebrowser

import (
	"strings"
	"testing"
)

func TestPolicyAllowsOneOrigin(t *testing.T) {
	p, err := NewPolicy("HTTPS://Home.Example:443/start?q=1#info")
	if err != nil || p.StartURL() != "https://home.example/start?q=1#info" {
		t.Fatal("unexpected landing page", err)
	}
	for _, raw := range []string{
		p.StartURL(), "https://home.example", "https://HOME.EXAMPLE:443/",
		"https://home.example/资料/第%201页", "https://home.example/app?tab=2#route",
		"https://home.example/img/a.svg?size=small&v=1",
	} {
		if !p.Allows(raw) {
			t.Errorf("denied same origin %q", raw)
		}
	}
	for _, raw := range []string{
		"http://home.example:443/", "https://home.example:80/", "https://home.example:444/",
		"https://another.example/", "https://home.example.other.example/",
		"https://sub.home.example/", "https://other.example/?next=https://home.example/",
		"https://127.0.0.1/", "wss://home.example/socket",
		"/relative", "#local", "//home.example/page", "https:home.example",
	} {
		if p.Allows(raw) {
			t.Errorf("allowed outside origin or unresolved URL %q", raw)
		}
	}
}

func TestPolicyLocalAndCustomPorts(t *testing.T) {
	for _, tc := range []struct{ raw, start, allow, deny string }{
		{"http://127.0.0.1:80", "http://127.0.0.1/", "http://127.0.0.1/index", "http://localhost/"},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080/", "http://127.0.0.1:8080/app", "http://127.0.0.1/"},
		{"https://app.example:65535", "https://app.example:65535/", "https://app.example:65535/#route", "https://app.example:443/"},
	} {
		p, err := NewPolicy(tc.raw)
		if err != nil || p.StartURL() != tc.start || !p.Allows(p.StartURL()) || !p.Allows(tc.allow) || p.Allows(tc.deny) {
			t.Errorf("unexpected origin for %s: %v", tc.raw, err)
		}
	}
}

func TestPolicyRejectsAmbiguousURLs(t *testing.T) {
	p, err := NewPolicy("https://home.example/")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"", "https:///home.example/", "//home.example/", "https://", "https://?home.example",
		"file:///example", "javascript:void(0)", "data:text/html,ok", "about:blank",
		"blob:https://home.example/id", "chrome://version", "ftp://home.example/",
		"https://@home.example/", "https://other.example@home.example/",
		"https://home.example@other.example/", "https://home.example\\@other.example/",
		"https://home.example/%5cother", "https://home.example//other.example",
		"https://home.example/%2fother.example", "https://home.example/?q=%0d%0A",
		"https://home.example/%00", "https://home.example/%ff", "https://home.example/?q=%",
		"\thttps://home.example", "https://home.example/ ", "https://home.example/\u202e",
		"https://home.example/%E2%80%AE", "https://home.exa\nmple/", "https://home%2eexample/",
		"https://home.example./", "https://home..example/", "https://-home.example/",
		"https://home_example/", "https://xn--home.example/", "https://界.example/",
		"https://K.example/", "https://" + strings.Repeat("a", 64) + ".example/",
		"https://home.example:/", "https://home.example:0/", "https://home.example:0443/",
		"https://home.example:65536/", "https://home.example:+443/", "https://home.example:443:443/",
		"http://127.1/", "http://0177.0.0.1/", "http://2130706433/", "http://0x7f.0.0.1/",
		"http://[::1]/", "http://[::ffff:127.0.0.1]/",
	} {
		bad, err := NewPolicy(raw)
		if err == nil || bad.StartURL() != "" || bad.Allows(p.StartURL()) || p.Allows(raw) {
			t.Errorf("unsafe URL %q", raw)
		}
	}
}

func TestPolicyRejectsCredentialsWithoutEcho(t *testing.T) {
	var p Policy
	if p.Allows("https://home.example/") || p.StartURL() != "" {
		t.Fatal("uninitialized policy granted access")
	}
	_, err := NewPolicy("https://example:private-marker@home.example/")
	if err == nil || strings.Contains(err.Error(), "private-marker") {
		t.Fatal("credentials accepted or exposed in error")
	}
}
