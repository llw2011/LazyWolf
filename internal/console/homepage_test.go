package console

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHomepageLinksPerInstallation(t *testing.T) {
	const site = "https://site.example:8443/lazywolf/home/"
	private := newTS(t, true, func(cfg *Config) {
		if err := os.WriteFile(filepath.Join(cfg.Store.Dir(), homepageFile), []byte("\uFEFF"+site+"\r\n"), 0600); err != nil {
			t.Fatal(err)
		}
	})
	generic := newTS(t, true)
	for _, ts := range []*tsrv{private, generic} {
		resp := ts.req("GET", "/", nil)
		page := resp.Body.String()
		if resp.Code != 200 || !strings.Contains(page, `id="login"`) || !strings.Contains(page, `href="#devices"`) {
			t.Fatal("login or navigation damaged")
		}
		if ts == private {
			if strings.Count(page, `href="`+site+`" target="_blank" rel="noopener noreferrer"`) != 2 {
				t.Fatal("missing configured login or navigation link")
			}
		} else if strings.Contains(page, "site-link") || strings.Contains(page, "/lazywolf/home/") {
			t.Fatal("unconfigured console must not present a download site")
		}
		if ts.req("GET", "/"+homepageFile, nil).Code != 404 {
			t.Fatal("site configuration served as an asset")
		}
	}
}

func TestHomepageFileValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, homepageFile)
	const site = "https://site.example/lazywolf/home/"
	if err := os.WriteFile(path, []byte(site), 0600); err != nil {
		t.Fatal(err)
	}
	if loadHomepage(dir) != site {
		t.Fatal("expected HTTPS site with default port")
	}
	for i, bad := range []string{
		"", "/lazywolf/home/", "javascript:alert(1)", "https://user@site.example/lazywolf/home/",
		"https://site.example/wrong", "http://site.example/lazywolf/home/", "https://site.example:65536/lazywolf/home/",
		site + "?q=1", site + "#", site + "\n" + site, strings.Repeat(" ", 513) + site,
		"https://site.example/lazywolf/%68ome/", "https://site.example:/lazywolf/home/",
	} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if loadHomepage(dir) != "" {
			t.Errorf("invalid site configuration accepted in case %d", i)
		}
	}
}
