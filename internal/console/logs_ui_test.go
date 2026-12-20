package console

import (
	"strings"
	"testing"
)

// The log page offers an explicit way to clear filters, and the mobile
// header keeps the navigation active state readable without the desktop bar.
func TestLogsAndMobileStaticCopy(t *testing.T) {
	ts := newTS(t, true)
	page := ts.req("GET", "/", nil).Body.String()
	js := ts.req("GET", "/app.js", nil).Body.String()
	css := ts.req("GET", "/app.css", nil).Body.String()

	for _, fragment := range []string{
		`id="logFilterClear"`,
		`清除筛选`,
		`class="log-filter-footer"`,
	} {
		if !strings.Contains(page, fragment) {
			t.Errorf("index.html missing %q", fragment)
		}
	}
	for _, fragment := range []string{
		`$("logFilterClear").hidden = !query`,
		`$("logFilterClear").addEventListener("click"`,
	} {
		if !strings.Contains(js, fragment) {
			t.Errorf("app.js missing %q", fragment)
		}
	}
	for _, fragment := range []string{
		".log-filter-footer",
		".nav-item.active::before { display: none; }",
	} {
		if !strings.Contains(css, fragment) {
			t.Errorf("app.css missing %q", fragment)
		}
	}
}
