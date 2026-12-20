package console

import (
	"strings"
	"testing"
)

// The console shell keeps one consistent page frame: a title, a one-line
// subtitle explaining the page, and a single navigation highlight that
// matches the desktop sidebar (brand tint + left bar, no heavy border).
func TestConsolePageFrameStaticCopy(t *testing.T) {
	ts := newTS(t, true)
	page := ts.req("GET", "/", nil).Body.String()
	js := ts.req("GET", "/app.js", nil).Body.String()
	css := ts.req("GET", "/app.css", nil).Body.String()

	if !strings.Contains(page, `id="pageSubtitle"`) {
		t.Error("index.html is missing the page subtitle slot")
	}
	for _, fragment := range []string{
		`function pageSubtitle(name)`,
		`$("pageSubtitle").textContent = pageSubtitle(page)`,
		`查看已加入的设备，邀请家人，或点卡片调整应用权限。`,
		`管理家里的应用，并选择允许访问的设备。`,
		`管理共享给设备的应用与授权。`,
		`连接地址、邀请有效期、中继、客户端更新与 AI 助手授权。`,
		`查看操作与连接记录，可按关键词、类别和日期筛选。`,
	} {
		if !strings.Contains(js, fragment) {
			t.Errorf("app.js missing %q", fragment)
		}
	}
	for _, fragment := range []string{
		".page-subtitle",
		".nav-item.active::before",
		"background: var(--kumo-brand-tint)",
	} {
		if !strings.Contains(css, fragment) {
			t.Errorf("app.css missing %q", fragment)
		}
	}
}
