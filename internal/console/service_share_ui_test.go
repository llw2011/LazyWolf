package console

import (
	"strings"
	"testing"
)

// The services page labels pending share requests, uses one grant vocabulary
// across device and service dialogs, and keeps one primary action per row.
func TestServiceShareStaticCopy(t *testing.T) {
	ts := newTS(t, true)
	page := ts.req("GET", "/", nil).Body.String()
	js := ts.req("GET", "/app.js", nil).Body.String()
	css := ts.req("GET", "/app.css", nil).Body.String()

	for _, fragment := range []string{
		`id="shareRequestsHeading"`,
		`待处理的共享申请`,
		`id="shareRequestCount"`,
		`<h2>允许访问的设备 <span id="serviceGrantState"`,
		`id="serviceGrantHint"`,
		`打开或关闭开关后立即生效，不需要再保存。`,
		`id="addServiceIntro"`,
		`先选类型并填好地址，再决定哪些设备可以使用。`,
	} {
		if !strings.Contains(page, fragment) {
			t.Errorf("index.html missing %q", fragment)
		}
	}
	for _, fragment := range []string{
		`$("shareRequestsHeading").hidden = !requests.length`,
		`$("shareRequestCount").textContent = requests.length`,
		`const canOpen = assigned && !windowOnly`,
		`const manageLabel =`,
	} {
		if !strings.Contains(js, fragment) {
			t.Errorf("app.js missing %q", fragment)
		}
	}
	if !strings.Contains(css, ".section-heading") {
		t.Error("app.css missing .section-heading")
	}
}
