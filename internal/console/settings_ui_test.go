package console

import (
	"strings"
	"testing"
)

// Settings keeps one primary action (save) and presents fold actions as
// equally weighted secondary buttons with a short explanation above the form.
func TestSettingsPageStaticCopy(t *testing.T) {
	ts := newTS(t, true)
	page := ts.req("GET", "/", nil).Body.String()
	css := ts.req("GET", "/app.css", nil).Body.String()

	for _, fragment := range []string{
		`id="claimSettingsHint"`,
		`设备通过这个地址连接；邀请在有效时间内可用。`,
		`id="syncEdit" class="button secondary small"`,
		`id="updateRefresh" class="button secondary small"`,
		`id="syncCheck" class="button secondary small"`,
		`id="tokenCreateOpen" class="button secondary small"`,
	} {
		if !strings.Contains(page, fragment) {
			t.Errorf("index.html missing %q", fragment)
		}
	}
	if !strings.Contains(css, ".settings-card > .settings-intro") {
		t.Error("app.css missing .settings-intro")
	}
	// The settings card itself keeps the only primary button on the page.
	if strings.Count(page[strings.Index(page, `id="page-settings"`):strings.Index(page, `id="page-logs"`)], `class="button primary"`) != 1 {
		t.Error("settings page should keep exactly one primary button")
	}
}
