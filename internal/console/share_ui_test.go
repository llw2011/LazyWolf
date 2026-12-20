package console

import (
	"strings"
	"testing"
)

func TestShippedAppSharingDialogs(t *testing.T) {
	ts := newTS(t, true)
	page := ts.req("GET", "/", nil).Body.String()
	js := ts.req("GET", "/app.js", nil).Body.String()
	for _, id := range []string{
		"appsNavLabel", "directImpact", "newServiceProvider", "newServiceHostField",
		"newServiceRecipients", "newServiceSelection", "newServiceSubmit", "serviceRecipients",
		"serviceProvider", "serviceAdvanced", "serviceGrantError", "desktopMigration", "publishDesktop",
	} {
		if strings.Count(page, "id=\""+id+"\"") != 1 || !strings.Contains(js, "\""+id+"\"") {
			t.Errorf("missing or unbound app sharing control %s", id)
		}
	}
	for _, text := range []string{"我的设备", "家里的应用", "共享的应用", "选择设备", "复制 SSH 命令", "更改立即生效"} {
		if !strings.Contains(page+js, text) {
			t.Errorf("missing app sharing action or status %q", text)
		}
	}
	for _, stale := range []string{"加入的设备可以互访", "添加后，在设备卡片里勾选谁能访问", "点进设备卡片即可开启权限"} {
		if strings.Contains(page+js, stale) {
			t.Errorf("ambiguous access instruction still shipped: %s", stale)
		}
	}
}
