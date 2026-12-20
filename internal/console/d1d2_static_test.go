package console

import (
	"net/http"
	"strings"
	"testing"
)

// The revoked-device delete entry and the log filter are shipped in the
// static assets: the UI must offer both, keep the old "revoke only" copy
// out, and never render records as HTML.
func TestD1D2StaticCopy(t *testing.T) {
	ts := newTS(t, true)
	page := ts.req("GET", "/", nil).Body.String()
	js := ts.req("GET", "/app.js", nil).Body.String()
	css := ts.req("GET", "/app.css", nil).Body.String()
	assets := page + js

	for _, fragment := range []string{
		// D1: log filters
		`id="logFilter"`,
		`id="logQuery"`,
		`id="logKind"`,
		`id="logFrom"`,
		`id="logTo"`,
		`id="logFilterActive"`,
		`id="logFilterError"`,
		"只看操作",
		"只看连接",
		"没有符合筛选条件的记录。",
		"导出会按当前筛选条件写出全部匹配记录。",
		"function logFilterQuery()",
		"/api/audit/records\" + (query ? \"?\" + query : \"\")",
		"/api/audit/export\" + (query ? \"?\" + query : \"\")",
		// D2: permanent delete of a revoked device
		`id="deviceDelete"`,
		"永久删除",
		"永久删除这台设备？",
		"删除后不能再恢复",
		"/api/devices/\" + encodeURIComponent(device.id)",
		"设备已永久删除。",
	} {
		if !strings.Contains(assets, fragment) {
			t.Errorf("missing %q", fragment)
		}
	}
	for _, fragment := range []string{`id="logFilter"`, `id="deviceDelete"`, "永久删除", "已停用的旧设备"} {
		if !strings.Contains(page, fragment) {
			t.Errorf("HTML missing %q", fragment)
		}
	}
	if !strings.Contains(css, ".log-filter-row") {
		t.Error("missing log-filter layout rules")
	}
	// Filter text reaches the DOM only as textContent (el/append), never
	// as markup: the page must not build filter HTML strings.
	for _, bad := range []string{"innerHTML", "insertAdjacentHTML", "document.write"} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js uses %s", bad)
		}
	}
	// Deleting is still gated on a revoked device in the page.
	if !strings.Contains(js, `device.status === "revoked"`) || !strings.Contains(js, `$("deviceDelete")) $("deviceDelete").hidden = device.status !== "revoked"`) {
		t.Error("delete entry must be limited to revoked devices")
	}
	// The unsupported path indicator: no delete button for active devices.
	if strings.Contains(js, `actions.append(button("永久删除"`) && !strings.Contains(js, `if (isRevoked) {`) {
		t.Error("delete action must sit under the revoked branch")
	}
}

// The delete entry calls DELETE, which the API only accepts for revoked
// devices; the static copy must not promise it for active ones.
func TestDeleteEntryMatchesServerRule(t *testing.T) {
	ts, d := claimTS(t)
	ts.login()
	want(t, ts.req("DELETE", "/api/devices/"+d.ID, nil), 409, "not_revoked")
	want(t, ts.req("POST", "/api/devices/"+d.ID+"/revoke", nil), 200, "")
	want(t, ts.req("DELETE", "/api/devices/"+d.ID, nil), 204, "")
	if code := ts.req("GET", "/api/audit/records?kind=connection", nil).Code; code != http.StatusOK {
		t.Fatalf("filtered read: %d", code)
	}
}
