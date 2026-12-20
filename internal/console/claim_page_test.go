package console

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClaimPageStyleHashAndSafety(t *testing.T) {
	ts, d := claimTS(t)
	c := ts.openClaim(d.ID, "link")
	w := ts.claimReq(http.MethodGet, c.Path, "")
	want(t, w, http.StatusOK, "")
	body := w.Body.String()
	_, after, ok := strings.Cut(body, "<style>")
	if !ok {
		t.Fatal("missing claim page style")
	}
	style, _, ok := strings.Cut(after, "</style>")
	if !ok || strings.Count(body, "<style>") != 1 {
		t.Fatal("unexpected style elements")
	}
	sum := sha256.Sum256([]byte(style))
	wantCSP := "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	if got := w.Header().Get("Content-Security-Policy"); got != wantCSP {
		t.Fatalf("CSP does not authorize exactly the rendered style: %q", got)
	}
	for _, forbidden := range []string{"unsafe-inline", "<script", "<link", "style=", c.Path} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(forbidden)) {
			t.Fatalf("page contains forbidden content %q", forbidden)
		}
	}
	for _, required := range []string{
		`method="post"`, `name="confirm" value="1"`, "请在懒狼 App 里打开", "请用手机上的懒狼扫描家人出示的二维码",
		"使用系统连接软件", "下载配置文件", "提交后链接可能失效", "没有拿到文件", "含私钥", "删除文件", "不要转发",
	} {
		if !strings.Contains(body, required) {
			t.Fatalf("page missing %q", required)
		}
	}
	if strings.Contains(body, "下载连接配置") {
		t.Fatal("download should not be the first-screen heading")
	}
	altAt := strings.Index(body, "使用系统连接软件")
	formAt := strings.Index(body, `method="post"`)
	guideAt := strings.Index(body, "请在懒狼 App 里打开")
	if guideAt < 0 || altAt < 0 || formAt < 0 || !(guideAt < altAt && altAt < formAt) {
		t.Fatalf("family guidance should appear before the system-software download form")
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("page lost no-store or referrer policy")
	}
}

func TestClaimPageEscapesDeviceAndError(t *testing.T) {
	ts := newTS(t, true)
	malicious := `</style><script>alert("x")</script><img src=x onerror=alert(1)>`
	for _, data := range []claimPageData{{Device: malicious, Minutes: 2}, {Message: malicious}} {
		w := httptest.NewRecorder()
		ts.srv.claimPage(w, http.StatusOK, data)
		body := w.Body.String()
		if strings.Contains(body, "<script") || strings.Contains(body, "<img") || strings.Count(body, "</style>") != 1 {
			t.Fatal("untrusted text changed the page structure")
		}
		if !strings.Contains(html.UnescapeString(body), malicious) {
			t.Fatal("untrusted text was not rendered as text")
		}
	}
}
