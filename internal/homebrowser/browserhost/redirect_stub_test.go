package browserhost

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const exampleStub = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml"><head>
<meta content="text/html; charset=UTF-8" http-equiv="Content-Type" />
<meta http-equiv="Content-Script-Type" content="text/javascript" />
<meta http-equiv="Content-Style-Type" content="text/css" />
<title></title><script type="text/JavaScript">
var first = "0"; var second = "0";
function choose() {
  if (first > 0) { top.document.location.href = "/one.html"; }
  else if (second == 'true') { top.document.location.href = '/two.html'; }
  else { top.document.location.href = "/three.html"; }
}
</script></head><body onload="javascript:choose();"></body></html>`

func TestRedirectStub(t *testing.T) {
	for page, want := range map[string]string{
		exampleStub: "/three.html",
		strings.Replace(exampleStub, `first = "0"`, "first = 2", 1):                       "/one.html",
		strings.Replace(exampleStub, `second = "0"`, `second = "true"`, 1):                "/two.html",
		`<html><head><meta http-equiv="refresh" content="0; URL=/sign-in"></head></html>`: "/sign-in",
		`<script>location.href="/a/b.html";</script>`:                                     "/a/b.html",
		`<script>window.location.replace( '/hello' )</script>`:                            "/hello",
	} {
		if got := redirectStub([]byte(page)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestRedirectStubRejectsOtherPages(t *testing.T) {
	script := `<script>location.href="/ok";</script>`
	meta := `<meta http-equiv="refresh" content="0;url=/ok">`
	change := func(old, next string) string { return strings.Replace(exampleStub, old, next, 1) }
	for i, page := range []string{
		"", script + "real page", script + "<input>", script + "<!-- hidden -->",
		strings.Repeat(" ", 16<<10) + script, script + script, meta + script, meta + meta,
		`<meta http-equiv="refresh" content="5; url=/other">`,
		`<script src="/other.js">location.href='/ok'</script>`,
		`<script>location.href='/ok';run()</script>`,
		`<script>/* location.href='/ok' */</script>`,
		`<script>location.href='/ok' + suffix;</script>`,
		change("choose();", "other();"), change("choose();", "choose();run();"),
		strings.ReplaceAll(exampleStub, "choose", "document"), strings.ReplaceAll(exampleStub, "first", "true"),
		change("first > 0", "unknown > 0"), change("first > 0", "first > 1"),
		change("first > 0", "first > 0 || other()"), change("first >", "window.first >"),
		change("var first", "var first=1; var first"), change("var first", "var top=0; var first"),
		change("var first", "var first=check(); var first"), change("/one.html", "//outside.invalid"),
		change("else {", "else if (second > 0) {"), change("else {", "else {doSomething();"),
		change("</script>", "function extra() {}</script>"), change("<body", "<body hidden"),
	} {
		if got := redirectStub([]byte(page)); got != "" {
			t.Errorf("case %d followed %q", i, got)
		}
	}
	for _, path := range []string{"https://other.invalid/", "//other.invalid", "/%2f/path", "/a/../b", "/./b", `/\host`, "/?x=1", "/x#y", "relative"} {
		if redirectStub([]byte(strings.Replace(script, "/ok", path, 1))) != "" {
			t.Errorf("accepted %q", path)
		}
	}
}

func TestRedirectStubSharedLimits(t *testing.T) {
	var cycle atomic.Bool
	var calls atomic.Int32
	p := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(exampleStub))
		case "/three.html":
			if cycle.Load() {
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("<h1>Site</h1>"))
		default:
			t.Error("unexpected request")
		}
	})
	if final, err := InspectWindow(t.Context(), p.StartURL(), "", false); err != nil || final != p.StartURL()+"three.html" || calls.Load() != 2 {
		t.Fatal("unexpected landing page", err)
	}
	cycle.Store(true)
	if err := CheckWindow(t.Context(), p.StartURL()); !errors.Is(err, ErrPageRedirect) || calls.Load() != 4 {
		t.Fatal("cycle across HTML and HTTP redirects", err)
	}
}
