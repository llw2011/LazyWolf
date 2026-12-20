package console

import (
	"bytes"
	"embed"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/version"
)

const homepageFile = "homepage.url"

// The optional download site belongs to this installation. Never infer it
// from an incoming Host header or use it as a relay, claim or update origin.
func loadHomepage(dir string) string {
	const maxSize = 512
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ""
	}
	defer root.Close()
	f, err := openBoundedFile(root, homepageFile, maxSize)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(b) > maxSize {
		return ""
	}
	target := strings.TrimSpace(strings.TrimPrefix(string(b), "\uFEFF"))
	u, err := url.Parse(target)
	if err != nil || target != "https://"+u.Host+"/lazywolf/home/" {
		return ""
	}
	origin := "https://" + u.Host
	if u.Port() == "" {
		origin += ":443"
	}
	if devicecatalog.ValidateOrigin(origin) != nil {
		return ""
	}
	return target
}

var homepageAnchors = regexp.MustCompile(`(?s)<a\b[^>]* href="/lazywolf/home/"[^>]*>.*?</a>`)

func linkHomepage(data []byte, target string) []byte {
	if target == "" {
		return homepageAnchors.ReplaceAll(data, nil)
	}
	return bytes.ReplaceAll(data, []byte(`href="/lazywolf/home/"`), []byte(`href="`+html.EscapeString(target)+`"`))
}

//go:embed static
var staticFS embed.FS

var staticFiles = map[string]struct{ file, ctype string }{
	"/":        {"static/index.html", "text/html; charset=utf-8"},
	"/app.js":  {"static/app.js", "text/javascript; charset=utf-8"},
	"/app.css": {"static/app.css", "text/css; charset=utf-8"},
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" && safeMethod(r.Method) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok " + version.Version + "\n"))
		return
	}
	f, ok := staticFiles[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !safeMethod(r.Method) {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := staticFS.ReadFile(f.file)
	if err != nil {
		http.Error(w, "missing asset", http.StatusInternalServerError)
		return
	}
	if r.URL.Path == "/" {
		data = linkHomepage(data, s.homepage)
	}
	w.Header().Set("Content-Type", f.ctype)
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}
