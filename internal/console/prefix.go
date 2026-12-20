package console

import (
	"net/http"
	"strings"
)

// The website owns the public prefix root. Only the admin page moves.
// Keep /lazywolf/api and direct / and /api unchanged. Family
// claim links stay at root /claim/ and are not aliased under this prefix.
const consoleMount = "/lazywolf"

func stripConsoleMount(path string) string {
	switch path {
	case consoleMount + "/admin", consoleMount + "/admin/":
		return "/"
	case consoleMount, consoleMount + "/":
		return path
	}
	if strings.HasPrefix(path, consoleMount+"/") {
		return path[len(consoleMount):]
	}
	return path
}

func isAPIPath(path string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/")
}

func requestWithConsoleMount(r *http.Request) *http.Request {
	path := stripConsoleMount(r.URL.Path)
	if path == r.URL.Path {
		return r
	}
	rr := r.Clone(r.Context())
	u := *r.URL
	u.Path = path
	u.RawPath = ""
	rr.URL = &u
	return rr
}
