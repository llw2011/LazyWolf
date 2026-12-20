package console

import (
	"net/http"
	"strings"
)

// consoleMount is the public reverse-proxy prefix for the console UI
// and, under it, the published API. Direct listeners (the process's
// own port) continue to serve the UI and API at the root. Family
// claim links stay at root /claim/ and are not aliased under this prefix.
const consoleMount = "/lazywolf"

func stripConsoleMount(path string) string {
	if path == consoleMount {
		return "/"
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
