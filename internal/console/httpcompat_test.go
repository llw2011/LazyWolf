package console

import "testing"

func TestHTTPCompatServiceAPI(t *testing.T) {
	ts := newTS(t, true)
	ts.login()
	req := map[string]any{"name": "http fixture", "port": 80, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 7861}
	w := ts.req("POST", "/api/services", req)
	want(t, w, 201, "")
	sv := body[serviceView](t, w)
	if sv.HTTPCompat {
		t.Fatal("HTTP unexpectedly enabled")
	}
	req["http_compat"] = true
	w = ts.req("PUT", "/api/services/"+sv.ID, req)
	want(t, w, 200, "")
	got := body[serviceView](t, w)
	persisted, err := ts.st.Service(sv.ID)
	if !got.HTTPCompat || err != nil || !persisted.HTTPCompat {
		t.Fatal("API did not enable HTTP compatibility")
	}
	list := body[[]serviceView](t, ts.req("GET", "/api/services", nil))
	if len(list) != 1 || !list[0].HTTPCompat {
		t.Fatal("list lost mode")
	}
	req["proto"] = "udp"
	want(t, ts.req("PUT", "/api/services/"+sv.ID, req), 400, "invalid")
	req["proto"] = "tcp"
	req["http_compat"] = false
	w = ts.req("PUT", "/api/services/"+sv.ID, req)
	want(t, w, 200, "")
	if body[serviceView](t, w).HTTPCompat {
		t.Fatal("mode not disabled")
	}
}
