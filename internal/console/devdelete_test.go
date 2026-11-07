package console

import (
	"net/http"
	"strings"
	"testing"

	"lazywolf/internal/store"
)

// DELETE /api/devices/{id}: session and CSRF like every mutating route,
// revoked devices only (409 otherwise), 404 for unknown ids, and the
// deleted device's key is refused by a later client-key claim.
func TestDeleteDeviceAPI(t *testing.T) {
	ts, d := claimTS(t)
	sv := body[serviceView](t, ts.req("POST", "/api/services", map[string]any{"name": "ssh", "port": 22, "proto": "tcp", "target_host": "127.0.0.1", "target_port": 22}))
	c := ts.openClaim(d.ID, "link")
	_, pub := newPub(t)
	if w := ts.clientKeyReq(c.Path, keyForm(pub.String())); w.Code != 200 {
		t.Fatalf("claim: %d %s", w.Code, w.Body)
	}
	want(t, ts.req("PUT", "/api/grants/"+d.ID+"/"+sv.ID, nil), 204, "")
	pending := body[deviceView](t, ts.req("POST", "/api/devices", map[string]string{"name": "pending"}))

	path := "/api/devices/" + d.ID
	want(t, ts.req("DELETE", path, nil), 409, "not_revoked")
	want(t, ts.req("DELETE", "/api/devices/"+pending.ID, nil), 409, "not_revoked")
	want(t, ts.req("DELETE", "/api/devices/dev_none", nil), 404, "not_found")

	want(t, ts.req("POST", path+"/revoke", nil), 200, "")
	n := len(ts.st.Devices())
	del := func(k string) func(*http.Request) { return func(r *http.Request) { r.Header.Del(k) } }
	want(t, ts.req("DELETE", path, nil, del(CSRFHeader)), 403, "csrf")
	want(t, ts.req("DELETE", path, nil, header("Origin", "http://evil.example")), 403, "csrf")
	want(t, ts.req("DELETE", path, nil, header("Sec-Fetch-Site", "cross-site")), 403, "csrf")
	cookie := ts.cookie
	ts.cookie = ""
	want(t, ts.req("DELETE", path, nil), 401, "unauthenticated")
	ts.cookie = cookie
	if len(ts.st.Devices()) != n {
		t.Fatal("a refused delete changed state")
	}

	s0 := ts.syncCount()
	w := ts.req("DELETE", path, nil)
	want(t, w, 204, "")
	if w.Body.Len() != 0 || ts.syncCount() != s0+1 {
		t.Fatalf("delete: body %q, syncs %d", w.Body, ts.syncCount()-s0)
	}
	for _, dv := range body[[]deviceView](t, ts.req("GET", "/api/devices", nil)) {
		if dv.ID == d.ID {
			t.Fatal("deleted device still listed")
		}
	}
	if g := body[[]store.Grant](t, ts.req("GET", "/api/grants", nil)); len(g) != 0 {
		t.Fatalf("grants left: %v", g)
	}
	want(t, ts.req("DELETE", path, nil), 404, "not_found")
	if l := ts.logs.String(); !strings.Contains(l, `device "laptop-1" (`+d.ID) || !strings.Contains(l, "deleted") || strings.Contains(l, pub.String()) {
		t.Fatalf("log: %s", l)
	}

	// The tombstone keeps the key out: a new device cannot claim with it.
	c2 := ts.openClaim(pending.ID, "link")
	w = ts.clientKeyReq(c2.Path, keyForm(pub.String()))
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"error":"invalid_public_key"`) {
		t.Fatalf("claim with a deleted device's key: %d %s", w.Code, w.Body)
	}
	if !claimOpen(t, ts, c2.ID) {
		t.Fatal("refused claim was consumed")
	}
}
