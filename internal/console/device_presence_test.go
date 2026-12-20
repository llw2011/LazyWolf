package console

import "testing"

// A device is online exactly while it holds an authenticated event stream.
// Opening and closing are the online/offline events; no handshake age or
// timer takes part, and several streams for one device keep it online.
func TestDeviceOnlineFollowsAuthenticatedStreams(t *testing.T) {
	ts, a := claimTS(t)
	want(t, ts.req("POST", "/api/claims/"+ts.openClaim(a.ID, "qr").ID+"/deliver", nil), 200, "")
	view := func() deviceView {
		for _, v := range body[[]deviceView](t, ts.req("GET", "/api/devices", nil)) {
			if v.ID == a.ID {
				return v
			}
		}
		t.Fatal("device missing")
		return deviceView{}
	}
	if view().Online {
		t.Fatal("online without any authenticated stream")
	}
	ts.srv.streamOpened(a.ID)
	ts.srv.streamOpened(a.ID)
	if !view().Online {
		t.Fatal("offline while an authenticated stream is open")
	}
	ts.srv.streamClosed(a.ID)
	if !view().Online {
		t.Fatal("offline after closing one of two streams")
	}
	ts.srv.streamClosed(a.ID)
	if view().Online {
		t.Fatal("online after the last stream closed")
	}
}
