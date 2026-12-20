package devicecatalog

import (
	"bytes"
	"io"
	"net/http"
	"testing"
)

type windowBuffer struct{ bytes.Buffer }

func (b *windowBuffer) Close() error { return nil }

type windowWriteProbe struct {
	windowBuffer
	calls int
	short bool
	err   error
}

func (p *windowWriteProbe) Write(b []byte) (int, error) {
	p.calls++
	if p.short {
		return len(b) - 1, p.err
	}
	return p.windowBuffer.Write(b)
}

func TestWindowClientWritesOneMaskedFrame(t *testing.T) {
	for _, n := range []int{1, 125, 126, WindowInputMax} {
		var wire windowWriteProbe
		viewer := &WindowSocket{client: true, conn: &wire}
		original := bytes.Repeat([]byte{0x42}, n)
		payload := bytes.Clone(original)
		if err := viewer.WriteMessage(payload); err != nil {
			t.Fatal(err)
		}
		if wire.calls != 1 || !bytes.Equal(payload, original) {
			t.Fatalf("size %d: split write or caller buffer modified", n)
		}
		got, err := HostWindowSocket(&wire).ReadMessage()
		if err != nil || !bytes.Equal(got, original) || wire.Len() != 0 {
			t.Fatalf("size %d: bad client frame", n)
		}
	}
	var wire windowWriteProbe
	viewer := &WindowSocket{client: true, conn: &wire}
	if err := viewer.Ping(); err != nil {
		t.Fatal(err)
	}
	if op, data, err := HostWindowSocket(&wire).read(); err != nil || op != 9 || len(data) != 0 || wire.calls != 1 {
		t.Fatal("empty client ping must be one masked control frame")
	}
	wire.calls = 0
	if err := HostWindowSocket(&wire).WriteMessage([]byte{1}); err != nil || wire.calls != 2 {
		t.Fatal("host must retain separate header and image writes")
	}
}

func TestWindowClientDoesNotReplayShortWrite(t *testing.T) {
	for _, failure := range []error{nil, io.ErrClosedPipe} {
		wire := &windowWriteProbe{short: true, err: failure}
		viewer := &WindowSocket{client: true, conn: wire}
		want := failure
		if want == nil {
			want = io.ErrShortWrite
		}
		payload := []byte("tap")
		if err := viewer.WriteMessage(payload); err != want || wire.calls != 1 || string(payload) != "tap" {
			t.Fatalf("short write: error %v, calls %d", err, wire.calls)
		}
	}
}

func TestDashboardRequiresExplicitViewer(t *testing.T) {
	h := http.Header{}
	declareWindows(h)
	if BrowserCapability(h) != DashboardWindows {
		t.Fatal("modern viewer not identified")
	}
	h.Del(DashboardHeader)
	if BrowserCapability(h) != DynamicWindows {
		t.Fatal("legacy viewer declared a dashboard")
	}
	h.Set(DashboardHeader, "1")
	h.Del(DynamicHeader)
	if BrowserCapability(h) != StaticWindows {
		t.Fatal("dashboard without a live renderer")
	}
	r := exampleReply()
	s := &r.Services[0]
	s.Dashboard, s.Port = true, 80
	if r.Validate() == nil {
		t.Fatal("dashboard interpreted as ordinary HTTP")
	}
	s.Browser = true
	if r.Validate() != nil || r.validateFor(false) == nil {
		t.Fatal("dashboard viewer opt-in")
	}
}

func TestHomeWindowRequiresOptInAndRejectsRawRoutes(t *testing.T) {
	r := exampleReply()
	r.Services[0].Browser = true
	if r.Validate() == nil {
		t.Fatal("window accepted a non-window port")
	}
	r.Services[0].Port = 80
	if r.validateFor(false) == nil || r.validateFor(true) != nil {
		t.Fatal("browser capability negotiation failed")
	}
	_, pk := testKeys()
	r.DeviceCIDR = "10.66.66.0/24"
	r.ConnectPath = "enhanced"
	r.Peers = []Peer{{ID: testDevice, Name: "publisher", TunnelIP: "10.66.66.3", PublicKey: pk.String()}}
	r.Published = []uint16{80}
	r.Routes = []AppRoute{{ServiceID: r.Services[0].ID, PeerID: testDevice, Port: 80, Generation: 1}}
	for _, inbound := range []bool{true, false} {
		r.Routes[0].Inbound = inbound
		r.Services[0].Browser = false
		if err := r.Validate(); err != nil {
			t.Fatal("control route rejected", err)
		}
		r.Services[0].Browser = true
		if r.Validate() == nil {
			t.Fatal("window accepted raw route")
		}
	}
}

func TestHomeWindowMessageLimits(t *testing.T) {
	var wire windowBuffer
	host := HostWindowSocket(&wire)
	viewer := &WindowSocket{client: true, conn: &wire}
	for _, server := range []bool{false, true} {
		tx, rx, limit := viewer, host, WindowInputMax
		if server {
			tx, rx, limit = host, viewer, WindowImageMax
		}
		for _, n := range []int{1, 125, 126, 4096, 65535, 65536, limit} {
			if n > limit {
				continue
			}
			payload := bytes.Repeat([]byte{7}, n)
			if err := tx.WriteMessage(payload); err != nil {
				t.Fatal(err)
			}
			if wire.Bytes()[0] != 0x82 || (wire.Bytes()[1]&128 == 0) != server {
				t.Fatal("unexpected wire header or masking")
			}
			got, err := rx.ReadMessage()
			if err != nil || !bytes.Equal(got, payload) || wire.Len() != 0 {
				t.Fatalf("bad frame of size %d", n)
			}
		}
		if tx.WriteMessage(make([]byte, limit+1)) == nil || tx.WriteMessage(nil) == nil || wire.Len() != 0 {
			t.Fatal("oversize or empty message sent")
		}
	}
}

func TestHomeWindowMalformedMessages(t *testing.T) {
	cases := []struct {
		client bool
		header []byte
	}{
		{false, []byte{0x82, 1}},                             // unmasked client
		{true, []byte{0x82, 0x81}},                           // masked host
		{false, []byte{0x82, 0xfe, 0x10, 1}},                 // oversized input
		{true, []byte{0x82, 127, 0, 0, 0, 0, 0, 0xa0, 0, 1}}, // oversized PNG
		{true, []byte{0x82, 126, 0, 120}},                    // noncanonical
		{true, []byte{0x02, 1}},                              // fragmented
		{true, []byte{0xc2, 1}},                              // compressed
		{true, []byte{0x89, 126}},                            // oversized ping
		{true, []byte{0x81, 1}},                              // text
	}
	for i, c := range cases {
		var wire windowBuffer
		wire.Write(c.header)
		s := &WindowSocket{conn: &wire, client: c.client}
		if _, err := s.ReadMessage(); err != ErrReply {
			t.Fatalf("invalid message %d not rejected at header", i)
		}
	}
	var wire windowBuffer
	wire.Write([]byte{0x88, 0})
	if _, err := (&WindowSocket{conn: &wire, client: true}).ReadMessage(); err != io.EOF {
		t.Fatal("missing close")
	}
}
