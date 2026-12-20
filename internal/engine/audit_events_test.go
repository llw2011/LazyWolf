package engine

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"lazywolf/internal/store"
)

const auditDev = "dev_0000000000000001"
const auditSvc = "svc_0000000000000001"
const auditUDP = "svc_0000000000000002"
const auditClosed = "svc_0000000000000003"

func validAuditFixture(t *testing.T, r *rig) {
	t.Helper()
	r.src.update(func(v *store.EngineView) {
		v.Devices[0].ID = auditDev
		v.PSKs[auditDev] = v.PSKs["dev1"]
		delete(v.PSKs, "dev1")
		ids := map[string]string{svcEcho: auditSvc, svcUDP: auditUDP, svcClosed: auditClosed}
		for i := range v.Services {
			v.Services[i].ID = ids[v.Services[i].ID]
		}
		for i := range v.Grants {
			v.Grants[i].DeviceID = auditDev
			v.Grants[i].ServiceID = ids[v.Grants[i].ServiceID]
		}
	})
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
}

func waitAudit(t *testing.T, ch <-chan AuditEvent, kind AuditEventKind) AuditEvent {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e := <-ch:
			if e.Kind == kind {
				return e
			}
		case <-deadline:
			t.Fatalf("timed out waiting for event %v", kind)
		}
	}
}

func TestAuditSanitizationAndBackpressure(t *testing.T) {
	ch := make(chan AuditEvent, 1)
	e := &Engine{cfg: Config{AuditEvents: ch}}
	e.emitAudit(AuditEvent{Kind: AuditAccessDenied, DeviceID: auditDev, ServiceID: "svc_0123456789ABCDEF"})
	ev := <-ch
	if ev.DeviceID != auditDev || ev.ServiceID != "" || ev.At.Location() != time.UTC {
		t.Fatalf("unsafe event: %+v", ev)
	}
	e.emitAudit(AuditEvent{Kind: AuditFlowEnded, DeviceID: "legacy-device", ServiceID: auditSvc})
	if e.AuditInvalidIDs() != 2 || len(ch) != 0 {
		t.Fatal("invalid flow ID was not counted and omitted")
	}
	e.emitAudit(AuditEvent{Kind: AuditAccessDenied})
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := 0; n < 1000; n++ {
					e.emitAudit(AuditEvent{Kind: AuditAccessDenied})
				}
			}()
		}
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("full audit queue blocked")
	}
	if e.AuditDropped() != 8000 {
		t.Fatalf("dropped = %d", e.AuditDropped())
	}
	if first, last := e.AuditDroppedRange(); first == nil || last == nil || last.Before(*first) {
		t.Fatalf("drop range first=%v last=%v", first, last)
	}
	for _, id := range []string{"dev_0123456789abcdefx", "dev_0123456789abcdeF", "dev_0123456789abcdeg", "dev_0123456789abcde", "secret"} {
		if auditID(id, "dev_") != "" {
			t.Fatalf("accepted %q", id)
		}
	}
}

func TestAuditFlowCloseFirstCause(t *testing.T) {
	for _, tc := range []struct{ first, second AuditReason }{{AuditReasonIdle, AuditReasonPolicyChanged}, {AuditReasonUnspecified, AuditReasonPolicyChanged}, {AuditReasonPolicyChanged, AuditReasonShutdown}} {
		f := &flow{closeFn: func() {}}
		f.killAs(tc.first)
		f.killAs(tc.second)
		if got := AuditReason(f.closeReason.Load()); got != tc.first {
			t.Fatalf("close reason %v want %v", got, tc.first)
		}
	}
}

func TestAuditTCPUDPAndDenial(t *testing.T) {
	events := make(chan AuditEvent, 32)
	r := newRig(t, func(c *Config) { c.AuditEvents = events; c.UDPIdleTimeout = 300 * time.Millisecond })
	validAuditFixture(t, r)
	c, err := r.dial(8080, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = echoOnce(c, "abc"); err != nil {
		t.Fatal(err)
	}
	// Windows may report the same monotonic clock tick for a very short
	// loopback connection. Keep it open long enough to exercise a measurable
	// duration rather than assuming every connection spans a clock tick.
	time.Sleep(20 * time.Millisecond)
	c.Close()
	ev := waitAudit(t, events, AuditFlowEnded)
	if ev.DeviceID != auditDev || ev.ServiceID != auditSvc || ev.Protocol != AuditTCP || ev.BytesUp != 3 || ev.BytesDown != 3 || ev.Duration <= 0 {
		t.Fatalf("TCP: %+v", ev)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	uc, err := r.tnet.DialContext(ctx, "udp", netip.AddrPortFrom(vip2, 5353).String())
	if err != nil {
		t.Fatal(err)
	}
	uc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = uc.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 32)
	if _, err = uc.Read(b); err != nil {
		t.Fatal(err)
	}
	uc.Close()
	ev = waitAudit(t, events, AuditFlowEnded)
	if ev.DeviceID != auditDev || ev.ServiceID != auditUDP || ev.Protocol != AuditUDP || ev.Reason != AuditReasonIdle || ev.BytesUp != 3 || ev.BytesDown != 5 {
		t.Fatalf("UDP: %+v", ev)
	}
	dc, _ := r.dial(9090, 3*time.Second)
	if dc != nil {
		dc.Close()
	}
	ev = waitAudit(t, events, AuditAccessDenied)
	if ev.DeviceID != auditDev || ev.ServiceID != auditClosed || ev.Reason != AuditReasonNotGranted {
		t.Fatalf("denial: %+v", ev)
	}
}

func TestAuditHTTPWebSocketPolicyChange(t *testing.T) {
	events := make(chan AuditEvent, 32)
	r, _ := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		io.Copy(c, rw)
	}), func(c *Config) { c.AuditEvents = events })
	validAuditFixture(t, r)
	c, br := httpConn(t, r)
	fmt.Fprint(c, "GET /socket HTTP/1.1\r\nHost: 10.66.67.1:8080\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if resp := readHTTP(t, br); resp.StatusCode != 101 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	frame := []byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2}
	c.Write(frame)
	if _, err := io.ReadFull(br, make([]byte, len(frame))); err != nil {
		t.Fatal(err)
	}
	r.src.revokeGrant(auditDev, auditSvc)
	if err := r.eng.Sync(); err != nil {
		t.Fatal(err)
	}
	ev := waitAudit(t, events, AuditFlowEnded)
	if ev.DeviceID != auditDev || ev.ServiceID != auditSvc || ev.Protocol != AuditHTTP || ev.Reason != AuditReasonPolicyChanged || ev.BytesUp < int64(len(frame)) || ev.BytesDown < int64(len(frame)) {
		t.Fatalf("HTTP websocket: %+v", ev)
	}
}

var _ net.Conn
var _ *bufio.Reader

func TestAuditTCPShutdownAndPolicy(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(fmt.Sprint(shutdown), func(t *testing.T) {
			events := make(chan AuditEvent, 16)
			r := newRig(t, func(c *Config) { c.AuditEvents = events })
			validAuditFixture(t, r)
			c, err := r.dial(8080, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err = echoOnce(c, "alive"); err != nil {
				t.Fatal(err)
			}
			want := AuditReasonPolicyChanged
			if shutdown {
				want = AuditReasonShutdown
				if err = r.eng.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				r.src.revokeGrant(auditDev, auditSvc)
				if err = r.eng.Sync(); err != nil {
					t.Fatal(err)
				}
			}
			ev := waitAudit(t, events, AuditFlowEnded)
			if ev.Reason != want || ev.Protocol != AuditTCP || ev.BytesUp != 5 || ev.BytesDown != 5 {
				t.Fatalf("event: %+v", ev)
			}
		})
	}
}

func TestAuditHTTPEarlyReject(t *testing.T) {
	events := make(chan AuditEvent, 16)
	r, _ := httpRig(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Error("unexpected upstream request") }), func(c *Config) { c.AuditEvents = events })
	validAuditFixture(t, r)
	c, br := httpConn(t, r)
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: wrong.invalid\r\nConnection: close\r\n\r\n")
	resp := readHTTP(t, br)
	resp.Body.Close()
	ev := waitAudit(t, events, AuditAccessDenied)
	if ev.DeviceID != auditDev || ev.ServiceID != auditSvc || ev.Protocol != AuditHTTP {
		t.Fatalf("event: %+v", ev)
	}
}
