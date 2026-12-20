package console

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/devicecatalog"
)

func TestStatusStreamPushOnStoreChangeAndResume(t *testing.T) {
	ts := newTS(t, true, func(c *Config) { c.Now = time.Now })
	ts.login()
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), false)] = true
	h.Config.ReadTimeout = 120 * time.Millisecond
	h.Config.WriteTimeout = 120 * time.Millisecond
	h.Start()
	t.Cleanup(func() { ts.srv.Close(); h.CloseClientConnections(); h.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn := dialStatusStream(t, ctx, h.URL, ts.cookie, 0)
	defer conn.Close()

	hello := readStatusJSON(t, conn)
	if hello.Type != "hello" {
		t.Fatalf("hello: %#v", hello)
	}
	sync := readStatusJSON(t, conn)
	if sync.Type != "sync" || sync.Status == nil || sync.Devices == nil {
		t.Fatalf("initial sync: %#v", sync)
	}
	before := sync.Revision

	if _, err := ts.st.AddDevice("书房电脑"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var update statusStreamMsg
	for time.Now().Before(deadline) {
		update = readStatusJSON(t, conn)
		if update.Type == "sync" {
			break
		}
	}
	if update.Type != "sync" || update.Revision <= before {
		t.Fatalf("store push: %#v", update)
	}
	found := false
	for _, d := range update.Devices {
		if d.Name == "书房电脑" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing device in sync: %#v", update.Devices)
	}

	conn.Close()
	conn2 := dialStatusStream(t, ctx, h.URL, ts.cookie, update.Revision)
	defer conn2.Close()
	hello = readStatusJSON(t, conn2)
	if hello.Type != "hello" || hello.Revision != update.Revision {
		t.Fatalf("resume hello: %#v", hello)
	}
	// An equal cursor may belong to an earlier server process. Resume
	// replaces the page's state once and continues with live changes.
	resumed := readStatusJSON(t, conn2)
	if resumed.Type != "sync" || resumed.Revision != update.Revision || len(resumed.Devices) != 1 ||
		resumed.Devices[0].Name != "书房电脑" || resumed.Status == nil || resumed.Grants == nil || resumed.Services == nil {
		t.Fatal("missing complete snapshot on equal-cursor reconnect")
	}
	if err := ts.st.RenameDevice(resumed.Devices[0].ID, "书房新电脑"); err != nil {
		t.Fatal(err)
	}
	next := readStatusJSON(t, conn2)
	if next.Type != "sync" || next.Revision <= resumed.Revision || len(next.Kinds) == 0 ||
		len(next.Devices) != 1 || next.Devices[0].Name != "书房新电脑" {
		t.Fatal("expected the next live update, not another opening snapshot")
	}
}

func TestStatusStreamEqualCursorRestoresBrowserCapability(t *testing.T) {
	ts, d, token := catalogFixture(t)
	ts.login()
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), false)] = true
	h.Start()
	t.Cleanup(func() { ts.srv.Close(); h.CloseClientConnections(); h.Close() })

	// A remembered tab still holds a matching cursor from another process.
	// Discard stale support, then deliver the viewer's first declaration.
	cursor := ts.srv.live.Revision()
	if cursor == 0 {
		t.Fatal("fixture must send a nonzero cursor")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn := dialStatusStream(t, ctx, h.URL, ts.cookie, cursor)
	defer conn.Close()
	if msg := readStatusJSON(t, conn); msg.Type != "hello" || msg.Revision != cursor {
		t.Fatal("expected equal cursor")
	}
	check := func(want string) statusStreamMsg {
		t.Helper()
		msg := readStatusJSON(t, conn)
		if msg.Type != "sync" || len(msg.Devices) != 1 || msg.Devices[0].ID != d.ID || msg.Devices[0].BrowserCapability != want {
			t.Fatalf("missing %s viewer state", want)
		}
		return msg
	}
	initial := check("unknown")
	want(t, catalogReq(ts, d.ID, token, func(r *http.Request) {
		r.Header.Set(devicecatalog.BrowserHeader, "1")
		r.Header.Set(devicecatalog.DynamicHeader, "1")
	}), http.StatusOK, "")
	if next := check("dynamic"); next.Revision <= initial.Revision {
		t.Fatal("viewer declaration did not advance live state")
	}
}

func TestStatusStreamAuthAndPing(t *testing.T) {
	ts := newTS(t, true, func(c *Config) { c.Now = time.Now })
	ts.login()
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), false)] = true
	h.Start()
	t.Cleanup(func() { ts.srv.Close(); h.CloseClientConnections(); h.Close() })

	resp, err := http.Get(h.URL + statusStreamPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("unauthenticated: %d", resp.StatusCode)
	}
	w := ts.req("GET", statusStreamPath, nil, func(r *http.Request) {
		r.Header.Set("Origin", "http://evil.invalid")
	})
	want(t, w, 403, "forbidden")

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn := dialStatusStream(t, ctx, h.URL, ts.cookie, 0)
	defer conn.Close()
	_ = readStatusJSON(t, conn) // hello
	_ = readStatusJSON(t, conn) // sync
	if err := writeWSText(conn, []byte(`{"type":"pong"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestDesktopChangePushesHomeStatusOnlyToAdmin(t *testing.T) {
	desktop := make(chan struct{}, 1)
	ts := newTS(t, true, func(c *Config) {
		c.Now = time.Now
		c.HomeSessionChanges = desktop
	})
	ts.login()
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), false)] = true
	h.Start()
	t.Cleanup(func() { ts.srv.Close(); h.CloseClientConnections(); h.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn := dialStatusStream(t, ctx, h.URL, ts.cookie, 0)
	defer conn.Close()
	_ = readStatusJSON(t, conn) // hello
	initial := readStatusJSON(t, conn)
	catalog, purpose := ts.srv.catalogLive.Revision(), ts.srv.purposeLive.Revision()
	desktop <- struct{}{}
	update := readStatusJSON(t, conn)
	if update.Type != "sync" || update.Revision <= initial.Revision {
		t.Fatal("desktop change did not advance the admin stream")
	}
	if ts.srv.catalogLive.Revision() != catalog || ts.srv.purposeLive.Revision() != purpose {
		t.Fatal("desktop change leaked into client streams")
	}
	var status map[string]any
	if err := json.Unmarshal(ts.req("GET", "/api/status", nil).Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"browser_available", "browser_reason", "home_host", "home_ipv4"} {
		value, ok := status[field]
		if (!ok && field != "home_ipv4") || initial.Status[field] != value || update.Status[field] != value {
			t.Errorf("admin page and WebSocket disagree on %s", field)
		}
	}
}

type statusTestConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *statusTestConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func dialStatusStream(t *testing.T, ctx context.Context, base, cookie string, since uint64) net.Conn {
	t.Helper()
	u := strings.TrimPrefix(base, "http://")
	path := statusStreamPath
	if since > 0 {
		path += "?since=" + strconv.FormatUint(since, 10)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", u)
	if err != nil {
		t.Fatal(err)
	}
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Origin: http://" + u + "\r\n" +
		"Cookie: " + SessionCookie + "=" + cookie + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	// An upgrade response may be split across reads or arrive together with
	// the first WebSocket frames. Preserve all bytes following the headers.
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(deadline)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		t.Fatalf("upgrade: %s", resp.Status)
	}
	_ = conn.SetReadDeadline(time.Time{})
	return &statusTestConn{Conn: conn, reader: reader}
}

func readStatusJSON(t *testing.T, conn net.Conn) statusStreamMsg {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, payload, err := readWSText(conn)
	if err != nil {
		t.Fatal(err)
	}
	var msg statusStreamMsg
	if err := json.Unmarshal(payload, &msg); err != nil {
		t.Fatalf("json %s: %v", payload, err)
	}
	return msg
}

func readWSText(conn io.Reader) (opcode byte, payload []byte, err error) {
	var b [2]byte
	if _, err = io.ReadFull(conn, b[:]); err != nil {
		return 0, nil, err
	}
	op := b[0] & 0x0f
	n := int(b[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(conn, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(conn, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint64(ext[:]))
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(conn, payload); err != nil {
		return 0, nil, err
	}
	return op, payload, nil
}

func writeWSText(conn net.Conn, payload []byte) error {
	var hdr [6]byte
	hdr[0] = 0x81
	hdr[1] = 0x80 | byte(len(payload))
	mask := [4]byte{1, 2, 3, 4}
	copy(hdr[2:], mask[:])
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	buf := make([]byte, len(payload))
	for i := range payload {
		buf[i] = payload[i] ^ mask[i%4]
	}
	_, err := conn.Write(buf)
	return err
}

func TestStatusStreamResumeWhenClientCursorAhead(t *testing.T) {
	ts := newTS(t, true, func(c *Config) { c.Now = time.Now })
	ts.login()
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), false)] = true
	h.Start()
	t.Cleanup(func() { ts.srv.Close(); h.CloseClientConnections(); h.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Server revision is 0, as after a restart. The client still holds 7.
	conn := dialStatusStream(t, ctx, h.URL, ts.cookie, 7)
	defer conn.Close()
	hello := readStatusJSON(t, conn)
	if hello.Type != "hello" {
		t.Fatalf("hello: %#v", hello)
	}
	sync := readStatusJSON(t, conn)
	if sync.Type != "sync" {
		t.Fatalf("cursor ahead of server should get a snapshot: %#v", sync)
	}
}

type presenceFakeRuntime struct {
	fakeRuntime
	presence *statusHub
}

func (p *presenceFakeRuntime) SubscribePresence() (<-chan struct{}, func()) {
	// The real engine broadcasts to independent console and catalog subscribers.
	return p.presence.Subscribe()
}

func TestPresenceChangeBumpsStatusRevision(t *testing.T) {
	pr := &presenceFakeRuntime{presence: newStatusHub()}
	ts := newTS(t, true, func(c *Config) {
		c.Now = time.Now
		c.Runtime = pr
	})
	status, stopStatus := ts.srv.live.Subscribe()
	defer stopStatus()
	catalog, stopCatalog := ts.srv.catalogLive.Subscribe()
	defer stopCatalog()
	before, beforeCatalog := ts.srv.live.Revision(), ts.srv.catalogLive.Revision()
	pr.presence.Notify(statusKindPresence)
	deadline := time.After(2 * time.Second)
	for _, wake := range []<-chan struct{}{status, catalog} {
		select {
		case <-wake:
		case <-deadline:
			t.Fatal("presence change did not reach both console and catalog")
		}
	}
	if ts.srv.live.Revision() <= before || ts.srv.catalogLive.Revision() <= beforeCatalog {
		t.Fatal("presence change did not advance both revisions")
	}
}

func TestStatusStreamOutlivesServerWriteTimeout(t *testing.T) {
	ts := newTS(t, true, func(c *Config) { c.Now = time.Now })
	ts.login()
	h := httptest.NewUnstartedServer(ts.srv.Handler())
	ts.srv.hosts[normalizeHost(h.Listener.Addr().String(), false)] = true
	h.Config.ReadTimeout = 200 * time.Millisecond
	h.Config.WriteTimeout = 200 * time.Millisecond
	h.Start()
	t.Cleanup(func() { ts.srv.Close(); h.CloseClientConnections(); h.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	conn := dialStatusStream(t, ctx, h.URL, ts.cookie, 0)
	defer conn.Close()
	_ = readStatusJSON(t, conn) // hello
	_ = readStatusJSON(t, conn) // sync

	// Longer than the server WriteTimeout and the 5s per-frame write deadline.
	time.Sleep(6 * time.Second)
	if _, err := ts.st.AddDevice("晚到的电脑"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var update statusStreamMsg
	for time.Now().Before(deadline) {
		update = readStatusJSON(t, conn)
		if update.Type == "sync" {
			break
		}
	}
	if update.Type != "sync" {
		t.Fatalf("stream died after idle: %#v", update)
	}
}
