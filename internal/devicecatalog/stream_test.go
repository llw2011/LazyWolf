package devicecatalog

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"lazywolf/internal/tlspin"
)

func appendSync(t *testing.T, buf *bytes.Buffer, revision uint64, catalog Reply) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"type": "sync", "revision": revision, "catalog": catalog})
	if err != nil || len(body) < 126 || len(body) > 65535 {
		t.Error("bad test fixture")
		return
	}
	buf.Write([]byte{0x81, 126})
	buf.Write(binary.BigEndian.AppendUint16(nil, uint16(len(body))))
	buf.Write(body)
}

func TestPeerStreamCoalescedUpgradeBurstAndCatchUp(t *testing.T) {
	psk, pub := testKeys()
	token, _ := DeriveToken(psk, pub, testDevice)
	ack := make(chan bool, 1)
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		round := attempts.Add(1)
		expected := "since=7"
		if round == 2 {
			expected = "since=19"
		}
		if r.URL.Path != PublicAPIPrefix+StreamPath || r.URL.RawQuery != expected ||
			r.Header.Get(DeviceHeader) != testDevice || r.Header.Get("Authorization") != "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]) {
			t.Error("unexpected stream address, cursor or credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		hash := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		var b bytes.Buffer
		fmt.Fprintf(&b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(hash[:]))
		hello := `{"type":"hello","revision":8}`
		if round == 2 {
			hello = `{"type":"hello","revision":21}`
		}
		b.Write([]byte{0x81, byte(len(hello))})
		b.WriteString(hello)
		if round == 1 {
			b.Write([]byte{0x89, 1, 'a'})
			for i := uint64(8); i <= 19; i++ {
				reply := exampleReply()
				reply.Revision = i
				if i < 19 {
					reply.ConnectPath = "enhanced"
					reply.Peers = []Peer{{ID: "dev_fedcba9876543210", Name: "test", TunnelIP: "10.66.66.9", Endpoint: fmt.Sprintf("192.0.2.1:%d", i)}}
				}
				appendSync(t, &b, i, reply)
			}
			b.Write([]byte{0x88, 0})
		} else {
			// A hello followed by an invalid sync must not consume revision 21.
			appendSync(t, &b, 21, exampleReply())
		}
		if _, err := conn.Write(b.Bytes()); err != nil {
			t.Error(err)
			return
		}
		if round == 1 {
			var pong [7]byte
			_, err := io.ReadFull(conn, pong[:])
			ack <- err == nil && pong[0] == 0x8a && pong[1] == 0x81 && pong[6]^pong[2] == 'a'
		}
	}))
	defer server.Close()
	stream := PeerStream{Origin: server.URL, DeviceID: testDevice, Pin: tlspin.Of(server.Certificate()), APIPrefix: PublicAPIPrefix}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	since := uint64(7)
	var got []string
	apply := func(peers []Peer) {
		if len(peers) == 0 {
			got = append(got, "removed")
		} else {
			got = append(got, peers[0].Endpoint)
		}
	}
	ok, err := stream.watchOnce(ctx, &token, &since, apply)
	if !ok || !errors.Is(err, io.EOF) || since != 19 || len(got) != 12 || got[0] != "192.0.2.1:8" || got[10] != "192.0.2.1:18" || got[11] != "removed" {
		t.Fatalf("coalesced frames lost: connected=%t, err=%v, cursor=%d, got=%v", ok, err, since, got)
	}
	select {
	case ok := <-ack:
		if !ok {
			t.Fatal("missing masked pong")
		}
	case <-ctx.Done():
		t.Fatal("deadline waiting for pong")
	}
	if _, err := stream.watchOnce(ctx, &token, &since, apply); !errors.Is(err, ErrReply) || since != 19 || len(got) != 12 {
		t.Fatal("invalid sync advanced the applied cursor or touched peers")
	}
}

func TestPeerStreamGuardAndRevocation(t *testing.T) {
	psk, pub := testKeys()
	token, _ := DeriveToken(psk, pub, testDevice)
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != StreamPath {
			t.Error("unexpected stream path")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	stream := PeerStream{Origin: server.URL, DeviceID: testDevice, Pin: tlspin.Of(server.Certificate())}
	stream.OnDeviceUnauthorized = func() { t.Error("generic 403 reported as device denial") }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var sizes []int
	withdrawn := false
	stream.OnCatalog = func(r Reply) { withdrawn = r.Format == "" && len(r.Services) == 0 && len(r.Peers) == 0 }
	apply := func(peers []Peer) { sizes = append(sizes, len(peers)) }
	var since uint64
	refused := errors.New("unprotected")
	stream.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, refused }
	if _, err := stream.watchOnce(ctx, &token, &since, apply); !errors.Is(err, refused) || requests.Load() != 0 {
		t.Fatal("TCP guard was bypassed")
	}
	stream.DialContext = nil
	stream.Watch(ctx, [32]byte{}, apply)
	if requests.Load() != 0 || len(sizes) != 0 {
		t.Fatal("missing credential must not open a stream")
	}
	stream.Watch(ctx, token, apply)
	if !withdrawn || requests.Load() != 1 || !slices.Equal(sizes, []int{0}) || ctx.Err() != nil {
		t.Fatal("rejected credential did not withdraw peers and stop")
	}
}

func TestPeerStreamDeviceRefusal(t *testing.T) {
	psk, pub := testKeys()
	token, _ := DeriveToken(psk, pub, testDevice)
	defer clear(token[:])
	for _, exact := range []bool{true, false} {
		var calls atomic.Int32
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.URL.Path != StreamPath {
				t.Error("unexpected fallback request after stream denial")
			}
			if exact {
				w.Header().Set("WWW-Authenticate", `Bearer realm="lazywolf-device-catalog"`)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"device_unauthorized"}`)
		}))
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		var refusal error
		var events []string
		stream := PeerStream{Origin: s.URL, DeviceID: testDevice, Pin: tlspin.Of(s.Certificate())}
		stream.OnDisconnect = func(err error) { refusal = err }
		stream.OnCatalog = func(r Reply) {
			if r.Format == "" {
				events = append(events, "withdraw")
			}
		}
		stream.OnDeviceUnauthorized = func() { events = append(events, "deny") }
		stream.Watch(ctx, token, nil)
		cancel()
		s.Close()
		want := []string{"withdraw"}
		if exact {
			want = append(want, "deny")
		}
		if calls.Load() != 1 || !slices.Equal(events, want) || !errors.Is(refusal, ErrAuth) || errors.Is(refusal, ErrDeviceUnauthorized) != exact {
			t.Fatalf("challenge=%t: got %v with %v", exact, events, refusal)
		}
	}
}

func TestPeerStreamRejectsUnsafeTargetsBeforeDial(t *testing.T) {
	psk, pub := testKeys()
	token, _ := DeriveToken(psk, pub, testDevice)
	var dials atomic.Int32
	for _, change := range []func(*PeerStream){
		func(s *PeerStream) { s.Origin = "http://127.0.0.1:7660" },
		func(s *PeerStream) { s.Origin = "https://guest@127.0.0.1:7660" },
		func(s *PeerStream) { s.Origin += "/redirect" },
		func(s *PeerStream) { s.Origin += "?other=1" },
		func(s *PeerStream) { s.DeviceID += "\r\nHost: other" },
		func(s *PeerStream) { s.APIPrefix = "//other" },
		func(s *PeerStream) { s.Pin = tlspin.Pin{} },
	} {
		s := PeerStream{Origin: "https://127.0.0.1:7660", Pin: tlspin.Pin{1}, DeviceID: testDevice}
		s.DialContext = func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, ErrUnavailable
		}
		change(&s)
		if _, err := s.upgrade(context.Background(), 0, &token); !errors.Is(err, ErrUnsupported) || dials.Load() != 0 {
			t.Fatal("unsafe target reached the upgrade transport")
		}
	}
}
