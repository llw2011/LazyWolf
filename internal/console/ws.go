package console

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Minimal RFC6455 text-frame WebSocket for the console status stream.
// No new dependencies: only same-origin, cookie-authenticated browser clients.

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var (
	errWSNotUpgrade = errors.New("console: not a websocket upgrade")
	errWSClosed     = errors.New("console: websocket closed")
)

type wsConn struct {
	c   net.Conn
	wmu sync.Mutex
}

func acceptWebSocket(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!headerHasToken(r.Header.Get("Connection"), "Upgrade") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, errWSNotUpgrade
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errWSNotUpgrade
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("console: response does not support hijack")
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	conn, buf, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	// http.Server applies ReadTimeout/WriteTimeout (30s here) before the
	// handler runs. Hijack does not clear those deadlines, so a later
	// heartbeat write would fail and the browser would drop the stream.
	_ = conn.SetReadDeadline(time.Time{})
	_ = conn.SetWriteDeadline(time.Time{})
	if buf.Reader.Buffered() > 0 {
		conn.Close()
		return nil, errors.New("console: unexpected data before websocket handshake")
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		conn.Close()
		return nil, err
	}
	return &wsConn{c: conn}, nil
}

func headerHasToken(header, want string) bool {
	for _, p := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(p), want) {
			return true
		}
	}
	return false
}

func (w *wsConn) Close() error {
	if w == nil || w.c == nil {
		return nil
	}
	return w.c.Close()
}

func (w *wsConn) SetReadDeadline(t time.Time) error  { return w.c.SetReadDeadline(t) }
func (w *wsConn) SetWriteDeadline(t time.Time) error { return w.c.SetWriteDeadline(t) }

func (w *wsConn) WriteText(payload []byte) error {
	return w.writeFrame(0x1, payload)
}

func (w *wsConn) WritePing(payload []byte) error {
	return w.writeFrame(0x9, payload)
}

func (w *wsConn) WritePong(payload []byte) error {
	return w.writeFrame(0xA, payload)
}

func (w *wsConn) WriteTextUntil(payload []byte, deadline time.Time) error {
	return w.writeFrameDeadline(0x1, payload, deadline)
}

func (w *wsConn) WritePongUntil(payload []byte, deadline time.Time) error {
	return w.writeFrameDeadline(0xA, payload, deadline)
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	return w.writeFrameDeadline(opcode, payload, time.Time{})
}

func (w *wsConn) writeFrameDeadline(opcode byte, payload []byte, deadline time.Time) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if !deadline.IsZero() {
		if err := w.c.SetWriteDeadline(deadline); err != nil {
			return err
		}
	}
	if len(payload) > 1<<20 {
		return errors.New("console: websocket payload too large")
	}
	var hdr [10]byte
	hdr[0] = 0x80 | opcode
	n := 2
	switch {
	case len(payload) < 126:
		hdr[1] = byte(len(payload))
	case len(payload) < 1<<16:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:], uint16(len(payload)))
		n = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:], uint64(len(payload)))
		n = 10
	}
	if _, err := w.c.Write(hdr[:n]); err != nil {
		if !deadline.IsZero() {
			_ = w.c.SetWriteDeadline(time.Time{})
		}
		return err
	}
	_, err := w.c.Write(payload)
	if !deadline.IsZero() {
		_ = w.c.SetWriteDeadline(time.Time{})
	}
	return err
}

// ReadMessage reads the next data or control frame. Text frames are returned
// with opcode 0x1; ping/pong/close are returned for the caller to handle.
func (w *wsConn) ReadMessage() (opcode byte, payload []byte, err error) {
	for {
		var b [2]byte
		if _, err = io.ReadFull(w.c, b[:]); err != nil {
			return 0, nil, err
		}
		fin := b[0]&0x80 != 0
		op := b[0] & 0x0f
		masked := b[1]&0x80 != 0
		if !masked {
			return 0, nil, errors.New("console: client frames must be masked")
		}
		if !fin {
			return 0, nil, errors.New("console: fragmented frames are not supported")
		}
		n := int(b[1] & 0x7f)
		switch n {
		case 126:
			var ext [2]byte
			if _, err = io.ReadFull(w.c, ext[:]); err != nil {
				return 0, nil, err
			}
			n = int(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err = io.ReadFull(w.c, ext[:]); err != nil {
				return 0, nil, err
			}
			v := binary.BigEndian.Uint64(ext[:])
			if v > 1<<20 {
				return 0, nil, errors.New("console: websocket payload too large")
			}
			n = int(v)
		}
		var mask [4]byte
		if _, err = io.ReadFull(w.c, mask[:]); err != nil {
			return 0, nil, err
		}
		payload = make([]byte, n)
		if _, err = io.ReadFull(w.c, payload); err != nil {
			return 0, nil, err
		}
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
		switch op {
		case 0x8: // close
			return op, payload, errWSClosed
		case 0x9, 0xA, 0x1: // ping, pong, text
			return op, payload, nil
		case 0x2: // binary
			return 0, nil, errors.New("console: binary websocket frames are not used")
		default:
			return 0, nil, errors.New("console: unsupported websocket opcode")
		}
	}
}
