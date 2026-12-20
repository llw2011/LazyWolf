package browserhost

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"sync"

	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/homebrowser"
)

// The worker protocol is local to one window. Only the initial packet accepts
// a URL, supplied by the service. Neither side accepts a browser command,
// filename, credential, desktop handle or a second session on the pipe.
const (
	workerOpen byte = iota + 1
	workerApply
	workerSnapshot
	workerChanged
	workerStartMax = 16 << 10
)

type workerStart struct {
	URL               string
	Dynamic           bool
	Dashboard         bool
	Size              homebrowser.Viewport
	CertificateSHA256 string
	AllowExpired      bool
}

type workerPacket struct {
	kind byte
	body []byte
}

func (p workerPacket) write(w io.Writer) error {
	var header [5]byte
	header[0] = p.kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(p.body)))
	for _, b := range [][]byte{header[:], p.body} {
		if len(b) == 0 {
			continue
		}
		if n, err := w.Write(b); err != nil {
			return err
		} else if n != len(b) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readWorkerPacket(r io.Reader, reply bool) (workerPacket, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return workerPacket{}, err
	}
	n := binary.BigEndian.Uint32(header[1:])
	p := workerPacket{kind: header[0]}
	switch {
	case !reply && p.kind == workerOpen && n > 0 && n <= workerStartMax,
		!reply && p.kind == workerApply && n > 0 && n <= devicecatalog.WindowInputMax,
		reply && p.kind == workerSnapshot && n > 0 && n <= devicecatalog.WindowImageMax:
		p.body = make([]byte, n)
		_, err := io.ReadFull(r, p.body)
		return p, err
	case n == 0 && ((!reply && p.kind == workerSnapshot) ||
		(reply && (p.kind == workerChanged || p.kind == workerOpen || p.kind == workerApply))):
		return p, nil
	default:
		return workerPacket{}, homebrowser.ErrFrame
	}
}

// Read independently of rendering. Closing the service end (including on
// revocation, timeout or service exit) cancels a blocked launch or capture.
func serveWorker(conn io.ReadWriteCloser, open homebrowser.OpenSurface) (result error) {
	ctx, cancel := context.WithCancel(context.Background())
	requests := make(chan workerPacket, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		for {
			packet, err := readWorkerPacket(conn, false)
			if err != nil {
				return
			}
			select {
			case requests <- packet:
			default:
				return
			}
		}
	}()
	var surface homebrowser.Surface
	defer func() {
		cancel()
		_ = conn.Close()
		if surface != nil {
			if err := surface.Close(); result == nil {
				result = err
			}
		}
		<-done
	}()

	var changes <-chan struct{}
	var start workerStart
	for {
		var reply workerPacket
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-changes:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				return homebrowser.ErrInvalidSession
			}
			reply.kind = workerChanged
		case req := <-requests:
			if ctx.Err() != nil {
				return nil
			}
			reply.kind = req.kind
			switch req.kind {
			case workerOpen:
				if surface != nil || json.Unmarshal(req.body, &start) != nil || !start.Size.Valid() {
					return homebrowser.ErrInvalidSession
				}
				parse := homebrowser.NewPolicy
				if start.Dashboard {
					if !start.Dynamic {
						return homebrowser.ErrInvalidSession
					}
					parse = homebrowser.NewDashboardPolicy
				} else if start.Dynamic {
					parse = homebrowser.NewDynamicPolicy
				}
				policy, err := parse(start.URL)
				if err == nil {
					policy, err = policy.WithCertificateSHA256(start.CertificateSHA256, start.AllowExpired)
				}
				if err != nil {
					return homebrowser.ErrInvalidSession
				}
				surface, err = open(ctx, policy, start.Size)
				if surface == nil || err != nil {
					return homebrowser.ErrInvalidSession
				}
				if changing, ok := surface.(homebrowser.ChangingSurface); ok {
					changes = changing.Changes()
				}
			case workerApply:
				in, err := homebrowser.DecodeInput(req.body, start.Size)
				clear(req.body)
				if surface == nil || err != nil || (start.Dashboard && in.Kind != "scroll") || surface.Apply(ctx, in) != nil {
					return homebrowser.ErrInvalidInput
				}
			case workerSnapshot:
				if surface == nil {
					return homebrowser.ErrInvalidSession
				}
				data, err := surface.Snapshot(ctx)
				if err != nil || len(data) == 0 || len(data) > devicecatalog.WindowImageMax {
					return homebrowser.ErrFrame
				}
				reply.body = data
			}
		}
		if ctx.Err() != nil || reply.write(conn) != nil {
			return nil
		}
	}
}

type workerSurface struct {
	conn    io.ReadWriteCloser
	replies chan workerPacket
	changes chan struct{}
	done    chan struct{}
	close   func() error
}

func openWorker(ctx context.Context, p homebrowser.Policy, v homebrowser.Viewport, conn io.ReadWriteCloser, wait func() error) (homebrowser.Surface, error) {
	s := &workerSurface{
		conn: conn, replies: make(chan workerPacket, 1),
		changes: make(chan struct{}, 1), done: make(chan struct{}),
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	s.close = sync.OnceValue(func() error {
		stop()
		_ = conn.Close()
		<-s.done
		return wait()
	})
	go s.receive()
	data, err := json.Marshal(workerStart{
		URL: p.StartURL(), Dynamic: p.Dynamic(), Dashboard: p.Dashboard(), Size: v,
		CertificateSHA256: p.CertificateSHA256(), AllowExpired: p.AllowExpiredCertificate(),
	})
	if err == nil && len(data) <= workerStartMax {
		if _, err = s.call(ctx, workerOpen, data); err == nil {
			return s, nil
		}
	}
	_ = s.Close()
	return nil, homebrowser.ErrInvalidSession
}

func (s *workerSurface) notify() {
	select {
	case s.changes <- struct{}{}:
	default:
	}
}

func (s *workerSurface) receive() {
	defer close(s.done)
	defer s.notify() // wake an idle viewer on unexpected worker exit
	defer s.conn.Close()
	for {
		p, err := readWorkerPacket(s.conn, true)
		if err != nil {
			return
		}
		if p.kind == workerChanged {
			s.notify()
			continue
		}
		select {
		case s.replies <- p:
		default:
			return
		}
	}
}

// Calls are serialized by ServeWindow. No more than one frame can be in
// flight, and a cancelled operation invalidates the entire private channel.
func (s *workerSurface) call(ctx context.Context, kind byte, body []byte) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { _ = s.conn.Close() })
	defer stop()
	if ctx.Err() != nil || (workerPacket{kind, body}).write(s.conn) != nil {
		return nil, homebrowser.ErrInvalidSession
	}
	select {
	case p := <-s.replies:
		if p.kind == kind && ctx.Err() == nil {
			return p.body, nil
		}
	case <-s.done:
	case <-ctx.Done():
	}
	return nil, homebrowser.ErrInvalidSession
}

func (s *workerSurface) Apply(ctx context.Context, in homebrowser.Input) error {
	data, err := json.Marshal(in)
	if err != nil || len(data) > devicecatalog.WindowInputMax {
		return homebrowser.ErrInvalidInput
	}
	defer clear(data)
	_, err = s.call(ctx, workerApply, data)
	return err
}

func (s *workerSurface) Snapshot(ctx context.Context) ([]byte, error) {
	return s.call(ctx, workerSnapshot, nil)
}

func (s *workerSurface) Changes() <-chan struct{} { return s.changes }
func (s *workerSurface) Close() error             { return s.close() }
