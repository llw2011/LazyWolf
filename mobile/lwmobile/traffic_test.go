package lwmobile

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"lazywolf/internal/tunnel"
)

type packetResult struct {
	n     int
	sizes []int
	err   error
}

type packetTUN struct {
	tun.Device
	read     packetResult
	write    packetResult
	closeFn  func()
	closeErr error
	closes   atomic.Int32
}

func (p *packetTUN) Read(_ [][]byte, sizes []int, _ int) (int, error) {
	copy(sizes, p.read.sizes)
	return p.read.n, p.read.err
}
func (p *packetTUN) Write(_ [][]byte, _ int) (int, error) { return p.write.n, p.write.err }
func (p *packetTUN) Close() error {
	p.closes.Add(1)
	if p.closeFn != nil {
		p.closeFn()
	}
	return p.closeErr
}

func TestTrafficCountsBatchAndPartialResults(t *testing.T) {
	traffic := newSessionTraffic(func() {})
	defer traffic.close()
	base := &packetTUN{}
	dev := &countedTUN{Device: base, traffic: traffic}
	wantErr := errors.New("later packet failed")
	bufs := [][]byte{make([]byte, 64), make([]byte, 44), make([]byte, 99)}
	sizes := make([]int, len(bufs))
	base.read = packetResult{n: 2, sizes: []int{20, 30, 999}}
	if n, err := dev.Read(bufs, sizes, 4); n != 2 || err != nil {
		t.Fatalf("read result %d, %v", n, err)
	}
	base.read = packetResult{n: 1, sizes: []int{16}, err: wantErr}
	if n, err := dev.Read(bufs, sizes, 4); n != 1 || err != wantErr {
		t.Fatalf("partial read result %d, %v", n, err)
	}
	base.read = packetResult{err: wantErr, sizes: []int{60}}
	dev.Read(bufs, sizes, 4) // stale sizes on an unsuccessful read do not count
	base.read = packetResult{n: 1, sizes: []int{61}}
	dev.Read(bufs, sizes, 4) // impossible packet size does not count
	base.write = packetResult{n: 2}
	if n, err := dev.Write(bufs, 4); n != 2 || err != nil {
		t.Fatalf("write result %d, %v", n, err)
	}
	base.write = packetResult{n: 1, err: wantErr}
	if n, err := dev.Write(bufs, 4); n != 1 || err != wantErr {
		t.Fatalf("partial write result %d, %v", n, err)
	}
	base.write = packetResult{err: wantErr}
	dev.Write(bufs, 4)
	if rx, tx := traffic.snapshot(); rx != 160 || tx != 66 {
		t.Fatalf("rx/tx = %d/%d, want 160/66 inner IP bytes", rx, tx)
	}
}

func TestTrafficConcurrentCountersAndSaturation(t *testing.T) {
	traffic := newSessionTraffic(func() {})
	defer traffic.close()
	base := &packetTUN{read: packetResult{n: 1, sizes: []int{48}}, write: packetResult{n: 1}}
	dev := &countedTUN{Device: base, traffic: traffic}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bufs, sizes := [][]byte{make([]byte, 64)}, []int{0}
			for range 1000 {
				dev.Read(bufs, sizes, 4)
				dev.Write(bufs, 4)
			}
		}()
	}
	wg.Wait()
	if rx, tx := traffic.snapshot(); rx != 16*1000*60 || tx != 16*1000*48 {
		t.Fatalf("concurrent rx/tx = %d/%d", rx, tx)
	}
	traffic.add(math.MaxInt64, math.MaxInt64)
	traffic.add(100, 100)
	traffic.add(-1, -1)
	if rx, tx := traffic.snapshot(); rx != math.MaxInt64 || tx != math.MaxInt64 {
		t.Fatalf("saturated rx/tx = %d/%d", rx, tx)
	}
}

func TestTrafficCoalescesAndHasNoIdleTimer(t *testing.T) {
	notified := make(chan struct{}, 4)
	traffic := newSessionTraffic(func() { notified <- struct{}{} })
	defer traffic.close()
	for range 100 {
		traffic.add(1, 2)
	}
	select {
	case <-notified:
		t.Fatal("traffic notification was not coalesced")
	default:
	}
	select {
	case <-notified:
	case <-time.After(2 * time.Second):
		t.Fatal("no traffic notification")
	}
	traffic.mu.Lock()
	idle := traffic.timer == nil
	traffic.mu.Unlock()
	if !idle {
		t.Fatal("flush rearmed a timer without new traffic")
	}
	traffic.add(0, 0)
	traffic.mu.Lock()
	idle = traffic.timer == nil
	traffic.mu.Unlock()
	if !idle {
		t.Fatal("zero bytes armed a timer")
	}
	traffic.add(3, 4)
	traffic.close() // cancel the last pending window, retain its counters
	if rx, tx := traffic.snapshot(); rx != 103 || tx != 204 {
		t.Fatalf("close lost the last window: %d/%d", rx, tx)
	}
	select {
	case <-notified:
		t.Fatal("traffic notification after close")
	case <-time.After(trafficNotifyDelay + 100*time.Millisecond):
	}
}

func TestTrafficCloseWaitsForCallbackAndRejectsLatePackets(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	traffic := newSessionTraffic(func() { close(entered); <-release })
	traffic.add(1, 2)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("no callback")
	}
	done := make(chan struct{})
	go func() { traffic.close(); close(done) }()
	select {
	case <-done:
		t.Fatal("close returned while callback was running")
	case <-time.After(20 * time.Millisecond):
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("close did not finish")
	}
	traffic.add(100, 200)
	traffic.flush() // a timer already dispatched before Stop cannot notify now
	if rx, tx := traffic.snapshot(); rx != 1 || tx != 2 {
		t.Fatalf("late packet changed closed counters: %d/%d", rx, tx)
	}
}

func TestCountedTUNCloseIsOnceAndFreezesCounters(t *testing.T) {
	traffic := newSessionTraffic(func() { t.Error("closed TUN emitted traffic") })
	wantErr := errors.New("synthetic close error")
	base := &packetTUN{read: packetResult{n: 1, sizes: []int{40}}, write: packetResult{n: 1}, closeErr: wantErr}
	dev := &countedTUN{Device: base, traffic: traffic}
	bufs, sizes := [][]byte{make([]byte, 64)}, []int{0}
	dev.Read(bufs, sizes, 0)
	dev.Write(bufs, 0)
	if err := dev.Close(); err != wantErr {
		t.Fatalf("close error %v", err)
	}
	if err := dev.Close(); err != wantErr || base.closes.Load() != 1 {
		t.Fatalf("repeated close error %v, calls %d", err, base.closes.Load())
	}
	if n, err := dev.Read(bufs, sizes, 0); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("read entered closed device: %d, %v", n, err)
	}
	if n, err := dev.Write(bufs, 0); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write entered closed device: %d, %v", n, err)
	}
	if rx, tx := traffic.snapshot(); rx != 64 || tx != 40 {
		t.Fatalf("late completion changed counters: %d/%d", rx, tx)
	}
}

type closingPacketTUN struct {
	tun.Device
	entered chan struct{}
	release chan struct{}
}

func (p *closingPacketTUN) Read(_ [][]byte, sizes []int, _ int) (int, error) {
	p.entered <- struct{}{}
	<-p.release
	sizes[0] = 40
	return 1, os.ErrClosed // one packet succeeded before the next read failed
}
func (p *closingPacketTUN) Write(_ [][]byte, _ int) (int, error) {
	p.entered <- struct{}{}
	<-p.release
	return 1, os.ErrClosed
}
func (p *closingPacketTUN) Close() error { close(p.release); return nil }

func TestCountedTUNCloseIncludesAlreadyEnteredReadAndWrite(t *testing.T) {
	traffic := newSessionTraffic(func() { t.Error("closed TUN emitted traffic") })
	base := &closingPacketTUN{entered: make(chan struct{}, 2), release: make(chan struct{})}
	dev := &countedTUN{Device: base, traffic: traffic}
	var done sync.WaitGroup
	done.Add(2)
	go func() { defer done.Done(); dev.Read([][]byte{make([]byte, 64)}, make([]int, 1), 4) }()
	go func() { defer done.Done(); dev.Write([][]byte{make([]byte, 64), make([]byte, 80)}, 4) }()
	for range 2 {
		select {
		case <-base.entered:
		case <-time.After(time.Second):
			t.Fatal("operation did not enter platform TUN")
		}
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	done.Wait()
	if rx, tx := traffic.snapshot(); rx != 60 || tx != 40 {
		t.Fatalf("close lost already-entered packets: %d/%d", rx, tx)
	}
}

type trafficTestCore struct {
	fakeCore
	dev tun.Device
}

func (c *trafficTestCore) Close() { c.fakeCore.Close(); c.dev.Close() }

func TestEngineTrafficRetainedOnStopAndResetByNewSession(t *testing.T) {
	r := newRig(t)
	defer r.e.stop()
	r.answer("vpn.example.com:51820", "192.0.2.1:51820")
	var wrapped tun.Device
	r.e.d.openTUN = func(int) (tun.Device, error) {
		return &packetTUN{read: packetResult{n: 1, sizes: []int{84}}, write: packetResult{n: 1}}, nil
	}
	r.e.d.start = func(_ context.Context, cfg tunnel.Config) (core, error) {
		wrapped = cfg.TUN
		return &trafficTestCore{dev: cfg.TUN}, nil
	}
	read := func() statusJSON {
		var got statusJSON
		if err := json.Unmarshal([]byte(r.e.status()), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := read(); got.RxBytes != 0 || got.TxBytes != 0 {
		t.Fatalf("initial counters: %+v", got)
	}
	r.e.networkChanged("192.168.1.5")
	if err := r.e.start(3, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	settle(r.e)
	if wrapped == nil {
		t.Fatal("TUN was not passed to core")
	}
	bufs, sizes := [][]byte{make([]byte, 88)}, []int{0}
	wrapped.Read(bufs, sizes, 4)
	copy(bufs[0][4:], viewerPacket("10.66.67.2", 84))
	wrapped.Write(bufs, 4)
	if got := read(); got.State != stateRunning || got.RxBytes != 84 || got.TxBytes != 84 {
		t.Fatalf("running counters: %+v", got)
	}
	if err := r.e.start(99, profileJSON(t, nil), newKey(t), nil); codeOf(err) != CodeRunning {
		t.Fatalf("parallel start was not rejected: %v", err)
	}
	if got := read(); got.RxBytes != 84 || got.TxBytes != 84 {
		t.Fatalf("rejected start reset current counters: %+v", got)
	}
	r.e.stop() // final counters are retained even before the 500ms event flush
	if got := read(); got.State != stateStopped || got.RxBytes != 84 || got.TxBytes != 84 {
		t.Fatalf("stopped counters: %+v", got)
	}
	if err := r.e.start(4, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	settle(r.e)
	if got := read(); got.RxBytes != 0 || got.TxBytes != 0 {
		t.Fatalf("new session reused old counters: %+v", got)
	}
}

func TestEngineTrafficRetainedOnStartFailure(t *testing.T) {
	r := newRig(t)
	defer r.e.stop()
	r.answer("vpn.example.com:51820", "192.0.2.1:51820")
	base := &packetTUN{write: packetResult{n: 1}}
	r.e.d.openTUN = func(int) (tun.Device, error) { return base, nil }
	r.e.d.start = func(_ context.Context, cfg tunnel.Config) (core, error) {
		cfg.TUN.Write([][]byte{viewerPacket("10.66.67.2", 84)}, 0)
		cfg.TUN.Close()
		return nil, errors.New("synthetic start failure after I/O")
	}
	r.e.networkChanged("192.168.1.5")
	if err := r.e.start(5, profileJSON(t, nil), newKey(t), nil); err != nil {
		t.Fatal(err)
	}
	settle(r.e)
	var got statusJSON
	if err := json.Unmarshal([]byte(r.e.status()), &got); err != nil {
		t.Fatal(err)
	}
	if got.State != stateFailed || got.RxBytes != 84 || got.TxBytes != 0 || base.closes.Load() != 1 {
		t.Fatalf("failed start counters %+v, closes %d", got, base.closes.Load())
	}
	r.e.mu.Lock()
	traffic := r.e.s.traffic
	r.e.mu.Unlock()
	traffic.mu.Lock()
	closed, idle := traffic.closed, traffic.timer == nil
	traffic.mu.Unlock()
	if !closed || !idle {
		t.Fatal("failed start left traffic events active")
	}
}
