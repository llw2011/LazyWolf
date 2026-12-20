package engine

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"testing"
	"time"
)

// A bounded diagnostic, not a LAN benchmark. Both WireGuard peers, the UDP
// sockets, and the echo target belong to this isolated loopback fixture. The
// initial recorded sample was taken before the explicit opt-in was introduced.
func TestMVPLoopbackThroughputBounded(t *testing.T) {
	if os.Getenv("LAZYWOLF_RUN_LOOPBACK_THROUGHPUT") != "yes" {
		t.Skip("set LAZYWOLF_RUN_LOOPBACK_THROUGHPUT=yes to run the bounded loopback transfer")
	}
	const total = 16 << 20
	const clientMTU = 1412 // newRig creates its synthetic client TUN at 1412.
	r := newRig(t, func(c *Config) { c.Verbose = false })
	if r.eng.cfg.MTU != clientMTU {
		t.Fatalf("fixture MTU mismatch: engine=%d client=%d", r.eng.cfg.MTU, clientMTU)
	}
	c, err := r.dial(8080, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
		t.Fatal(err)
	}
	block := bytes.Repeat([]byte("LazyWolf synthetic loopback throughput sample 0123456789abcdef\n"), 1024)
	hash := sha256.New()
	for sent := 0; sent < total; {
		n := min(len(block), total-sent)
		_, _ = hash.Write(block[:n])
		sent += n
	}
	expected := hash.Sum(nil)
	type result struct {
		n       int64
		err     error
		elapsed time.Duration
	}
	started := time.Now()
	written := make(chan result, 1)
	go func() {
		var n int64
		var err error
		for n < total && err == nil {
			size := min(len(block), total-int(n))
			var count int64
			count, err = io.Copy(c, bytes.NewReader(block[:size]))
			n += count
		}
		written <- result{n: n, err: err, elapsed: time.Since(started)}
	}()
	receivedHash := sha256.New()
	n, readErr := io.CopyN(receivedHash, c, total)
	readDuration := time.Since(started)
	if readErr != nil {
		c.Close()
	}
	write := <-written
	if readErr != nil || write.err != nil || n != total || write.n != total {
		t.Fatalf("transfer incomplete: sent=%d recv=%d write=%v read=%v", write.n, n, write.err, readErr)
	}
	if !bytes.Equal(receivedHash.Sum(nil), expected) {
		t.Fatal("echoed payload failed SHA-256 verification")
	}
	t.Logf("fixture=127.0.0.1-only engine_mtu=%d client_mtu=%d sent_bytes=%d received_bytes=%d send_seconds=%.3f echo_received_seconds=%.3f send_MiB_s=%.2f echo_MiB_s=%.2f sha256_match=true",
		r.eng.cfg.MTU, clientMTU, write.n, n, write.elapsed.Seconds(), readDuration.Seconds(), float64(total)/(1<<20)/write.elapsed.Seconds(), float64(total)/(1<<20)/readDuration.Seconds())
}
