//go:build linux

package lwmobile

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWorkerPacketDescriptor(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "ordinary")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if packet, err := packetDescriptor(int(f.Fd())); err != nil || packet {
		t.Fatal("non-socket must use the legacy TUN path")
	}
	fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd[0])
	defer unix.Close(fd[1])
	if packet, err := packetDescriptor(fd[0]); err == nil || packet {
		t.Fatal("stream sockets must not be inferred to be TUNs")
	}
}

func TestWorkerUnixPackets(t *testing.T) {
	for _, test := range []struct {
		name string
		kind int
	}{{"datagram", unix.SOCK_DGRAM}, {"seqpacket", unix.SOCK_SEQPACKET}} {
		t.Run(test.name, func(t *testing.T) {
			fds, err := unix.Socketpair(unix.AF_UNIX, test.kind, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fds[1])
			if packet, err := packetDescriptor(fds[0]); err != nil || !packet {
				unix.Close(fds[0])
				t.Fatal("packet socket not recognized")
			}
			dev, err := openPacketTUN(fds[0], 1420)
			if err != nil {
				t.Fatal(err)
			}
			defer dev.Close()
			var buf [1500]byte
			for _, data := range [][]byte{{1, 2, 3}, {4, 5}, {6}} {
				if _, err := unix.Write(fds[1], data); err != nil {
					t.Fatal(err)
				}
			}
			sizes := []int{0}
			for _, want := range [][]byte{{1, 2, 3}, {4, 5}, {6}} {
				n, err := dev.Read([][]byte{buf[:]}, sizes, 13)
				if err != nil || n != 1 || !bytes.Equal(buf[13:13+sizes[0]], want) {
					t.Fatal("message boundaries or offset lost")
				}
			}
			if n, err := dev.Write([][]byte{{0, 11, 12}, {0, 13}}, 1); err != nil || n != 2 {
				t.Fatal("write did not count completed packets")
			}
			for _, want := range [][]byte{{11, 12}, {13}} {
				n, err := unix.Read(fds[1], buf[:])
				if err != nil || !bytes.Equal(buf[:n], want) {
					t.Fatal("peer did not receive distinct messages")
				}
			}
			if _, err := unix.Write(fds[1], make([]byte, 1421)); err != nil {
				t.Fatal(err)
			}
			if _, err := dev.Read([][]byte{buf[:8]}, sizes, 1); !errors.Is(err, io.ErrShortBuffer) {
				t.Fatal("truncated packet was accepted")
			}
			done := make(chan error, 1)
			go func() { _, err := dev.Read([][]byte{buf[:]}, sizes, 0); done <- err }()
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("close did not interrupt read")
				}
			case <-time.After(time.Second):
				t.Fatal("read stuck after close")
			}
		})
	}
}
