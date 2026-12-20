//go:build windows

package portowner

import (
	"encoding/binary"
	"net"
	"os"
	"slices"
	"testing"
)

func TestLocalTCPChecksLoopbackOwner(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	pid := uint32(os.Getpid())
	if free, ok := LocalTCPAvailable(port); !ok || free {
		t.Fatal("listener reported as available")
	}
	if !OwnsLocalTCP(pid, port) || OwnsLocalTCP(pid+1, port) || OwnsLocalTCP(0, port) || OwnsLocalTCP(pid, 0) {
		t.Fatal("listener owner mismatch")
	}
	if ports, err := ListeningTCP(pid); err != nil || !slices.Contains(ports, port) {
		t.Fatalf("missing live loopback port %d in %v: %v", port, ports, err)
	}
	if !OwnsLoopbackProbe(pid, port) || OwnsLoopbackProbe(pid+1, port) || OwnsLoopbackProbe(0, port) || OwnsLoopbackProbe(pid, 0) {
		t.Fatal("probe owner mismatch")
	}
}

func table(rows ...[]byte) []byte {
	buf := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
	for _, row := range rows {
		buf = append(buf, row...)
	}
	return buf
}

func TestLoopbackProbeOwnership(t *testing.T) {
	const pid, port = 1234, 9443
	v4 := make([]byte, 24)
	v4[0] = 2
	binary.BigEndian.PutUint16(v4[8:], port)
	binary.LittleEndian.PutUint32(v4[20:], pid)
	v6 := make([]byte, 56)
	v6[48] = 2
	binary.BigEndian.PutUint16(v6[20:], port)
	binary.LittleEndian.PutUint32(v6[52:], pid)
	local4, mapped := slices.Clone(v4), slices.Clone(v6)
	local4[4], local4[7] = 127, 1
	mapped[10], mapped[11], mapped[12], mapped[15] = 0xff, 0xff, 127, 1
	external4, external6 := slices.Clone(v4), slices.Clone(v6)
	external4[4], external4[7], external6[0] = 10, 2, 0x20
	other4, other6, otherMapped := slices.Clone(v4), slices.Clone(v6), slices.Clone(mapped)
	other4[20]++
	other6[52]++
	otherMapped[52]++
	unrelated := slices.Clone(other6)
	binary.BigEndian.PutUint16(unrelated[20:], port+1)
	for _, tc := range []struct {
		name   string
		v4, v6 []byte
		want   bool
	}{
		{"loopback", table(local4), table(), true},
		{"ipv4 wildcard", table(v4), table(), true},
		{"ipv6 wildcard", table(), table(v6), true},
		{"dual stack", table(v4), table(v6), true},
		{"mapped", table(), table(mapped), true},
		{"unrelated port", table(v4), table(unrelated), true},
		{"external only", table(external4), table(external6), false},
		{"other ipv4", table(local4, other4), table(), false},
		{"other ipv6", table(local4), table(other6), false},
		{"other mapped", table(), table(v6, otherMapped), false},
		{"other ipv4 before ipv6", table(other4), table(v6), false},
		{"no listener", table(), table(), false},
		{"missing table", nil, table(v6), false},
		{"truncated", table(v4), table(v6[:55]), false},
	} {
		if got := matchLoopbackProbe(pid, port, tc.v4, tc.v6); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestListeningTCPDualStack(t *testing.T) {
	if _, err := ListeningTCP(0); err == nil {
		t.Fatal("accepted PID zero")
	}
	// Wildcard rows, with nonzero padding after the port and a PID
	// wider than 16 bits. The second process has the same low PID bits.
	const pid = 0x12345678
	v4 := make([]byte, 24)
	v4[0], v4[10] = 2, 0xab
	binary.BigEndian.PutUint16(v4[8:], 9443)
	binary.LittleEndian.PutUint32(v4[20:], pid)
	v6 := make([]byte, 56)
	v6[48], v6[22] = 2, 0xcd
	binary.BigEndian.PutUint16(v6[20:], 7660)
	binary.LittleEndian.PutUint32(v6[52:], pid)
	both := slices.Clone(v6)
	binary.BigEndian.PutUint16(both[20:], 9443)
	other := slices.Clone(v6)
	binary.BigEndian.PutUint16(other[20:], 39743)
	binary.LittleEndian.PutUint32(other[52:], 0x5678)
	ports, err := listeningPorts(pid, table(v4, v4), table(v6, both, other))
	if err != nil || !slices.Equal(ports, []uint16{7660, 9443}) {
		t.Fatalf("got %v, %v", ports, err)
	}
	if p, err := listeningPorts(pid, table(), table(other)); err != nil || len(p) != 0 {
		t.Fatalf("expected no listeners, got %v, %v", p, err)
	}
	// These tables are explicitly requested with LISTENER class.
	// An established row means the result cannot be trusted.
	connected4, connected6 := slices.Clone(v4), slices.Clone(v6)
	connected4[0], connected6[48] = 5, 5
	zero := slices.Clone(v6)
	binary.BigEndian.PutUint16(zero[20:], 0)
	for _, pair := range [][2][]byte{
		{nil, table(v6)}, {table(v4), nil},
		{table(v4[:23]), table(v6)}, {table(v4), table(v6[:55])},
		{table(connected4), table(v6)}, {table(v4), table(connected6)},
		{table(v4), table(zero)}, {table(v4), {255, 255, 255, 255}},
	} {
		if p, err := listeningPorts(pid, pair[0], pair[1]); err == nil || p != nil {
			t.Fatalf("invalid listener table yielded partial result %v, %v", p, err)
		}
	}
}

func TestUDPWildcardConflictsOnAnyInterface(t *testing.T) {
	// Synthetic MIB_UDPTABLE_OWNER_PID. The default host binds 0.0.0.0,
	// so an endpoint on an individual LAN interface also conflicts.
	const port = 51888
	buf := make([]byte, 4+12)
	binary.LittleEndian.PutUint32(buf, 1)
	binary.BigEndian.PutUint16(buf[8:], port)
	buf[10], buf[11] = 0xab, 0xcd
	binary.LittleEndian.PutUint32(buf[12:], 1234)
	for _, addr := range []uint32{0, 0x7f000001, 0xc0000207} {
		binary.BigEndian.PutUint32(buf[4:], addr)
		if free, ok := portAvailable(buf, port, false); free || !ok {
			t.Fatalf("missed wildcard conflict at %x", addr)
		}
		if free, ok := portAvailable(buf, port+1, false); !free || !ok {
			t.Fatal("unrelated port should not block setup")
		}
		if matchListeners(buf, false, 1234, []uint16{port}, false) != (addr == 0x7f000001) {
			t.Fatal("ownership checks must still require loopback")
		}
	}
	for _, invalid := range [][]byte{nil, buf[:15], {255, 255, 255, 255}} {
		if free, ok := portAvailable(invalid, port, false); free || ok {
			t.Fatal("invalid table treated as definitive")
		}
	}
	if free, ok := portAvailable(make([]byte, 4), port, false); !free || !ok {
		t.Fatal("empty UDP table should not block setup")
	}
}

func TestListenerRowsRequireUniqueLocalOwner(t *testing.T) {
	// A TCP listener on 127.0.0.1:3389, PID 1234. Only the low two
	// bytes of the port DWORD are defined by the Windows API.
	row := []byte{
		2, 0, 0, 0, 127, 0, 0, 1, 0x0d, 0x3d, 0xab, 0xcd,
		0, 0, 0, 0, 0, 0, 0, 0, 0xd2, 0x04, 0, 0,
	}
	other := append([]byte(nil), row...)
	other[4], other[7], other[20] = 10, 2, 1
	if !matchListeners(table(row, other), true, 1234, []uint16{3389}, false) {
		t.Fatal("unrelated non-loopback binding prevented launch")
	}
	wildcard := append([]byte(nil), row...)
	clear(wildcard[4:8])
	established := append([]byte(nil), row...)
	established[0] = 5
	for _, buf := range [][]byte{table(), table(other)} {
		if free, ok := portAvailable(buf, 3389, true); !free || !ok {
			t.Fatal("expected free loopback port")
		}
	}
	for _, buf := range [][]byte{table(row), table(wildcard), table(other, wildcard)} {
		if free, ok := portAvailable(buf, 3389, true); free || !ok {
			t.Fatal("occupied port not detected")
		}
	}
	for _, buf := range [][]byte{nil, table(row[:23]), table(established)} {
		if free, ok := portAvailable(buf, 3389, true); free || ok {
			t.Fatal("unreadable table treated as definitive")
		}
	}
	for _, buf := range [][]byte{
		nil, {255, 255, 255, 255}, table(), table(row[:23]), table(other), table(established),
		table(wildcard), table(row, wildcard), table(row, row),
	} {
		if matchListeners(buf, true, 1234, []uint16{3389}, false) {
			t.Fatal("accepted incomplete, stale, wildcard or ambiguous table")
		}
	}
	if matchListeners(table(row), true, 1234, []uint16{3389, 3390}, false) {
		t.Fatal("accepted missing listener")
	}

	for _, buf := range [][]byte{table(row), table(wildcard), table(other, wildcard)} {
		if !matchListeners(buf, true, 1234, []uint16{3389}, true) || matchListeners(buf, true, 3210, []uint16{3389}, true) {
			t.Fatal("custom local port must belong to the expected process")
		}
	}
	for _, buf := range [][]byte{nil, table(), table(other), table(established), table(row, wildcard), table(wildcard, wildcard), table(row, row)} {
		if matchListeners(buf, true, 1234, []uint16{3389}, true) {
			t.Fatal("accepted invalid or ambiguous service owner")
		}
	}
}
