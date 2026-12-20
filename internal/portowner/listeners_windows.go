//go:build windows

// Package portowner verifies local listeners against Windows' kernel tables.
// Looking up ownership does not send any traffic to the application.
package portowner

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

const tcpOwnerPIDListener, udpOwnerPID = 3, 1
const loopback = 0x7f000001

var (
	ipHelper         = windows.NewLazySystemDLL("iphlpapi.dll")
	tcpListenerTable = ipHelper.NewProc("GetExtendedTcpTable")
	udpListenerTable = ipHelper.NewProc("GetExtendedUdpTable")
)

// OwnsLoopback requires a unique binding on 127.0.0.1 for every requested
// TCP and UDP port. A wildcard is never appropriate for a desktop launch.
func OwnsLoopback(pid uint32, tcp, udp []uint16) bool {
	return pid != 0 &&
		(len(tcp) == 0 || matchListeners(listenerTable(tcpListenerTable, tcpOwnerPIDListener), true, pid, tcp, false)) &&
		(len(udp) == 0 || matchListeners(listenerTable(udpListenerTable, udpOwnerPID), false, pid, udp, false))
}

// OwnsLocalTCP also accepts a single wildcard listener, as used by Windows
// Remote Desktop. Never accept competing or non-loopback-only bindings.
func OwnsLocalTCP(pid uint32, port uint16) bool {
	return pid != 0 && port != 0 && matchListeners(listenerTable(tcpListenerTable, tcpOwnerPIDListener), true, pid, []uint16{port}, true)
}

// OwnsLoopbackProbe checks all possible owners of a credential-free status
// probe to 127.0.0.1. Never use this snapshot to launch a browser, send
// credentials or manage a service. The table does not report IPV6_V6ONLY,
// so an IPv6 wildcard is a possible owner even if the probe cannot connect.
func OwnsLoopbackProbe(pid uint32, port uint16) bool {
	if pid == 0 || port == 0 {
		return false
	}
	v4, v6 := tcpTables()
	return matchLoopbackProbe(pid, port, v4, v6)
}

func matchLoopbackProbe(pid uint32, port uint16, v4, v6 []byte) bool {
	found := false
	ok := visitTCPListeners(v4, v6, func(p uint16, owner uint32, local bool) bool {
		if local && p == port {
			found = true
			return owner == pid
		}
		return true
	})
	return ok && found
}

// ListeningTCP returns a sorted snapshot of ports listened on by pid, including
// IPv6 wildcard listeners that also serve IPv4. This is for display only. It
// does not establish exclusive ownership or authorize connecting to a port.
func ListeningTCP(pid uint32) ([]uint16, error) {
	if pid == 0 {
		return nil, errors.New("invalid listener PID")
	}
	v4, v6 := tcpTables()
	return listeningPorts(pid, v4, v6)
}

func tcpTables() (v4, v6 []byte) {
	return listenerTable(tcpListenerTable, tcpOwnerPIDListener),
		listenerTableForFamily(tcpListenerTable, tcpOwnerPIDListener, windows.AF_INET6)
}

func listeningPorts(pid uint32, v4, v6 []byte) ([]uint16, error) {
	var ports []uint16
	if !visitTCPListeners(v4, v6, func(port uint16, owner uint32, _ bool) bool {
		if owner == pid {
			ports = append(ports, port)
		}
		return true
	}) {
		return nil, errors.New("TCP listener tables unavailable")
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

// local is true for a wildcard or the exact IPv4 destination of the probe,
// including IPv4-mapped bindings. A listener confined to ::1 cannot receive it.
func visitTCPListeners(v4, v6 []byte, visit func(port uint16, owner uint32, local bool) bool) bool {
	if !visitBindings(v4, true, func(port uint16, owner, ip uint32) bool {
		return port != 0 && visit(port, owner, ip == 0 || ip == loopback)
	}) {
		return false
	}
	// MIB_TCP6ROW_OWNER_PID has two scoped addresses. The state and
	// owner follow the remote port, unlike the IPv4 layout.
	return visitOwnerRows(v6, 56, func(row []byte) bool {
		ip := netip.AddrFrom16([16]byte(row[:16])).Unmap()
		local := ip.IsUnspecified() || ip == netip.AddrFrom4([4]byte{127, 0, 0, 1})
		port := binary.BigEndian.Uint16(row[20:])
		return port != 0 && binary.LittleEndian.Uint32(row[48:]) == 2 &&
			visit(port, binary.LittleEndian.Uint32(row[52:]), local)
	})
}

// LocalTCPAvailable reports whether the IPv4 loopback port has no listener
// (including wildcard binds). It never opens a socket. ok is false if the
// kernel table could not be verified. This is a snapshot, not a reservation.
func LocalTCPAvailable(port uint16) (free, ok bool) {
	return portAvailable(listenerTable(tcpListenerTable, tcpOwnerPIDListener), port, true)
}

// UDPv4Available checks all IPv4 interfaces for conflicts with a wildcard
// bind. Like LocalTCPAvailable, it does not bind or reserve the port.
func UDPv4Available(port uint16) (free, ok bool) {
	return portAvailable(listenerTable(udpListenerTable, udpOwnerPID), port, false)
}

func portAvailable(buf []byte, port uint16, tcp bool) (free, ok bool) {
	free = true
	ok = port != 0 && visitBindings(buf, tcp, func(p uint16, _, ip uint32) bool {
		if p == port && (!tcp || ip == loopback || ip == 0) {
			free = false
		}
		return true
	})
	return free && ok, ok
}

func listenerTable(proc *windows.LazyProc, class uintptr) []byte {
	return listenerTableForFamily(proc, class, windows.AF_INET)
}

func listenerTableForFamily(proc *windows.LazyProc, class, family uintptr) []byte {
	if proc.Find() != nil {
		return nil
	}
	// Bound both allocation and retries if the table grows during the read.
	size := uint32(16 << 10)
	for attempt := 0; attempt < 3 && size >= 4 && size <= 4<<20; attempt++ {
		buf := make([]byte, size)
		rc, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
			0, family, class, 0)
		if rc == 0 && size <= uint32(len(buf)) {
			return buf[:size]
		}
		if rc != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			break
		}
	}
	return nil
}

func matchListeners(buf []byte, tcp bool, pid uint32, ports []uint16, allowWildcard bool) bool {
	if pid == 0 || len(ports) == 0 {
		return false
	}
	want := make(map[uint16]bool, len(ports))
	for _, port := range ports {
		if _, duplicate := want[port]; port == 0 || duplicate {
			return false
		}
		want[port] = false
	}
	if !visitBindings(buf, tcp, func(port uint16, owner, ip uint32) bool {
		seen, requested := want[port]
		if !requested || (ip != loopback && ip != 0) {
			return true
		}
		// Fail on a second possible binding, even for the same owner.
		if (ip == 0 && !allowWildcard) || seen || owner != pid {
			return false
		}
		want[port] = true
		return true
	}) {
		return false
	}
	for _, seen := range want {
		if !seen {
			return false
		}
	}
	return true
}

// MIB_TCPROW_OWNER_PID and MIB_UDPROW_OWNER_PID have DWORD alignment.
// Addresses and ports use network byte order. PID is the last DWORD.
func visitBindings(buf []byte, tcp bool, visit func(port uint16, owner, ip uint32) bool) bool {
	stride, offset := 12, 0
	if tcp {
		stride, offset = 24, 4
	}
	return visitOwnerRows(buf, stride, func(row []byte) bool {
		if tcp && binary.LittleEndian.Uint32(row) != 2 { // MIB_TCP_STATE_LISTEN
			return false
		}
		return visit(binary.BigEndian.Uint16(row[offset+4:]), binary.LittleEndian.Uint32(row[stride-4:]), binary.BigEndian.Uint32(row[offset:]))
	})
}

func visitOwnerRows(buf []byte, stride int, visit func([]byte) bool) bool {
	if len(buf) < 4 {
		return false
	}
	count := binary.LittleEndian.Uint32(buf)
	buf = buf[4:]
	if count > uint32(len(buf)/stride) {
		return false
	}
	for range count {
		if !visit(buf[:stride]) {
			return false
		}
		buf = buf[stride:]
	}
	return true
}
