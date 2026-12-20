//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const maxListenerTable = 16 << 20

var (
	ipHelper       = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedTCP = ipHelper.NewProc("GetExtendedTcpTable")
	getExtendedUDP = ipHelper.NewProc("GetExtendedUdpTable")
)

// The API writes process-owned listen tables to a caller buffer. An
// insufficient buffer can race a connection change, so retry boundedly and
// surface any unresolved race as unknown rather than an empty table.
func readOwnerTable(proc *windows.LazyProc, family uint32, class uint32) ([]byte, error) {
	if err := proc.Find(); err != nil {
		return nil, err
	}
	var size uint32
	code, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
	if syscall.Errno(code) != windows.ERROR_INSUFFICIENT_BUFFER || size < 4 || size > maxListenerTable {
		return nil, fmt.Errorf("listener table size unavailable (%d)", code)
	}
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		code, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
		if code == 0 {
			if size < 4 || int(size) > len(buf) {
				return nil, errors.New("invalid listener table length")
			}
			return buf[:size], nil
		}
		if syscall.Errno(code) != windows.ERROR_INSUFFICIENT_BUFFER || size < 4 || size > maxListenerTable {
			return nil, fmt.Errorf("listener table query failed (%d)", code)
		}
	}
	return nil, errors.New("listener table changed repeatedly")
}

// Layouts are documented MIB_*ROW_OWNER_PID structures. IPv4 addresses and
// the first two bytes of each local-port DWORD are in network byte order;
// counts and PIDs are native little-endian Windows DWORDs. IPv6 scope IDs
// are in network byte order and are not decoded by this diagnostic.
func decodeOwnerTable(data []byte, tcp, ipv6 bool) ([]portListener, error) {
	if len(data) < 4 {
		return nil, errors.New("truncated table")
	}
	rowSize, addrOff, portOff, pidOff := 12, 0, 4, 8
	if tcp {
		rowSize, addrOff, portOff, pidOff = 24, 4, 8, 20
	}
	if ipv6 {
		rowSize, addrOff, portOff, pidOff = 28, 0, 20, 24
		if tcp {
			rowSize, addrOff, portOff, pidOff = 56, 0, 20, 52
		}
	}
	count := uint64(binary.LittleEndian.Uint32(data[:4]))
	if count > uint64((len(data)-4)/rowSize) {
		return nil, errors.New("truncated listener rows")
	}
	rows := make([]portListener, 0, int(count))
	for i := 0; i < int(count); i++ {
		row := data[4+i*rowSize : 4+(i+1)*rowSize]
		if tcp {
			stateOff := 0
			if ipv6 {
				stateOff = 48
			}
			if binary.LittleEndian.Uint32(row[stateOff:stateOff+4]) != 2 {
				return nil, errors.New("unexpected non-listening TCP row")
			}
		}
		var addr netip.Addr
		if ipv6 {
			var raw [16]byte
			copy(raw[:], row[addrOff:addrOff+16])
			addr = netip.AddrFrom16(raw)
		} else {
			var raw [4]byte
			copy(raw[:], row[addrOff:addrOff+4])
			addr = netip.AddrFrom4(raw)
		}
		rows = append(rows, portListener{addr: addr, port: binary.BigEndian.Uint16(row[portOff : portOff+2]), pid: binary.LittleEndian.Uint32(row[pidOff : pidOff+4])})
	}
	return rows, nil
}

func queryListenerTables() portTables {
	query := func(proc *windows.LazyProc, family uint32, class uint32, tcp, ipv6 bool) listenerTable {
		data, err := readOwnerTable(proc, family, class)
		if err != nil {
			return listenerTable{err: err}
		}
		rows, err := decodeOwnerTable(data, tcp, ipv6)
		return listenerTable{rows: rows, err: err}
	}
	// TCP_TABLE_OWNER_PID_LISTENER = 3; UDP_TABLE_OWNER_PID = 1.
	return portTables{
		tcp4: query(getExtendedTCP, windows.AF_INET, 3, true, false),
		tcp6: query(getExtendedTCP, windows.AF_INET6, 3, true, true),
		udp4: query(getExtendedUDP, windows.AF_INET, 1, false, false),
		udp6: query(getExtendedUDP, windows.AF_INET6, 1, false, true),
	}
}
