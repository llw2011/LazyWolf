//go:build windows

package rolemaintenance

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/winlocal"
)

// The connection table covers both the control connection and public streams
// of a relay, and the home server's HTTP(S) sessions. Do not probe a public
// endpoint or consider a listener itself an active client.
var tcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

func noConnections(buf []byte, pid uint32, v6 bool) bool {
	if len(buf) < 4 || pid == 0 {
		return false
	}
	stride := 24 // MIB_TCPROW_OWNER_PID
	if v6 {
		stride = 56 // MIB_TCP6ROW_OWNER_PID
	}
	n := binary.LittleEndian.Uint32(buf)
	buf = buf[4:]
	if n > uint32(len(buf)/stride) {
		return false
	}
	for range n {
		if binary.LittleEndian.Uint32(buf[stride-4:]) == pid {
			return false
		}
		buf = buf[stride:]
	}
	return true
}

func tcpIdle(pid uint32) bool {
	const connections = 4 // TCP_TABLE_OWNER_PID_CONNECTIONS
	if tcpTable.Find() != nil {
		return false
	}
	for _, af := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		var size uint32
		rc, _, _ := tcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, af, connections, 0)
		if rc != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size < 4 || size > 16<<20 {
			return false
		}
		buf := make([]byte, size+4096)
		size = uint32(len(buf))
		rc, _, _ = tcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, af, connections, 0)
		if rc != 0 || size > uint32(len(buf)) || !noConnections(buf[:size], pid, af == windows.AF_INET6) {
			return false
		}
	}
	return true
}

// UDP has no connection table. Never terminate a running home server with a
// configured active peer, even when there happen to be no TCP sessions.
func peerBlocker(raw []byte) int {
	var state struct {
		Version int
		Devices []struct{ Status string }
	}
	if json.Unmarshal(raw, &state) != nil || state.Version <= 0 || state.Devices == nil {
		return unknownActivity
	}
	for _, d := range state.Devices {
		switch d.Status {
		case "active":
			return configured
		case "revoked", "pending":
		default:
			return unknownActivity
		}
	}
	return 0
}

func (i Info) blocker(data string) int {
	if i.Role == Relay {
		panel, err := windows.OpenMutex(windows.SYNCHRONIZE, false, windows.StringToUTF16Ptr("Global\\LazyWolfRelayPanel"))
		if panel != 0 {
			windows.CloseHandle(panel)
		}
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return panelOpen
		}
	}
	if !i.Running {
		return 0
	}
	if i.Role == Host {
		f, err := winlocal.OpenLocked(filepath.Join(data, "state.json"))
		if err != nil {
			return unknownActivity
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
		if err != nil || len(b) > 16<<20 {
			return unknownActivity
		}
		if code := peerBlocker(b); code != 0 {
			return code
		}
	}
	if !tcpIdle(i.pid) {
		return busy
	}
	return 0
}
