package main

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"lazywolf/internal/store"
)

func listenRow(ip string, port uint16, pid uint32) portListener {
	return portListener{addr: netip.MustParseAddr(ip), port: port, pid: pid}
}

func TestDoctorPortAddressesAndFailures(t *testing.T) {
	set := store.DefaultSettings()
	r := store.Report{StatePresent: true, Settings: set}
	base := portTables{
		tcp4: listenerTable{rows: []portListener{listenRow("192.0.2.20", 7660, 1), listenRow("127.0.0.1", 7777, 2)}},
		udp4: listenerTable{rows: []portListener{listenRow("192.0.2.20", set.ListenPort, 3)}},
	}
	tests := []struct {
		name, console, wg string
		allow             bool
		tables            portTables
		want              []string
		reject            []string
	}{
		{"specific distinct", "127.0.0.1:7660", "127.0.0.1", false, base, []string{"WireGuard UDP 51888: no matching bound socket observed", "console TCP 7660: no matching bound socket observed"}, []string{"potential conflict"}},
		{"wildcard udp", "127.0.0.1:7660", "0.0.0.0", false, base, []string{"WireGuard UDP 51888: potential conflict", "192.0.2.20 (PID 3)"}, nil},
		{"matching tcp", "127.0.0.1:7777", "127.0.0.1", false, base, []string{"console TCP 7777: potential conflict", "127.0.0.1 (PID 2)"}, nil},
		{"ipv6 wildcard", "127.0.0.1:7660", "127.0.0.1", false, portTables{tcp6: listenerTable{rows: []portListener{listenRow("::", 7660, 4)}}}, []string{"console TCP 7660: potential conflict", ":: (PID 4)"}, nil},
		{"v6 query fails", "127.0.0.1:7660", "127.0.0.1", false, portTables{tcp6: listenerTable{err: errors.New("denied")}}, []string{"console TCP 7660: availability unknown"}, []string{"console TCP 7660: no matching bound socket"}},
		{"unresolved host", "example.invalid:7660", "127.0.0.1", true, base, []string{"console TCP 7660: availability unknown"}, []string{"console TCP 7660: no matching bound socket"}},
		{"loopback name ambiguous", "localhost:7660", "127.0.0.1", false, base, []string{"console TCP 7660: availability unknown"}, []string{"console TCP 7660: no matching bound socket"}},
		{"dynamic console", "127.0.0.1:0", "127.0.0.1", false, base, []string{"console TCP: dynamic port"}, nil},
		{"invalid wg", "127.0.0.1:7660", "nope", false, base, []string{"WireGuard UDP: availability unknown"}, []string{"WireGuard UDP 51888: no matching"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			doctorPorts(&b, r, tc.console, tc.wg, tc.allow, tc.tables)
			for _, v := range tc.want {
				if !strings.Contains(b.String(), v) {
					t.Errorf("missing %q in %s", v, b.String())
				}
			}
			for _, v := range tc.reject {
				if strings.Contains(b.String(), v) {
					t.Errorf("unexpected %q in %s", v, b.String())
				}
			}
		})
	}
}

func TestDoctorUnreadableStateIsNotDefaultPort(t *testing.T) {
	var b bytes.Buffer
	doctorPorts(&b, store.Report{StatePresent: true, StateErr: errors.New("bad state")}, "127.0.0.1:7660", "0.0.0.0", false, portTables{})
	if !strings.Contains(b.String(), "WireGuard UDP: availability unknown") || strings.Contains(b.String(), "WireGuard UDP 51888:") {
		t.Fatal(b.String())
	}
}

func TestDoctorUAPIMessageDoesNotClaimRuntimeVerification(t *testing.T) {
	out := captureStdout(t, func() { doctorEngine(store.Report{}, 0) })
	if !strings.Contains(out, "live system UAPI and handshakes not verified") || strings.Contains(out, "UAPI: never opened") {
		t.Fatal(out)
	}
}
