package main

import (
	"errors"
	"net/netip"
	"testing"
)

func TestLocalBrowserTargetSnapshot(t *testing.T) {
	var tabs portTables
	tabs.tcp4.rows = []portListener{{addr: netip.MustParseAddr("127.0.0.1"), port: 8810}, {addr: netip.MustParseAddr("192.0.2.10"), port: 8811}, {addr: netip.IPv4Unspecified(), port: 8812}}
	tabs.tcp6.rows = []portListener{{addr: netip.IPv6Unspecified(), port: 8813}}
	if tabs.closedLocalPort(8810) || !tabs.closedLocalPort(8811) || tabs.closedLocalPort(8812) || tabs.closedLocalPort(8813) || !tabs.closedLocalPort(8814) {
		t.Fatal("wrong local browser target state")
	}
	tabs.tcp4.err = errors.New("unavailable")
	if tabs.closedLocalPort(8814) {
		t.Fatal("unknown listener state reported as closed")
	}
}
