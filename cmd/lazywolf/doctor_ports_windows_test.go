//go:build windows

package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestDecodeOwnerTables(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		tcp, v6                           bool
		rowSize, addrOff, portOff, pidOff int
		addr                              netip.Addr
	}{
		{"tcp4", true, false, 24, 4, 8, 20, netip.MustParseAddr("192.0.2.7")},
		{"udp4", false, false, 12, 0, 4, 8, netip.MustParseAddr("127.0.0.1")},
		{"tcp6", true, true, 56, 0, 20, 52, netip.MustParseAddr("2001:db8::1")},
		{"udp6", false, true, 28, 0, 20, 24, netip.MustParseAddr("::1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 4+tc.rowSize)
			binary.LittleEndian.PutUint32(data, 1)
			row := data[4:]
			if tc.tcp {
				if tc.v6 {
					binary.LittleEndian.PutUint32(row[48:], 2)
				} else {
					binary.LittleEndian.PutUint32(row, 2)
				}
			}
			copy(row[tc.addrOff:], tc.addr.AsSlice())
			binary.BigEndian.PutUint16(row[tc.portOff:], 51888)
			binary.LittleEndian.PutUint32(row[tc.pidOff:], 1234)
			rows, err := decodeOwnerTable(data, tc.tcp, tc.v6)
			if err != nil || len(rows) != 1 || rows[0].addr != tc.addr || rows[0].port != 51888 || rows[0].pid != 1234 {
				t.Fatalf("rows=%v error=%v", rows, err)
			}
			if _, err := decodeOwnerTable(data[:len(data)-1], tc.tcp, tc.v6); err == nil {
				t.Fatal("truncated table accepted")
			}
			if tc.tcp {
				if tc.v6 {
					binary.LittleEndian.PutUint32(row[48:], 5)
				} else {
					binary.LittleEndian.PutUint32(row, 5)
				}
				if _, err := decodeOwnerTable(data, tc.tcp, tc.v6); err == nil {
					t.Fatal("non-listening row accepted")
				}
			}
		})
	}
}

func TestSystemListenerSnapshotIsReadOnly(t *testing.T) {
	// No bind or listener is created. Even when permissions deny a table,
	// callers must receive an explicit error rather than an empty-success row.
	tables := queryListenerTables()
	for _, table := range []listenerTable{tables.tcp4, tables.tcp6, tables.udp4, tables.udp6} {
		if table.err != nil {
			continue
		}
		for _, row := range table.rows {
			if !row.addr.IsValid() {
				t.Fatal("system table returned an invalid address")
			}
		}
	}
}
