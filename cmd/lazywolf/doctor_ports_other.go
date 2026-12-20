//go:build !windows

package main

import "errors"

func homeIPv4() string { return "" }

func queryListenerTables() portTables {
	err := errors.New("listener inspection is available only on Windows")
	t := listenerTable{err: err}
	return portTables{tcp4: t, tcp6: t, udp4: t, udp6: t}
}
