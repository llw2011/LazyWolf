package main

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"

	"lazywolf/internal/store"
)

// These tables are snapshots, not bind tests: another process can change its
// listeners immediately afterwards, and the OS can reserve a port without a
// listener. A visible listener can itself use OS-specific sharing options.
type portListener struct {
	addr netip.Addr
	port uint16
	pid  uint32
}

type listenerTable struct {
	rows []portListener
	err  error
}

type portTables struct{ tcp4, tcp6, udp4, udp6 listenerTable }

// Read the OS tables without connecting to the user's web applications.
// Any wildcard IPv6 listener may also accept IPv4, so never claim that
// the web service is missing when it could be listening on both stacks.
func closedLocalPorts() func(uint16) bool {
	return queryListenerTables().closedLocalPort
}

func (t portTables) closedLocalPort(port uint16) bool {
	if t.tcp4.err != nil || t.tcp6.err != nil {
		return false
	}
	for _, table := range []listenerTable{t.tcp4, t.tcp6} {
		for _, row := range table.rows {
			if row.port == port && (row.addr.IsUnspecified() || row.addr.Unmap().String() == "127.0.0.1") {
				return false
			}
		}
	}
	return true
}

type bindTarget struct {
	addrs      []netip.Addr
	any4, any6 bool
	uncertain  bool
}

// A hostname may resolve differently from a previous lookup, and the kernel's
// IPv6-only and port-sharing flags are not exposed by the owner PID tables.
// Therefore hostname and dual-stack cases are always reported conservatively.
func consoleBindTarget(addr string) (bindTarget, uint16, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return bindTarget{}, 0, err
	}
	p, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return bindTarget{}, 0, err
	}
	if host == "" {
		return bindTarget{any4: true, any6: true, uncertain: true}, uint16(p), nil
	}
	if host == "localhost" {
		return bindTarget{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}, uncertain: true}, uint16(p), nil
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return bindTarget{uncertain: true}, uint16(p), nil
	}
	a = a.Unmap()
	if a.IsUnspecified() {
		if a.Is4() {
			return bindTarget{any4: true}, uint16(p), nil
		}
		return bindTarget{any4: true, any6: true, uncertain: true}, uint16(p), nil
	}
	return bindTarget{addrs: []netip.Addr{a}, uncertain: a.Zone() != ""}, uint16(p), nil
}

func ipv4BindTarget(a netip.Addr) bindTarget {
	if a.IsUnspecified() {
		return bindTarget{any4: true}
	}
	return bindTarget{addrs: []netip.Addr{a.Unmap()}}
}

func (t bindTarget) families() (bool, bool) {
	f4, f6 := t.any4, t.any6
	for _, a := range t.addrs {
		if a.Is4() {
			f4 = true
		} else {
			f6 = true
		}
	}
	// An IPv6 wildcard may also own IPv4 via a dual-stack socket.
	if f4 {
		f6 = true
	}
	return f4, f6
}

func (t bindTarget) matches(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is4() {
		if t.any4 {
			return true
		}
		for _, target := range t.addrs {
			if target.Is4() && (a.IsUnspecified() || a == target) {
				return true
			}
		}
		return false
	}
	if t.any6 {
		return true
	}
	if a.IsUnspecified() {
		f4, f6 := t.families()
		return f4 || f6
	}
	for _, target := range t.addrs {
		if target.Is6() && a.WithZone("") == target.WithZone("") {
			return true
		}
	}
	return false
}

func reportPort(w io.Writer, label string, port uint16, target bindTarget, table4, table6 listenerTable) {
	if port == 0 {
		fmt.Fprintf(w, "  %s: dynamic port; no fixed port to inspect\n", label)
		return
	}
	f4, f6 := target.families()
	var matching []portListener
	if f4 {
		for _, row := range table4.rows {
			if row.port == port && target.matches(row.addr) {
				matching = append(matching, row)
			}
		}
	}
	if f6 {
		for _, row := range table6.rows {
			if row.port == port && target.matches(row.addr) {
				matching = append(matching, row)
			}
		}
	}
	sort.Slice(matching, func(i, j int) bool {
		if matching[i].addr != matching[j].addr {
			return matching[i].addr.Less(matching[j].addr)
		}
		return matching[i].pid < matching[j].pid
	})
	if len(matching) > 0 {
		fmt.Fprintf(w, "  %s %d: potential conflict; matching bound socket(s):", label, port)
		const displayLimit = 8
		for _, row := range matching[:min(len(matching), displayLimit)] {
			if row.pid == 0 {
				fmt.Fprintf(w, " %s (PID unavailable)", row.addr)
			} else {
				fmt.Fprintf(w, " %s (PID %d)", row.addr, row.pid)
			}
		}
		if len(matching) > displayLimit {
			fmt.Fprintf(w, " (+%d more)", len(matching)-displayLimit)
		}
		fmt.Fprintln(w)
	}
	if target.uncertain || (!f4 && !f6) || (f4 && table4.err != nil) || (f6 && table6.err != nil) {
		fmt.Fprintf(w, "  %s %d: availability unknown (address or listener table unavailable/ambiguous)\n", label, port)
	} else if len(matching) == 0 {
		fmt.Fprintf(w, "  %s %d: no matching bound socket observed (not a guarantee the port can be bound)\n", label, port)
	}
}

// doctorPorts is read-only: it never opens sockets or changes settings. A bad
// state file does not imply that the default WireGuard port is the real one.
func doctorPorts(w io.Writer, r store.Report, consoleAddr, wgListen string, allowLAN bool, tables portTables) {
	fmt.Fprintln(w, "  port socket snapshot (read-only; TCP listeners and UDP bound sockets; sharing, reservations and later changes are not determined):")
	wg, err := parseWGListen(wgListen)
	switch {
	case err != nil:
		fmt.Fprintln(w, "  WireGuard UDP: availability unknown (invalid -wg-listen)")
	case r.StatePresent && r.StateErr != nil:
		fmt.Fprintln(w, "  WireGuard UDP: availability unknown (configured port unreadable)")
	default:
		settings := store.DefaultSettings()
		if r.StatePresent {
			settings = r.Settings
		}
		reportPort(w, "WireGuard UDP", settings.ListenPort, ipv4BindTarget(wg), tables.udp4, tables.udp6)
	}
	if err := checkConsoleAddr(consoleAddr, allowLAN); err != nil {
		fmt.Fprintln(w, "  console TCP: availability unknown (invalid console address)")
		return
	}
	target, port, err := consoleBindTarget(consoleAddr)
	if err != nil {
		fmt.Fprintln(w, "  console TCP: availability unknown (invalid address or port)")
		return
	}
	reportPort(w, "console TCP", port, target, tables.tcp4, tables.tcp6)
}
