//go:build windows

package main

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"lazywolf/internal/relaycheck"
)

// Only hints for the role picker. Never execute a discovered program or
// interpret any registration as permission to install, upgrade or stop it.
type setupFootprint struct {
	registered, image, service, retained, incomplete bool
}

func (f setupFootprint) state() string {
	switch {
	case f.incomplete:
		return "review"
	case f.registered && f.image:
		return "installed"
	case f.registered || f.image || f.service:
		return "review"
	case f.retained:
		return "retained"
	default:
		return "new"
	}
}

func setupKey(root registry.Key, path string) (bool, bool) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false, err != registry.ErrNotExist
	}
	key.Close()
	return true, false
}

func inspectRole(root registry.Key, role, dir, image, service, dataKey string) setupFootprint {
	var f setupFootprint
	k, err := registry.OpenKey(root, `Software\LazyWolf\Setup\`+role, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err == nil {
		path, _, e := k.GetStringValue("Path")
		f.registered = e == nil && strings.EqualFold(filepath.Clean(path), dir)
		retry, _, _ := k.GetIntegerValue("Incomplete")
		f.incomplete = !f.registered || retry != 0
		k.Close()
	} else if err != registry.ErrNotExist {
		f.incomplete = true
	}
	if service != "" {
		registered, failed := setupKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+service)
		f.service = registered
		f.incomplete = f.incomplete || failed || (f.registered && !registered)
	}
	if dataKey != "" {
		f.retained, _ = setupKey(registry.LOCAL_MACHINE, `Software\LazyWolf\`+dataKey)
	}
	// Never use a path supplied by a registry value for a filesystem lookup.
	if info, e := os.Lstat(dir); e == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		file, e := os.Lstat(filepath.Join(dir, image))
		f.image = e == nil && file.Mode().IsRegular()
		f.incomplete = f.incomplete || (e != nil && !os.IsNotExist(e))
	} else if !os.IsNotExist(e) {
		f.incomplete = true
	}
	return f
}

func setupRoles() (client, host, relay string) {
	client, host, relay = "unknown", "unknown", "unknown"
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err == nil {
		host = inspectRole(registry.LOCAL_MACHINE, "Host", filepath.Join(pf, "LazyWolf"), "lazywolf.exe", "LazyWolf", "HomeData").state()
		relay = inspectRole(registry.LOCAL_MACHINE, "Relay", filepath.Join(pf, "LazyWolfRelay"), "lazywolf-relay.exe", "LazyWolfRelay", "RelayData").state()
	}
	local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err == nil && filepath.VolumeName(local) != "" && !strings.HasPrefix(local, `\\`) {
		client = inspectRole(registry.CURRENT_USER, "Desktop", filepath.Join(local, "Programs", "LazyWolfDesktop"), "lazywolf-desktop.exe", "", "").state()
	}
	// The optional Windows background client can also exist without the
	// current user's Start menu installation. Do not inspect profiles.
	managed, failed := setupKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\LazyWolfClient`)
	return setupClientState(client, managed, failed), host, relay
}

func setupClientState(client string, managed, failed bool) string {
	if managed && client == "installed" {
		return "both"
	}
	if managed && client == "new" {
		return "managed"
	}
	if failed && client == "new" {
		return "unknown"
	}
	return client
}

var setupShared = netip.MustParsePrefix("100.64.0.0/10")

func setupIPClass(ip netip.Addr) string {
	if !ip.Is4() || !ip.IsGlobalUnicast() {
		return "none"
	}
	if ip.IsPrivate() {
		return "private"
	}
	if setupShared.Contains(ip) {
		return "shared"
	}
	if !relaycheck.IsPublic(ip) {
		return "none"
	}
	return "public"
}

type setupAddress struct {
	ip      netip.Addr
	metric  uint32
	gateway bool
}

// A public-looking adapter address is not evidence of inbound reachability.
// The online comparison checks both the kind and the observed local address.
// A tie-break here must never turn into a recommendation on the first page.
func setupNetworkInfo(addrs []setupAddress) (kind, address string) {
	var pick setupAddress
	multiple := false
	for _, a := range addrs {
		if setupIPClass(a.ip) == "none" {
			continue
		}
		if pick.ip.IsValid() && pick.gateway && a.gateway && a.ip != pick.ip {
			multiple = true
		}
		if !pick.ip.IsValid() || a.gateway && !pick.gateway || a.gateway == pick.gateway &&
			(a.metric < pick.metric || a.metric == pick.metric && a.ip.Less(pick.ip)) {
			pick = a
		}
	}
	if !pick.ip.IsValid() {
		return "none", "-"
	}
	if multiple {
		return "multiple", pick.ip.String()
	}
	kind = setupIPClass(pick.ip)
	if !pick.gateway && kind == "public" {
		kind = "unconfirmed"
	}
	return kind, pick.ip.String()
}

type setupLocalNetwork struct {
	addrs        []setupAddress
	gatewayCount int
}

// The admin label can include a private address only if one is unambiguous.
// Ignore virtual adapters without a matching gateway and public addresses.
func homeIPv4() string {
	n, err := readSetupNetwork()
	if err != nil {
		return ""
	}
	return n.privateHomeAddress()
}

func (n setupLocalNetwork) privateHomeAddress() string {
	var found netip.Addr
	for _, a := range n.addrs {
		if !a.gateway || !a.ip.Is4() || !a.ip.IsPrivate() {
			continue
		}
		if found.IsValid() && found != a.ip {
			return ""
		}
		found = a.ip
	}
	if !found.IsValid() {
		return ""
	}
	return found.String()
}

func (n *setupLocalNetwork) addAdapter(a *windows.IpAdapterAddresses) {
	if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || a.IfType == windows.IF_TYPE_TUNNEL {
		return
	}
	// The same next hop on different interfaces still represents two routes.
	gateways := make(map[netip.Addr]struct{})
	for g := a.FirstGatewayAddress; g != nil; g = g.Next {
		ip, ok := netip.AddrFromSlice(g.Address.IP())
		ip = ip.Unmap()
		if ok && ip.Is4() && !ip.IsUnspecified() {
			gateways[ip] = struct{}{}
		}
	}
	n.gatewayCount += len(gateways)
	for u := a.FirstUnicastAddress; u != nil; u = u.Next {
		ip, ok := netip.AddrFromSlice(u.Address.IP())
		if !ok || u.DadState != windows.IpDadStatePreferred {
			continue
		}
		addr := setupAddress{ip: ip.Unmap(), metric: a.Ipv4Metric}
		// Secondary addresses can have a different prefix on the same NIC.
		// A missing or invalid prefix provides no evidence of a route.
		prefix := netip.PrefixFrom(addr.ip, int(u.OnLinkPrefixLength))
		for gateway := range gateways {
			if prefix.Bits() > 0 && prefix.Contains(gateway) {
				addr.gateway = true
				break
			}
		}
		n.addrs = append(n.addrs, addr)
	}
}

func readSetupNetwork() (setupLocalNetwork, error) {
	var network setupLocalNetwork
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER | windows.GAA_FLAG_SKIP_FRIENDLY_NAME
	size := uint32(15 << 10)
	for i := 0; i < 3 && size > 0 && size <= 4<<20; i++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err == windows.ERROR_NO_DATA {
			return network, nil
		}
		if err != nil {
			return network, err
		}
		for a := first; a != nil; a = a.Next {
			network.addAdapter(a)
		}
		return network, nil
	}
	return network, windows.ERROR_BUFFER_OVERFLOW
}

func setupAdapters() ([]setupAddress, error) {
	network, err := readSetupNetwork()
	return network.addrs, err
}

const setupAddressLimit = 32

func (n setupLocalNetwork) advice() (kind, address, list string) {
	var ips []netip.Addr
	hasMatch := false
	for _, a := range n.addrs {
		if setupIPClass(a.ip) != "none" {
			ips = append(ips, a.ip)
			hasMatch = hasMatch || a.gateway
		}
	}
	if len(ips) == 0 {
		return "none", "-", "-"
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	ips = slices.Compact(ips)
	kind, address = setupNetworkInfo(n.addrs)
	if len(ips) > 1 && (!hasMatch || n.gatewayCount != 1 || kind == "multiple") {
		kind, address = "multiple", "-"
	}

	// Decide using all addresses before bounding the display list.
	names := make([]string, min(len(ips), setupAddressLimit))
	for i := range names {
		names[i] = ips[i].String()
	}
	if address != "-" && !slices.Contains(names, address) {
		names[len(names)-1] = address
	}
	return kind, address, strings.Join(names, ",")
}

// The installer only accepts this fixed, line-oriented, ASCII protocol.
// Nothing here loads user settings, dials a server or starts a listener.
func writeSetupInfo(w io.Writer) int {
	done := make(chan [6]string, 1)
	go func() {
		client, host, relay := setupRoles()
		kind, ip, list := "unknown", "-", "-"
		if network, err := readSetupNetwork(); err == nil {
			kind, ip, list = network.advice()
		}
		done <- [6]string{client, host, relay, kind, ip, list}
	}()
	var v [6]string
	select {
	case v = <-done:
	case <-time.After(1500 * time.Millisecond):
		return 1
	}
	if _, err := fmt.Fprintf(w, "LW2\n%s\n%s\n%s\n%s\n%s\n%s\n", v[0], v[1], v[2], v[3], v[4], v[5]); err != nil {
		return 1
	}
	return 0
}
