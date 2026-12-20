//go:build windows

package main

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestHomeLabelOnlyUsesUnambiguousLANAddress(t *testing.T) {
	n := setupLocalNetwork{addrs: []setupAddress{
		{ip: netip.MustParseAddr("10.2.2.5")},
		{ip: netip.MustParseAddr("192.168.23.17"), gateway: true},
	}}
	if got := n.privateHomeAddress(); got != "192.168.23.17" {
		t.Fatal(got)
	}
	n.addrs[0].gateway = true
	if n.privateHomeAddress() != "" {
		t.Fatal("ambiguous gateway")
	}
	n.addrs = n.addrs[:1]
	n.addrs[0].ip = netip.MustParseAddr("203.0.113.44")
	if n.privateHomeAddress() != "" {
		t.Fatal("non-private address exposed")
	}
}

func TestSetupRolesAreIndependent(t *testing.T) {
	for _, tc := range []struct {
		f    setupFootprint
		want string
	}{
		{setupFootprint{}, "new"},
		{setupFootprint{registered: true, image: true}, "installed"},
		{setupFootprint{registered: true, image: true, service: true}, "installed"},
		{setupFootprint{registered: true, image: true, incomplete: true}, "review"},
		{setupFootprint{registered: true}, "review"},
		{setupFootprint{image: true}, "review"},
		{setupFootprint{service: true}, "review"},
		{setupFootprint{retained: true}, "retained"},
	} {
		if got := tc.f.state(); got != tc.want {
			t.Errorf("role state %q, expected %q", got, tc.want)
		}
	}
	if setupClientState("installed", true, false) != "both" ||
		setupClientState("new", true, false) != "managed" ||
		setupClientState("new", false, true) != "unknown" ||
		setupClientState("review", true, false) != "review" {
		t.Fatal("background connection confused with a desktop install")
	}
}

func TestSetupAddressAdvice(t *testing.T) {
	for want, samples := range map[string][]string{
		"public":  {"8.8.8.8", "100.128.0.1", "172.32.0.1"},
		"private": {"192.168.1.14", "10.6.7.8", "172.16.0.1", "172.31.255.254"},
		"shared":  {"100.64.0.1", "100.127.255.254"},
		"none": {"0.0.0.0", "0.1.2.3", "127.0.0.1", "169.254.1.2", "192.0.0.1",
			"192.0.2.21", "192.88.99.2", "198.18.1.2", "198.51.100.1", "203.0.113.9",
			"224.0.0.1", "250.1.1.1", "255.255.255.255", "::1", "2001:db8::1"},
	} {
		for _, sample := range samples {
			if got := setupIPClass(netip.MustParseAddr(sample)); got != want {
				t.Errorf("%s: got %s, want %s", sample, got, want)
			}
		}
	}
	private := setupAddress{netip.MustParseAddr("10.4.3.2"), 50, true}
	public := setupAddress{netip.MustParseAddr("8.8.8.8"), 10, true}
	virtual := setupAddress{netip.MustParseAddr("8.8.4.4"), 1, false}
	for _, tc := range []struct {
		list     []setupAddress
		kind, ip string
	}{
		{nil, "none", "-"},
		{[]setupAddress{virtual}, "unconfirmed", "8.8.4.4"},
		{[]setupAddress{private, virtual}, "private", "10.4.3.2"},
		{[]setupAddress{virtual, private}, "private", "10.4.3.2"},
		{[]setupAddress{public, private}, "multiple", "8.8.8.8"},
		{[]setupAddress{private, public}, "multiple", "8.8.8.8"},
		{[]setupAddress{public, public}, "public", "8.8.8.8"},
	} {
		if kind, ip := setupNetworkInfo(tc.list); kind != tc.kind || ip != tc.ip {
			t.Errorf("got %s %s, want %s %s", kind, ip, tc.kind, tc.ip)
		}
	}
}

// Populate Windows' linked lists without changing the machine's adapters.
func setupTestSocket(ip netip.Addr) windows.SocketAddress {
	raw := new(syscall.RawSockaddrAny)
	if ip.Is4() {
		v4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(raw))
		v4.Family, v4.Addr = syscall.AF_INET, ip.As4()
		return windows.SocketAddress{Sockaddr: raw, SockaddrLength: int32(unsafe.Sizeof(*v4))}
	}
	v6 := (*syscall.RawSockaddrInet6)(unsafe.Pointer(raw))
	v6.Family, v6.Addr = syscall.AF_INET6, ip.As16()
	return windows.SocketAddress{Sockaddr: raw, SockaddrLength: int32(unsafe.Sizeof(*v6))}
}

func setupTestAdapter(prefixes []string, gateways ...string) *windows.IpAdapterAddresses {
	a := &windows.IpAdapterAddresses{OperStatus: windows.IfOperStatusUp, Ipv4Metric: 10}
	for _, raw := range prefixes {
		p := netip.MustParsePrefix(raw)
		a.FirstUnicastAddress = &windows.IpAdapterUnicastAddress{
			Next: a.FirstUnicastAddress, Address: setupTestSocket(p.Addr()),
			DadState: windows.IpDadStatePreferred, OnLinkPrefixLength: uint8(p.Bits()),
		}
	}
	for _, raw := range gateways {
		a.FirstGatewayAddress = &windows.IpAdapterGatewayAddress{
			Next: a.FirstGatewayAddress, Address: setupTestSocket(netip.MustParseAddr(raw)),
		}
	}
	return a
}

func TestSetupOfflineAdvice(t *testing.T) {
	for _, tc := range []struct {
		name                string
		prefixes, gateways  []string
		kind, address, list string
	}{
		{"offline", nil, nil, "none", "-", "-"},
		{"invalid", []string{"127.0.0.1/8", "169.254.1.2/16", "203.0.113.2/24", "::1/128"}, nil,
			"none", "-", "-"},
		{"single", []string{"8.8.8.8/24"}, nil, "unconfirmed", "8.8.8.8", "8.8.8.8"},
		{"shared", []string{"100.64.1.2/24"}, nil, "shared", "100.64.1.2", "100.64.1.2"},
		{"public", []string{"8.8.8.8/24"}, []string{"8.8.8.1"}, "public", "8.8.8.8", "8.8.8.8"},
		{"same NIC", []string{"10.1.1.9/24", "10.2.2.7/24"}, []string{"10.2.2.1"},
			"private", "10.2.2.7", "10.1.1.9,10.2.2.7"},
		{"per-address prefix", []string{"10.0.1.130/25", "10.0.2.10/22"}, []string{"10.0.1.1"},
			"private", "10.0.2.10", "10.0.1.130,10.0.2.10"},
		{"two matches", []string{"10.1.1.20/24", "10.1.1.3/24"}, []string{"10.1.1.1"},
			"multiple", "-", "10.1.1.3,10.1.1.20"},
		{"no match", []string{"10.1.1.2/24", "10.2.2.2/24"}, []string{"10.3.3.1"},
			"multiple", "-", "10.1.1.2,10.2.2.2"},
		{"no prefix", []string{"10.1.1.2/0", "10.2.2.2/24"}, []string{"10.1.1.1"},
			"multiple", "-", "10.1.1.2,10.2.2.2"},
		{"no IPv4 gateway", []string{"10.1.1.2/24", "10.2.2.2/24"}, []string{"0.0.0.0", "fe80::1"},
			"multiple", "-", "10.1.1.2,10.2.2.2"},
		{"two gateways one match", []string{"10.1.1.2/24", "10.2.2.2/24"}, []string{"10.2.2.1", "10.2.2.3"},
			"multiple", "-", "10.1.1.2,10.2.2.2"},
		{"duplicates", []string{"10.2.2.2/24", "10.1.1.2/24", "10.2.2.2/24", "127.0.0.1/8"},
			[]string{"10.2.2.1", "10.2.2.1", "0.0.0.0", "fe80::1"}, "private", "10.2.2.2", "10.1.1.2,10.2.2.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n setupLocalNetwork
			n.addAdapter(setupTestAdapter(tc.prefixes, tc.gateways...))
			if kind, address, list := n.advice(); kind != tc.kind || address != tc.address || list != tc.list {
				t.Errorf("got (%s, %s, %s), want (%s, %s, %s)", kind, address, list, tc.kind, tc.address, tc.list)
			}
		})
	}
}

func TestSetupOfflineMultipleAdapters(t *testing.T) {
	var n setupLocalNetwork
	n.addAdapter(setupTestAdapter([]string{"10.1.1.2/24"}, "10.1.1.1"))
	other := setupTestAdapter([]string{"10.1.1.3/24"}, "10.1.1.1")
	other.Ipv4Metric = 1
	n.addAdapter(other)
	if kind, address, list := n.advice(); kind != "multiple" || address != "-" || list != "10.1.1.2,10.1.1.3" {
		t.Fatal("preferred the lower metric despite two gateways")
	}
}

func TestSetupOfflineAddressLimit(t *testing.T) {
	var n setupLocalNetwork
	n.addAdapter(setupTestAdapter([]string{"10.9.0.2/24"}, "10.9.0.1"))
	for i := 40; i >= 1; i-- {
		ip := netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})
		n.addrs = append(n.addrs, setupAddress{ip: ip})
	}
	kind, address, list := n.advice()
	ips := strings.Split(list, ",")
	if kind != "private" || address != "10.9.0.2" || len(ips) != 32 || ips[0] != "10.0.0.1" ||
		ips[30] != "10.0.0.31" || ips[31] != address {
		t.Fatal("bounded list lost the recommendation or address ordering")
	}
	n.addrs = append(n.addrs, setupAddress{ip: netip.MustParseAddr("10.9.0.3"), gateway: true})
	if kind, address, _ := n.advice(); kind != "multiple" || address != "-" {
		t.Fatal("list limit concealed a second matching address")
	}
}

func TestSetupReadOnlyProbe(t *testing.T) {
	var out bytes.Buffer
	if cmdServiceIO([]string{"setup-info", "-target", "unused"}, &out, &out) != 2 || out.Len() != 0 {
		t.Fatal("unexpected arguments accepted")
	}
	if cmdServiceIO([]string{"setup-info"}, &out, &out) != 0 {
		t.Fatal("local probe failed")
	}
	lines := strings.Split(out.String(), "\n")
	if len(lines) != 8 || lines[0] != "LW2" || lines[7] != "" {
		t.Fatal("unexpected probe output")
	}
	for _, state := range lines[1:4] {
		switch state {
		case "installed", "new", "managed", "both", "retained", "review", "unknown":
		default:
			t.Fatal("unexpected role state")
		}
	}
	var ips []string
	if lines[6] != "-" {
		ips = strings.Split(lines[6], ",")
		if len(ips) > 32 {
			t.Fatal("too many addresses")
		}
		var prev netip.Addr
		for _, raw := range ips {
			ip, err := netip.ParseAddr(raw)
			if err != nil || setupIPClass(ip) == "none" || prev.IsValid() && !prev.Less(ip) {
				t.Fatal("invalid, duplicate or unordered address")
			}
			prev = ip
		}
	}
	switch lines[4] {
	case "none", "unknown":
		if lines[5] != "-" || len(ips) != 0 {
			t.Fatal("unexpected address without network information")
		}
	case "multiple":
		if lines[5] != "-" || len(ips) < 2 {
			t.Fatal("ambiguous selection should only list addresses")
		}
	case "private", "shared", "public", "unconfirmed":
		if !slices.Contains(ips, lines[5]) {
			t.Fatal("missing recommended address")
		}
	default:
		t.Fatal("unexpected network state")
	}
	t.Logf("client=%s host=%s relay=%s network=%s", lines[1], lines[2], lines[3], lines[4])
}
