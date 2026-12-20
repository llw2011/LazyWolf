package engine

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// systemResolverAddrs lists the DNS servers of the adapters that are up,
// in adapter order (GetAdaptersAddresses).
func systemResolverAddrs() []netip.Addr {
	size := uint32(15 << 10)
	var buf []byte
	for range 3 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_UNICAST|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_FRIENDLY_NAME,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
		buf = nil
	}
	if buf == nil {
		return nil
	}
	var out []netip.Addr
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		for d := aa.FirstDnsServerAddress; d != nil; d = d.Next {
			if a, ok := netip.AddrFromSlice(d.Address.IP()); ok {
				out = append(out, a)
			}
		}
	}
	return out
}
