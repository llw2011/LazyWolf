//go:build !windows

package engine

import (
	"bufio"
	"net/netip"
	"os"
	"strings"
)

// systemResolverAddrs reads the nameserver lines of /etc/resolv.conf.
func systemResolverAddrs() []netip.Addr {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 && fs[0] == "nameserver" {
			if a, err := netip.ParseAddr(fs[1]); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}
