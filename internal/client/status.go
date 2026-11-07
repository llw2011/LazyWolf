package client

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// WriteStatus renders a profile for `client status`. It reads no secrets:
// key material never reaches this function, only whether a PSK exists.
// running reports whether a client run holds the profile lock.
func WriteStatus(w io.Writer, dir string, p *Profile, running bool) {
	fmt.Fprintf(w, "profile %s (%s)\n", p.Name, dir)
	if running {
		fmt.Fprintln(w, "state: running")
	} else {
		fmt.Fprintln(w, "state: not running")
	}
	dns := "none"
	if len(p.DNS) > 0 {
		var s []string
		for _, d := range p.DNS {
			s = append(s, d.String())
		}
		dns = strings.Join(s, ", ")
	}
	fmt.Fprintf(w, "tunnel address: %s  MTU %d  DNS %s\n", p.Address, p.MTU, dns)
	var allowed []string
	for _, a := range p.AllowedIPs {
		allowed = append(allowed, a.String())
	}
	fmt.Fprintf(w, "allowed IPs: %s\n", strings.Join(allowed, ", "))
	if p.PersistentKeepalive > 0 {
		fmt.Fprintf(w, "persistent keepalive: %ds\n", p.PersistentKeepalive)
	} else {
		fmt.Fprintln(w, "persistent keepalive: off")
	}
	fmt.Fprintln(w, "endpoints (priority order):")
	if len(p.Endpoints) == 0 {
		fmt.Fprintf(w, "  none: add one with  client endpoint add -name %s <host:port>\n", p.Name)
	}
	for i, e := range p.Endpoints {
		fmt.Fprintf(w, "  %d. %s\n", i+1, e)
	}
	fmt.Fprintln(w, "forwards:")
	if len(p.Forwards) == 0 {
		fmt.Fprintf(w, "  none: add one with  client forward add -name %s [127.0.0.1:]port=ip:port\n", p.Name)
	}
	for _, f := range p.Forwards {
		fmt.Fprintf(w, "  %s\n", f)
	}
	if p.ConsoleSPKISHA256 != "" {
		fmt.Fprintf(w, "claimed from a console with TLS SPKI pin %s\n", p.ConsoleSPKISHA256)
	}
	what := "private key"
	if p.PresharedKey {
		what = "private key and preshared key"
	}
	state := "sealed with DPAPI (current user)"
	if _, err := os.Stat(filepath.Join(dir, SecretsFile)); err != nil {
		state = "MISSING: re-import the profile"
	}
	fmt.Fprintf(w, "secrets: %s in %s, %s; never shown\n", what, SecretsFile, state)
	if !running {
		fmt.Fprintln(w, "(live connection state appears here while client run is active)")
		return
	}
	live, err := ReadLive(dir)
	if err != nil {
		fmt.Fprintln(w, "live state: not available yet (client run writes status.json about a second after a change)")
		return
	}
	writeLive(w, live, time.Now())
}
