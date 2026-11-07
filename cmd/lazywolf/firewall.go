package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/firewall"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
)

// fwOpts are the 'firewall install|status' flags.
type fwOpts struct {
	data, console, remote       string
	allowLAN, public, anyRemote bool
	remoteSet                   bool
}

// scopeGiven reports whether the remote scope / profiles were chosen on
// the command line (status then checks them too).
func (o fwOpts) scopeGiven() bool { return o.remoteSet || o.anyRemote || o.public }

// cmdFirewall manages LazyWolf's inbound Windows Firewall rules (WireGuard
// UDP, and the console TCP port when it is LAN-enabled):
// install | uninstall | status.
func cmdFirewall(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	sub := args[0]
	if sub == "uninstall" {
		if len(args) > 1 {
			fmt.Fprintln(os.Stderr, "firewall uninstall takes no flags (it removes every LazyWolf firewall rule)")
			return 2
		}
		names, err := firewall.Uninstall()
		for _, n := range names {
			fmt.Printf("removed firewall rule %q\n", n)
		}
		if err != nil {
			return firewallErr(err, args)
		}
		if len(names) == 0 {
			fmt.Println("no LazyWolf firewall rule present; nothing changed")
		}
		return 0
	}
	if sub != "install" && sub != "status" {
		usage()
		return 2
	}
	var o fwOpts
	fs := flag.NewFlagSet("firewall "+sub, flag.ExitOnError)
	fs.StringVar(&o.data, "data", "", dataFlagHelp)
	fs.StringVar(&o.console, "console", "127.0.0.1:7660", "console address 'run' uses; with -allow-lan and a non-loopback address the console TCP port gets a rule too")
	fs.BoolVar(&o.allowLAN, "allow-lan", false, "as for 'run'")
	fs.BoolVar(&o.public, "public", false, "also allow on the Public network profile (default: Domain and Private only)")
	fs.StringVar(&o.remote, "remote", "", "remote addresses: comma-separated IPv4/IPv6 CIDRs and/or LocalSubnet (default LocalSubnet)")
	fs.BoolVar(&o.anyRemote, "any-remote", false, "allow any remote address")
	_ = fs.Parse(args[1:])
	if fs.NArg() > 0 {
		usage()
		return 2
	}
	fs.Visit(func(f *flag.Flag) { o.remoteSet = o.remoteSet || f.Name == "remote" })
	spec, err := firewallSpec(o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "firewall: %v\n", err)
		return 1
	}
	if sub == "install" {
		rs, err := firewall.Install(spec)
		for _, r := range rs {
			fmt.Printf("firewall rule %q installed: %s\n  remote scope: %s\n  program %s\n", r.Name, firewall.Describe(r), r.RemoteText(), r.Program)
		}
		if err != nil {
			return firewallErr(err, args)
		}
		if spec.Console == 0 {
			fmt.Println("console is loopback-only (no -allow-lan with a LAN -console address): no console rule needed")
		}
		return 0
	}
	if dataDir, err := paths.Resolve(o.data); err == nil {
		if _, ok, _ := fwSettings(dataDir); !ok {
			fmt.Printf("data dir %s: not initialized (nothing created); checking against the default listen port\n", dataDir)
		}
	}
	st, err := firewall.Query()
	if err != nil {
		fmt.Fprintf(os.Stderr, "firewall: %v\n", err)
		return 1
	}
	if !reportFirewall(os.Stdout, "", st, spec, o.scopeGiven()) {
		return 1
	}
	return 0
}

func firewallErr(err error, args []string) int {
	fmt.Fprintf(os.Stderr, "firewall: %v\n", err)
	if errors.Is(err, firewall.ErrNotElevated) {
		exe, _ := os.Executable()
		fmt.Fprintf(os.Stderr, "run this in a PowerShell opened with \"Run as administrator\":\n  %s\n", adminCommand(exe, args))
	}
	return 1
}

var psBare = regexp.MustCompile(`^[A-Za-z0-9_./:=\\-]+$`)

// adminCommand is the PowerShell line that runs exe with args, each
// argument quoted unless it is plainly safe (a comma would otherwise make
// a PowerShell array).
func adminCommand(exe string, args []string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	var b strings.Builder
	b.WriteString("& " + q(exe) + " firewall")
	for _, a := range args {
		if !psBare.MatchString(a) {
			a = q(a)
		}
		b.WriteString(" " + a)
	}
	return b.String()
}

// consoleRulePort is the console TCP port that needs a firewall rule: the
// -console port when the console is LAN-enabled (-allow-lan and a
// non-loopback address), else 0. A LAN address without -allow-lan is
// refused, as 'run' refuses it.
func consoleRulePort(addr string, allowLAN bool) (uint16, error) {
	if err := checkConsoleAddr(addr, allowLAN); err != nil {
		return 0, err
	}
	host, port, _ := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); host == "localhost" || ip != nil && ip.IsLoopback() {
		return 0, nil
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		if claimuri.LooksLikeClaim(port) {
			return 0, errors.New("bad -console port: " + claimuri.NotA("a port"))
		}
		return 0, fmt.Errorf("bad -console port %q", port)
	}
	return uint16(p), nil
}

// thisExe is the resolved path of the running lazywolf.exe.
func thisExe() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", fmt.Errorf("locate lazywolf.exe: %w", err)
	}
	return exe, nil
}

// firewallSpec is the wanted rule set for this exe, the configured listen
// port (state.json, or the default when there is none yet) and the flags.
func firewallSpec(o fwOpts) (firewall.Spec, error) {
	exe, err := thisExe()
	if err != nil {
		return firewall.Spec{}, err
	}
	if transientExe(exe) {
		return firewall.Spec{}, fmt.Errorf("%s looks like a temporary build ('go run' or a temp folder); build lazywolf.exe to a stable path and run it from there", exe)
	}
	remote, err := firewall.ParseRemote(o.remote, o.remoteSet, o.anyRemote)
	if err != nil {
		return firewall.Spec{}, err
	}
	console, err := consoleRulePort(o.console, o.allowLAN)
	if err != nil {
		return firewall.Spec{}, err
	}
	dataDir, err := paths.Resolve(o.data)
	if err != nil {
		return firewall.Spec{}, err
	}
	set, _, err := fwSettings(dataDir)
	if err != nil {
		return firewall.Spec{}, err
	}
	s := firewall.Spec{Port: set.ListenPort, Console: console, Program: exe, Public: o.public, Remote: remote}
	return s, s.Validate()
}

// fwSettings reads the saved settings without creating anything: on a
// fresh machine (no data dir or no state.json) it returns the defaults and
// initialized=false.
func fwSettings(dataDir string) (set store.Settings, initialized bool, err error) {
	if !paths.Exists(dataDir) {
		return store.DefaultSettings(), false, nil
	}
	r := store.Inspect(dataDir)
	switch {
	case r.StateErr != nil:
		return store.Settings{}, false, fmt.Errorf("%s: %w", store.FileName, r.StateErr)
	case r.StatePresent:
		return r.Settings, true, nil
	}
	return store.DefaultSettings(), false, nil
}

func transientExe(exe string) bool {
	low := strings.ToLower(exe)
	if strings.Contains(low, `\go-build`) || strings.Contains(low, "/go-build") {
		return true
	}
	tmp, err := filepath.EvalSymlinks(os.TempDir())
	return err == nil && within(low, strings.ToLower(tmp))
}

func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// reportFirewall prints the rules' status against spec, indented by ind.
// With scope it also judges the remote scope and profiles (else it only
// shows them). It returns true if every wanted rule is present once and
// as wanted.
func reportFirewall(w io.Writer, ind string, st firewall.Status, spec firewall.Spec, scope bool) bool {
	ok := true
	var wanted []string
	var wg []firewall.Rule
	for _, want := range spec.Wants() {
		name := want.Name()
		wanted = append(wanted, name)
		rs := st.Find(name)
		if want.Kind == firewall.WireGuard {
			wg = rs
		}
		switch len(rs) {
		case 0:
			ok = false
			if want.Kind == firewall.Console {
				fmt.Fprintf(w, "%s[warn] firewall rule %q: absent, but the console is LAN-enabled; other PCs cannot reach TCP %d. Run 'lazywolf firewall install' with the same -console/-allow-lan flags from an admin prompt\n", ind, name, want.Port)
			} else {
				fmt.Fprintf(w, "%s[warn] firewall rule %q: absent; phones on the LAN cannot reach UDP %d. Install it from an admin prompt: lazywolf firewall install\n", ind, name, want.Port)
			}
		case 1:
			fmt.Fprintf(w, "%sfirewall rule %q: present\n", ind, name)
		default:
			ok = false
			fmt.Fprintf(w, "%s[warn] firewall rule %q: %d copies; 'lazywolf firewall install' replaces them with one\n", ind, name, len(rs))
		}
		for _, r := range rs {
			fmt.Fprintf(w, "%s  %s\n%s  remote scope: %s\n%s  program %s\n", ind, firewall.Describe(r), ind, r.RemoteText(), ind, r.Program)
			for _, b := range firewall.Check(r, want, spec, scope) {
				fmt.Fprintf(w, "%s  [warn] %s; re-run 'lazywolf firewall install' from an admin prompt to fix it\n", ind, b)
				ok = false
			}
		}
	}
	if scope {
		fmt.Fprintf(w, "%swanted remote scope: %s\n", ind, spec.Remote)
	}
	for _, n := range st.Names() {
		if slices.Contains(wanted, n) {
			continue
		}
		k, port, _ := firewall.ParseName(n)
		switch {
		case k == firewall.Console && spec.Console == 0:
			fmt.Fprintf(w, "%s[note] firewall rule %q is present but the console is loopback-only with these flags (-console/-allow-lan); 'lazywolf firewall uninstall' removes all LazyWolf rules\n", ind, n)
		case k == firewall.Console:
			fmt.Fprintf(w, "%s[warn] stale firewall rule %q (console port is %d); 'lazywolf firewall uninstall' removes all LazyWolf rules\n", ind, n, spec.Console)
		default:
			fmt.Fprintf(w, "%s[warn] stale firewall rule %q (port %d is not the configured port %d); 'lazywolf firewall uninstall' removes all LazyWolf rules\n", ind, n, port, spec.Port)
		}
	}
	for _, n := range st.Networks {
		note := ""
		if strings.EqualFold(n.Category, "Public") && !rulePublic(wg) {
			note = " [warn] the rule does not apply on a Public network: mark the network Private, or install with -public"
		}
		fmt.Fprintf(w, "%snetwork %q: %s%s\n", ind, n.Name, n.Category, note)
	}
	return ok
}

func rulePublic(rs []firewall.Rule) bool {
	for _, r := range rs {
		if r.CoversPublic() {
			return true
		}
	}
	return false
}

// doctorFirewall prints the firewall rules' status (read only). console is
// the LAN console port (consoleRulePort), 0 when loopback-only.
func doctorFirewall(w io.Writer, ind string, set store.Settings, console uint16) {
	exe, err := thisExe()
	if err != nil {
		fmt.Fprintf(w, "%s[warn] firewall: %v\n", ind, err)
		return
	}
	st, err := firewall.Query()
	switch {
	case errors.Is(err, firewall.ErrUnsupported):
		fmt.Fprintf(w, "%sfirewall: not checked (Windows only)\n", ind)
		return
	case err != nil:
		fmt.Fprintf(w, "%s[warn] firewall: cannot read the rules: %v\n", ind, err)
		return
	}
	spec := firewall.Spec{Port: set.ListenPort, Console: console, Program: exe, Remote: firewall.DefaultScope()}
	reportFirewall(w, ind, st, spec, false)
}
