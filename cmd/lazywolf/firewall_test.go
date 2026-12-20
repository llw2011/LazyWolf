package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/firewall"
)

const fwExe = `E:\lw\lazywolf.exe`

func fwRule(k firewall.Kind, port string, profiles int) firewall.Rule {
	proto := firewall.ProtoUDP
	name := "LazyWolf WireGuard UDP " + port
	if k == firewall.Console {
		proto, name = firewall.ProtoTCP, "LazyWolf Console TCP "+port
	}
	return firewall.Rule{Name: name, Enabled: true, Direction: firewall.DirIn,
		Action: firewall.ActionAllow, Protocol: proto, LocalPorts: port, RemoteAddresses: "LocalSubnet",
		Profiles: profiles, Program: fwExe}
}

func TestReportFirewall(t *testing.T) {
	spec := firewall.Spec{Port: 51888, Program: fwExe, Remote: firewall.DefaultScope()}
	lan := spec
	lan.Console = 7660
	wide := spec
	wide.Remote, _ = firewall.ParseRemote("LocalSubnet,192.168.211.0/24", true, false)
	priv := []firewall.Network{{Name: "LAN", Category: "Private"}}
	pub := []firewall.Network{{Name: "Cafe", Category: "Public"}}
	dp := firewall.ProfileDomain | firewall.ProfilePrivate
	wg := fwRule(firewall.WireGuard, "51888", dp)
	con := fwRule(firewall.Console, "7660", dp)
	with := func(r firewall.Rule, f func(*firewall.Rule)) firewall.Rule { f(&r); return r }
	rules := func(rs ...firewall.Rule) []firewall.Rule { return rs }
	for name, tc := range map[string]struct {
		st      firewall.Status
		spec    firewall.Spec
		scope   bool
		ok      bool
		want    []string
		notWant []string
	}{
		"absent": {firewall.Status{Networks: priv}, spec, false, false,
			[]string{`[warn] firewall rule "LazyWolf WireGuard UDP 51888": absent`, `network "LAN": Private`}, []string{"Console"}},
		"ok": {firewall.Status{Rules: rules(wg), Networks: priv}, spec, false, true,
			[]string{": present", "inbound allow UDP port 51888, profiles domain,private", "remote scope: LocalSubnet", `program E:\lw\lazywolf.exe`},
			[]string{"[warn]", "wanted remote scope"}},
		"wide shown, not judged": {firewall.Status{Rules: rules(with(wg, func(r *firewall.Rule) { r.Profiles, r.RemoteAddresses = 7, "*" })), Networks: pub}, spec, false, true,
			[]string{"remote scope: any address", `network "Cafe": Public`}, []string{"[warn]"}},
		"explicit scope matches": {firewall.Status{Rules: rules(with(wg, func(r *firewall.Rule) { r.RemoteAddresses = "LocalSubnet,192.168.211.0/255.255.255.0" }))}, wide, true, true,
			[]string{"remote scope: LocalSubnet, 192.168.211.0/24", "wanted remote scope: LocalSubnet, 192.168.211.0/24"}, []string{"[warn]"}},
		"explicit scope differs": {firewall.Status{Rules: rules(wg)}, wide, true, false,
			[]string{`[warn] remote "LocalSubnet", want LocalSubnet, 192.168.211.0/24; re-run 'lazywolf firewall install'`}, nil},
		"program moved": {firewall.Status{Rules: rules(with(wg, func(r *firewall.Rule) { r.Program = `C:\old\lazywolf.exe` }))}, spec, false, false,
			[]string{`[warn] program "C:\\old\\lazywolf.exe" is not this lazywolf.exe (E:\lw\lazywolf.exe); re-run 'lazywolf firewall install'`}, nil},
		"disabled": {firewall.Status{Rules: rules(with(wg, func(r *firewall.Rule) { r.Enabled = false }))}, spec, false, false,
			[]string{"[warn] not enabled"}, nil},
		"copies": {firewall.Status{Rules: rules(wg, wg)}, spec, false, false, []string{"2 copies"}, nil},
		"stale": {firewall.Status{Rules: rules(wg, fwRule(firewall.WireGuard, "40000", dp))}, spec, false, true,
			[]string{`stale firewall rule "LazyWolf WireGuard UDP 40000" (port 40000 is not the configured port 51888)`}, nil},
		"public net": {firewall.Status{Rules: rules(wg), Networks: pub}, spec, false, true,
			[]string{`network "Cafe": Public [warn] the rule does not apply on a Public network`}, nil},
		"lan console ok": {firewall.Status{Rules: rules(wg, con)}, lan, false, true,
			[]string{`firewall rule "LazyWolf Console TCP 7660": present`, "inbound allow TCP port 7660"}, []string{"[warn]"}},
		"lan console absent": {firewall.Status{Rules: rules(wg)}, lan, false, false,
			[]string{`[warn] firewall rule "LazyWolf Console TCP 7660": absent, but the console is LAN-enabled`}, nil},
		"console rule, loopback console": {firewall.Status{Rules: rules(wg, con)}, spec, false, true,
			[]string{`[note] firewall rule "LazyWolf Console TCP 7660" is present but the console is loopback-only`}, []string{"[warn]"}},
		"stale console port": {firewall.Status{Rules: rules(wg, con, fwRule(firewall.Console, "8443", dp))}, lan, false, true,
			[]string{`[warn] stale firewall rule "LazyWolf Console TCP 8443" (console port is 7660)`}, nil},
		"console program moved": {firewall.Status{Rules: rules(wg, with(con, func(r *firewall.Rule) { r.Program = `D:\x.exe` }))}, lan, false, false,
			[]string{`program "D:\\x.exe" is not this lazywolf.exe`}, nil},
	} {
		var b bytes.Buffer
		ok := reportFirewall(&b, "  ", tc.st, tc.spec, tc.scope)
		out := b.String()
		if ok != tc.ok {
			t.Errorf("%s: ok = %v\n%s", name, ok, out)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: output lacks %q:\n%s", name, w, out)
			}
		}
		for _, w := range tc.notWant {
			if strings.Contains(out, w) {
				t.Errorf("%s: output has %q:\n%s", name, w, out)
			}
		}
		for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if !strings.HasPrefix(l, "  ") {
				t.Errorf("%s: unindented line %q", name, l)
			}
		}
	}
}

func TestConsoleRulePort(t *testing.T) {
	for _, c := range []struct {
		addr  string
		lan   bool
		port  uint16
		fails bool
	}{
		{"127.0.0.1:7660", false, 0, false},
		{"127.0.0.1:7660", true, 0, false},
		{"localhost:7660", true, 0, false},
		{"[::1]:7660", true, 0, false},
		{"0.0.0.0:7660", true, 7660, false},
		{":8443", true, 8443, false},
		{"192.168.210.188:7661", true, 7661, false},
		{"wolf.lan:7660", true, 7660, false},
		{"0.0.0.0:7660", false, 0, true},
		{"0.0.0.0", true, 0, true},
		{"0.0.0.0:0", true, 0, true},
		{"0.0.0.0:http", true, 0, true},
	} {
		p, err := consoleRulePort(c.addr, c.lan)
		if p != c.port || (err != nil) != c.fails {
			t.Errorf("consoleRulePort(%q, %v) = %d, %v", c.addr, c.lan, p, err)
		}
	}
}

func TestAdminCommand(t *testing.T) {
	got := adminCommand(`D:\Apps\Lazy Wolf's\bin\lazywolf.exe`, []string{"install", "-console", "0.0.0.0:7660", "-allow-lan", "-remote", "LocalSubnet,192.168.211.0/24", "-remote=fd00::/64,LocalSubnet"})
	want := `& 'D:\Apps\Lazy Wolf''s\bin\lazywolf.exe' firewall install -console 0.0.0.0:7660 -allow-lan -remote 'LocalSubnet,192.168.211.0/24' '-remote=fd00::/64,LocalSubnet'`
	if got != want {
		t.Fatalf("adminCommand =\n%s\nwant\n%s", got, want)
	}
	if got := adminCommand(`C:\x\lazywolf.exe`, []string{"uninstall"}); got != `& 'C:\x\lazywolf.exe' firewall uninstall` {
		t.Fatalf("adminCommand = %s", got)
	}
}

func TestWithin(t *testing.T) {
	d := filepath.Join("x", "tmp")
	for p, want := range map[string]bool{
		filepath.Join(d, "go-build1", "a.exe"):  true,
		filepath.Join(d, "a.exe"):               true,
		filepath.Join("x", "tmpother", "a.exe"): false,
		filepath.Join("x", "a.exe"):             false,
		d:                                       true,
	} {
		if within(p, d) != want {
			t.Errorf("within(%q, %q) = %v", p, d, !want)
		}
	}
	if !transientExe(filepath.Join("C:", "Users", "u", "go-build123", "b001", "exe", "lazywolf.exe")) {
		t.Error("go-build path not transient")
	}
}
