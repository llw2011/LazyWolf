package firewall

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

const exe = `D:\Apps\LazyWolf\bin\lazywolf.exe`

func TestNames(t *testing.T) {
	if got := RuleName(WireGuard, 51888); got != "LazyWolf WireGuard UDP 51888" {
		t.Fatalf("RuleName = %q", got)
	}
	if got := RuleName(Console, 7660); got != "LazyWolf Console TCP 7660" {
		t.Fatalf("RuleName = %q", got)
	}
	for name, want := range map[string]bool{
		"LazyWolf WireGuard UDP 51888":        true,
		"LazyWolf WireGuard UDP 1":            true,
		"LazyWolf WireGuard UDP 65535":        true,
		"LazyWolf Console TCP 7660":           true,
		"LazyWolf WireGuard UDP 65536":        false,
		"LazyWolf WireGuard UDP 99999":        false,
		"LazyWolf WireGuard UDP 0":            false,
		"LazyWolf WireGuard UDP 51888 extra":  false,
		"LazyWolf WireGuard UDP ":             false,
		"LazyWolf Console UDP 7660":           false,
		"LazyWolf WireGuard TCP 51888":        false,
		"lazywolf wireguard udp 51888":        false,
		"LazyWolf Other 1":                    false,
		"Remote Desktop - User Mode (TCP-In)": false,
		"LazyWolf WireGuard UDP 123456":       false,
	} {
		if IsOurs(name) != want {
			t.Errorf("IsOurs(%q) = %v", name, !want)
		}
	}
	if k, p, ok := ParseName("LazyWolf Console TCP 8443"); !ok || k != Console || p != 8443 {
		t.Errorf("ParseName console = %v %d %v", k, p, ok)
	}
	if k, p, ok := ParseName("LazyWolf WireGuard UDP 40000"); !ok || k != WireGuard || p != 40000 {
		t.Errorf("ParseName wg = %v %d %v", k, p, ok)
	}
}

func mustRemote(t *testing.T, list string, given, any bool) Scope {
	t.Helper()
	sc, err := ParseRemote(list, given, any)
	if err != nil {
		t.Fatalf("ParseRemote(%q, %v, %v): %v", list, given, any, err)
	}
	return sc
}

func TestParseRemote(t *testing.T) {
	if sc := mustRemote(t, "", false, false); !sc.Equal(DefaultScope()) || sc.Netsh() != "LocalSubnet" {
		t.Fatalf("default = %+v", sc)
	}
	if sc := mustRemote(t, "", false, true); !sc.Any || sc.Netsh() != "any" || sc.String() != "any address" {
		t.Fatalf("any = %+v", sc)
	}
	sc := mustRemote(t, " 192.168.211.0/24, localsubnet ,fd00:1::/64,10.0.0.5/32", true, false)
	if got := sc.Netsh(); got != "LocalSubnet,10.0.0.5/32,192.168.211.0/24,fd00:1::/64" {
		t.Fatalf("Netsh = %q", got)
	}
	if got := sc.String(); got != "LocalSubnet, 10.0.0.5/32, 192.168.211.0/24, fd00:1::/64" {
		t.Fatalf("String = %q", got)
	}
	if sc := mustRemote(t, "192.168.211.0/24", true, false); sc.LocalSubnet || len(sc.Prefixes) != 1 {
		t.Fatalf("no LocalSubnet unless listed: %+v", sc)
	}
	if sc := mustRemote(t, "0.0.0.0/0,::/0", true, true); !sc.Any {
		t.Fatalf("/0 with -any-remote = %+v", sc)
	}
	for _, c := range []struct {
		list string
		any  bool
		want string
	}{
		{"", false, "empty"},
		{"  ", false, "empty"},
		{"LocalSubnet,", false, "empty entry"},
		{",192.168.211.0/24", false, "empty entry"},
		{"192.168.211.1/24", false, "host bits set; did you mean 192.168.211.0/24"},
		{"fd00::1/64", false, "host bits"},
		{"192.168.211.5", false, "needs a prefix length (192.168.211.5/32)"},
		{"fe80::1%eth0/64", false, "not an IPv4/IPv6 CIDR"},
		{"192.168.211.0/33", false, "not an IPv4/IPv6 CIDR"},
		{"192.168.211.0/255.255.255.0", false, "not an IPv4/IPv6 CIDR"},
		{"10.0.0.0-10.0.0.9", false, "not an IPv4/IPv6 CIDR"},
		{"Internet", false, "not an IPv4/IPv6 CIDR"},
		{"any", false, "not an IPv4/IPv6 CIDR"},
		{"*", false, "not an IPv4/IPv6 CIDR"},
		{"::ffff:192.168.211.0/120", false, "dotted form"},
		{"0.0.0.0/0", false, "pass -any-remote"},
		{"::/0", false, "pass -any-remote"},
		{"LocalSubnet,LocalSubnet", false, "twice"},
		{"10.0.0.0/8,10.0.0.0/8", false, "twice"},
		{"LocalSubnet", true, "-any-remote allows every address"},
		{"0.0.0.0/0,10.0.0.0/8", true, "-any-remote allows every address"},
		{strings.Repeat("10.0.0.0/8,", MaxRemote) + "10.0.0.0/8", false, "at most"},
	} {
		_, err := ParseRemote(c.list, true, c.any)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("ParseRemote(%q, any=%v) err = %v, want %q", c.list, c.any, err, c.want)
		}
	}
}

func TestParseRuleRemote(t *testing.T) {
	want := mustRemote(t, "LocalSubnet,192.168.211.0/24,fd00:1::/64,10.0.0.5/32", true, false)
	for _, v := range []string{
		"LocalSubnet,192.168.211.0/255.255.255.0,fd00:1::/64,10.0.0.5/255.255.255.255",
		"192.168.211.0/24, LocalSubnet, 10.0.0.5, fd00:1::/64",
		"localsubnet,10.0.0.5/32,fd00:1::/64,192.168.211.0/24,192.168.211.0/24",
	} {
		got, ok := ParseRuleRemote(v)
		if !ok || !got.Equal(want) {
			t.Errorf("ParseRuleRemote(%q) = %+v %v", v, got, ok)
		}
	}
	if got, ok := ParseRuleRemote("*"); !ok || !got.Any {
		t.Errorf("* = %+v %v", got, ok)
	}
	if got, ok := ParseRuleRemote("LocalSubnet"); !ok || !got.Equal(DefaultScope()) {
		t.Errorf("LocalSubnet = %+v %v", got, ok)
	}
	for _, v := range []string{"", "DNS", "10.0.0.1-10.0.0.9", "LocalSubnet,10.0.0.1-10.0.0.9", "10.0.0.0/255.0.255.0", "fd00::/255.255.0.0", "10.0.0.0/40"} {
		if _, ok := ParseRuleRemote(v); ok {
			t.Errorf("ParseRuleRemote(%q) ok", v)
		}
	}
	if (Scope{Any: true}).Equal(DefaultScope()) || !(Scope{Any: true}).Equal(Scope{Any: true}) || !(Scope{}).Empty() {
		t.Error("Equal/Empty")
	}
	if got := maskBits(netip.MustParseAddr("255.255.240.0")); got != 20 {
		t.Errorf("maskBits = %d", got)
	}
}

func spec() Spec { return Spec{Port: 51888, Program: exe, Remote: DefaultScope()} }

func TestValidate(t *testing.T) {
	if err := spec().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mut := range []func(*Spec){
		func(s *Spec) { s.Port = 0 },
		func(s *Spec) { s.Program = `lazywolf.exe` },
		func(s *Spec) { s.Program = `D:\Apps\LazyWolf\bin\lazywolf` },
		func(s *Spec) { s.Program = `E:\a"b\lazywolf.exe` },
		func(s *Spec) { s.Program = "E:\\a\nb\\lazywolf.exe" },
		func(s *Spec) { s.Remote = Scope{} },
	} {
		s := spec()
		mut(&s)
		if s.Validate() == nil {
			t.Errorf("Validate(%+v) accepted", s)
		}
	}
}

func TestWantsAndAddArgs(t *testing.T) {
	s := spec()
	if w := s.Wants(); len(w) != 1 || w[0] != (Want{WireGuard, 51888}) {
		t.Fatalf("Wants = %+v", w)
	}
	got := AddArgs(s, s.Wants()[0])
	want := []string{"advfirewall", "firewall", "add", "rule",
		"name=LazyWolf WireGuard UDP 51888", "description=" + WireGuard.Description(),
		"dir=in", "action=allow", "protocol=UDP", "localport=51888",
		"remoteip=LocalSubnet", "profile=domain,private", "program=" + exe,
		"interfacetype=any", "edge=no", "enable=yes"}
	if !slices.Equal(got, want) {
		t.Fatalf("AddArgs =\n%q\nwant\n%q", got, want)
	}
	s.Console, s.Public = 7660, true
	s.Remote = mustRemote(t, "LocalSubnet,192.168.211.0/24", true, false)
	ws := s.Wants()
	if len(ws) != 2 || ws[1] != (Want{Console, 7660}) {
		t.Fatalf("Wants = %+v", ws)
	}
	c := AddArgs(s, ws[1])
	for _, a := range []string{"name=LazyWolf Console TCP 7660", "protocol=TCP", "localport=7660",
		"remoteip=LocalSubnet,192.168.211.0/24", "profile=domain,private,public", "program=" + exe, "description=" + Console.Description()} {
		if !slices.Contains(c, a) {
			t.Errorf("console AddArgs lacks %q: %q", a, c)
		}
	}
	s.Remote = Scope{Any: true}
	if !slices.Contains(AddArgs(s, ws[0]), "remoteip=any") {
		t.Error("any remote")
	}
}

func TestDeleteArgs(t *testing.T) {
	got, err := DeleteArgs("LazyWolf WireGuard UDP 51888")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"advfirewall", "firewall", "delete", "rule", "name=LazyWolf WireGuard UDP 51888", "dir=in", "protocol=UDP"}
	if !slices.Equal(got, want) {
		t.Fatalf("DeleteArgs = %q", got)
	}
	got, err = DeleteArgs("LazyWolf Console TCP 7660")
	if err != nil || got[len(got)-1] != "protocol=TCP" || got[4] != "name=LazyWolf Console TCP 7660" {
		t.Fatalf("DeleteArgs console = %q %v", got, err)
	}
	for _, n := range []string{"all", "Remote Desktop - User Mode (TCP-In)", "LazyWolf WireGuard UDP 51888 extra", "LazyWolf Console TCP 0", ""} {
		if _, err := DeleteArgs(n); err == nil {
			t.Errorf("DeleteArgs(%q) accepted", n)
		}
	}
}

func TestAddError(t *testing.T) {
	cause := errors.New("netsh.exe: exit status 1")
	e := AddError("LazyWolf WireGuard UDP 51888", true, cause)
	for _, w := range []string{`old rule "LazyWolf WireGuard UDP 51888" was removed`, "nothing allows this port now", "retry 'lazywolf firewall install'", "exit status 1"} {
		if !strings.Contains(e.Error(), w) {
			t.Errorf("AddError(removed) lacks %q: %v", w, e)
		}
	}
	if !errors.Is(e, cause) {
		t.Error("cause not wrapped")
	}
	if e := AddError("LazyWolf WireGuard UDP 51888", false, cause); strings.Contains(e.Error(), "removed") || !errors.Is(e, cause) {
		t.Errorf("AddError(fresh) = %v", e)
	}
}

func TestEncodedStatusScript(t *testing.T) {
	b, err := base64.StdEncoding.DecodeString(EncodedStatusScript())
	if err != nil || len(b)%2 != 0 {
		t.Fatalf("decode: %v (len %d)", err, len(b))
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	s := string(utf16.Decode(u))
	if s != statusScript {
		t.Fatal("round trip differs")
	}
	for _, want := range []string{"HNetCfg.FwPolicy2", "-like 'LazyWolf *'", "$ErrorActionPreference = 'Stop'"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	// Read only: no verbs that change anything.
	for _, bad := range []string{".Add(", ".Remove(", "Set-", "New-NetFirewallRule", "Remove-NetFirewallRule", "netsh"} {
		if strings.Contains(s, bad) {
			t.Errorf("status script contains %q", bad)
		}
	}
}

const sample = "\ufeff" + `{"Rules":[
 {"Name":"LazyWolf WireGuard UDP 51888","Enabled":true,"Direction":1,"Action":1,"Protocol":17,"LocalPorts":"51888","RemoteAddresses":"LocalSubnet,192.168.211.0/255.255.255.0","Profiles":3,"Program":"D:\\Apps\\LazyWolf\\bin\\lazywolf.exe"},
 {"Name":"LazyWolf Console TCP 7660","Enabled":true,"Direction":1,"Action":1,"Protocol":6,"LocalPorts":"7660","RemoteAddresses":"LocalSubnet","Profiles":3,"Program":"D:\\Apps\\LazyWolf\\bin\\lazywolf.exe"},
 {"Name":"LazyWolf WireGuard UDP 51888 extra","Enabled":true,"Direction":1,"Action":1,"Protocol":17,"LocalPorts":"1","RemoteAddresses":"*","Profiles":7,"Program":""},
 {"Name":"LazyWolf Notes","Enabled":true,"Direction":1,"Action":1,"Protocol":6,"LocalPorts":"1","RemoteAddresses":"*","Profiles":7,"Program":""},
 {"Name":"LazyWolf WireGuard UDP 40000","Enabled":false,"Direction":1,"Action":1,"Protocol":17,"LocalPorts":"40000","RemoteAddresses":"*","Profiles":2147483647,"Program":""}
],"Networks":[{"Name":"Example Network","Category":"Private"}]}`

func TestParseStatus(t *testing.T) {
	st, err := ParseStatus([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Names(); !slices.Equal(got, []string{"LazyWolf Console TCP 7660", "LazyWolf WireGuard UDP 40000", "LazyWolf WireGuard UDP 51888"}) {
		t.Fatalf("Names = %q", got)
	}
	rs := st.Find(RuleName(WireGuard, 51888))
	if len(rs) != 1 || rs[0].LocalPorts != "51888" || rs[0].Profiles != 3 || rs[0].Program != exe {
		t.Fatalf("Find = %+v", rs)
	}
	if got := rs[0].RemoteText(); got != "LocalSubnet, 192.168.211.0/24" {
		t.Fatalf("RemoteText = %q", got)
	}
	if len(st.Networks) != 1 || st.Networks[0].Category != "Private" {
		t.Fatalf("Networks = %+v", st.Networks)
	}
	empty, err := ParseStatus([]byte(`{"Rules":[],"Networks":[]}`))
	if err != nil || len(empty.Rules) != 0 {
		t.Fatalf("empty: %+v %v", empty, err)
	}
	for _, bad := range []string{"", "  \r\n", "\ufeff", "not json", `拒绝访问。`} {
		if _, err := ParseStatus([]byte(bad)); err == nil {
			t.Errorf("ParseStatus(%q) accepted", bad)
		}
	}
}

func good() Rule {
	return Rule{Name: RuleName(WireGuard, 51888), Enabled: true, Direction: DirIn, Action: ActionAllow, Protocol: ProtoUDP,
		LocalPorts: "51888", RemoteAddresses: "LocalSubnet", Profiles: ProfileDomain | ProfilePrivate, Program: exe}
}

var wgWant = Want{WireGuard, 51888}

func TestCheck(t *testing.T) {
	s := spec()
	if bad := Check(good(), wgWant, s, true); len(bad) != 0 {
		t.Fatalf("Check(good) = %q", bad)
	}
	r := good()
	r.Program = strings.ToUpper(exe)
	r.RemoteAddresses = "localsubnet"
	if bad := Check(r, wgWant, s, true); len(bad) != 0 {
		t.Fatalf("case-insensitive fields: %q", bad)
	}
	r.Program = `D:\Apps\LazyWolf\bin\..\bin\.\lazywolf.exe`
	if bad := Check(r, wgWant, s, true); len(bad) != 0 {
		t.Fatalf("uncleaned program path: %q", bad)
	}
	for name, tc := range map[string]struct {
		mut  func(*Rule)
		want string
	}{
		"disabled": {func(r *Rule) { r.Enabled = false }, "not enabled"},
		"out":      {func(r *Rule) { r.Direction = 2 }, "not inbound"},
		"block":    {func(r *Rule) { r.Action = 0 }, "action is not allow"},
		"tcp":      {func(r *Rule) { r.Protocol = 6 }, "protocol 6, want UDP (17)"},
		"port":     {func(r *Rule) { r.LocalPorts = "51889" }, `local port "51889"`},
		"remote":   {func(r *Rule) { r.RemoteAddresses = "*" }, `remote "*", want LocalSubnet`},
		"extra":    {func(r *Rule) { r.RemoteAddresses = "LocalSubnet,10.0.0.0/255.0.0.0" }, "remote "},
		"range":    {func(r *Rule) { r.RemoteAddresses = "LocalSubnet,10.0.0.1-10.0.0.9" }, "remote "},
		"public":   {func(r *Rule) { r.Profiles = 7 }, "profiles domain,private,public, want domain,private"},
		"all":      {func(r *Rule) { r.Profiles = profileAll }, "profiles all"},
		"private":  {func(r *Rule) { r.Profiles = ProfilePrivate }, "profiles private"},
		"program":  {func(r *Rule) { r.Program = `C:\old\lazywolf.exe` }, `program "C:\\old\\lazywolf.exe" is not this lazywolf.exe (` + exe + ")"},
		"noprog":   {func(r *Rule) { r.Program = "" }, "is not this lazywolf.exe"},
	} {
		r := good()
		tc.mut(&r)
		bad := Check(r, wgWant, s, true)
		if len(bad) != 1 || !strings.Contains(bad[0], tc.want) {
			t.Errorf("%s: Check = %q, want one containing %q", name, bad, tc.want)
		}
	}
	// Without scope checking, remote and profiles are not judged; the program still is.
	r = good()
	r.RemoteAddresses, r.Profiles = "*", 7
	if bad := Check(r, wgWant, s, false); len(bad) != 0 {
		t.Fatalf("scope off: %q", bad)
	}
	r.Program = `C:\old\lazywolf.exe`
	if bad := Check(r, wgWant, s, false); len(bad) != 1 {
		t.Fatalf("scope off, program: %q", bad)
	}
	// Explicit scope.
	w := good()
	w.Profiles, w.RemoteAddresses = 7, "192.168.211.0/255.255.255.0,LocalSubnet"
	ws := s
	ws.Public, ws.Remote = true, mustRemote(t, "LocalSubnet,192.168.211.0/24", true, false)
	if bad := Check(w, wgWant, ws, true); len(bad) != 0 {
		t.Fatalf("explicit scope: %q", bad)
	}
	// Console rule.
	c := good()
	c.Name, c.Protocol, c.LocalPorts = RuleName(Console, 7660), ProtoTCP, "7660"
	if bad := Check(c, Want{Console, 7660}, s, true); len(bad) != 0 {
		t.Fatalf("console: %q", bad)
	}
	if bad := Check(good(), Want{Console, 7660}, s, true); len(bad) != 2 {
		t.Fatalf("UDP rule as console: %q", bad)
	}
}

func TestSameProgram(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{exe, exe, true},
		{exe, strings.ToLower(exe), true},
		{`D:\Apps\LazyWolf\bin\.\lazywolf.exe`, exe, true},
		{exe, `D:\Apps\LazyWolf\lazywolf.exe`, false},
		{"", exe, false},
		{"", "", true},
	} {
		if got := SameProgram(c.a, c.b); got != c.want {
			t.Errorf("SameProgram(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestDescribe(t *testing.T) {
	if got, want := Describe(good()), "enabled, inbound allow UDP port 51888, profiles domain,private"; got != want {
		t.Fatalf("Describe = %q, want %q", got, want)
	}
	r := good()
	r.Enabled, r.Direction, r.Action, r.Protocol, r.Profiles = false, 2, 0, 1, 0
	if got := Describe(r); got != "DISABLED, outbound block protocol 1 port 51888, profiles none" {
		t.Fatalf("Describe = %q", got)
	}
	r.Protocol = ProtoTCP
	if !strings.Contains(Describe(r), "block TCP port") {
		t.Fatalf("Describe TCP = %q", Describe(r))
	}
	r.RemoteAddresses = "10.0.0.1-10.0.0.9"
	if r.RemoteText() != "10.0.0.1-10.0.0.9" {
		t.Fatalf("RemoteText raw = %q", r.RemoteText())
	}
}
