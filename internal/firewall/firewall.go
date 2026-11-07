// Package firewall manages LazyWolf's inbound Windows Firewall rules: the
// WireGuard UDP port ("LazyWolf WireGuard UDP <port>") and, when the
// console is LAN-enabled, the console TCP port ("LazyWolf Console TCP
// <port>"). It changes nothing but rules with exactly those names:
// install replaces the rules with the exact names for the configured
// ports, uninstall removes every rule with one of the two name patterns,
// and other rules are never touched.
//
// Rules are added and deleted with netsh advfirewall (language-neutral
// arguments, exit status checked) and read back through the firewall's
// COM API (HNetCfg.FwPolicy2) from PowerShell as JSON: numeric fields,
// no localized text, and it works without elevation (the NetSecurity
// cmdlets are refused to a non-elevated process). Both run as hidden
// child processes; nothing is shown on screen and no UAC prompt is
// raised: changes need an already elevated process.
//
// This file holds the pure parts (names, remote scopes, argument
// building, parsing, checking), tested on every platform; the Windows
// calls are in firewall_windows.go.
package firewall

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"lazywolf/internal/claimuri"
)

// Kind is the kind of a LazyWolf rule.
type Kind int

const (
	WireGuard Kind = iota // inbound UDP on the WireGuard listen port
	Console               // inbound TCP on the LAN console port
)

// NamePrefix starts the name of every rule this package manages.
const NamePrefix = "LazyWolf "

func (k Kind) label() string {
	if k == Console {
		return "Console TCP"
	}
	return "WireGuard UDP"
}

// Protocol is the IANA protocol number of the rule kind.
func (k Kind) Protocol() int {
	if k == Console {
		return ProtoTCP
	}
	return ProtoUDP
}

// ProtoName is the netsh protocol name of the rule kind.
func (k Kind) ProtoName() string {
	if k == Console {
		return "TCP"
	}
	return "UDP"
}

// Description is set on the rules this package adds.
func (k Kind) Description() string {
	if k == Console {
		return "Managed by 'lazywolf firewall': inbound console TCP for LazyWolf"
	}
	return "Managed by 'lazywolf firewall': inbound WireGuard UDP for LazyWolf"
}

var ourName = regexp.MustCompile(`^LazyWolf (WireGuard UDP|Console TCP) ([1-9][0-9]{0,4})$`)

// RuleName is the name of the rule of kind k for port.
func RuleName(k Kind, port uint16) string {
	return NamePrefix + k.label() + " " + strconv.Itoa(int(port))
}

// ParseName returns the kind and port of one of this package's rule names.
func ParseName(name string) (Kind, uint16, bool) {
	m := ourName.FindStringSubmatch(name)
	if m == nil {
		return 0, 0, false
	}
	p, err := strconv.ParseUint(m[2], 10, 16)
	if err != nil {
		return 0, 0, false
	}
	k := WireGuard
	if m[1] == Console.label() {
		k = Console
	}
	return k, uint16(p), true
}

// IsOurs reports whether name is one of this package's rule names.
func IsOurs(name string) bool {
	_, _, ok := ParseName(name)
	return ok
}

// ErrNotElevated: changing the firewall needs an elevated (Administrator)
// process. Nothing was changed.
var ErrNotElevated = errors.New("changing the Windows Firewall needs an elevated (Administrator) prompt; nothing was changed")

// ErrUnsupported is returned off Windows.
var ErrUnsupported = errors.New("the firewall commands manage the Windows Firewall and work on Windows only")

// Scope is a rule's remote address scope: any address, or LocalSubnet
// and/or a set of CIDR prefixes.
type Scope struct {
	Any         bool
	LocalSubnet bool
	Prefixes    []netip.Prefix // masked, distinct, sorted
}

// DefaultScope is LocalSubnet only.
func DefaultScope() Scope { return Scope{LocalSubnet: true} }

// MaxRemote caps the -remote list.
const MaxRemote = 64

// ParseRemote parses -remote: comma-separated IPv4/IPv6 CIDR prefixes and
// the keyword LocalSubnet. given says whether -remote was passed at all,
// anyRemote is -any-remote. Without -remote the scope is LocalSubnet, or
// any address with -any-remote. A prefix must have no host bits set (a
// single host is a.b.c.d/32), and a /0 prefix (every address) is accepted
// only together with -any-remote.
func ParseRemote(list string, given, anyRemote bool) (Scope, error) {
	if !given {
		if anyRemote {
			return Scope{Any: true}, nil
		}
		return DefaultScope(), nil
	}
	if claimuri.LooksLikeClaim(list) {
		return Scope{}, errors.New("-remote: " + claimuri.NotA("a CIDR list"))
	}
	if strings.TrimSpace(list) == "" {
		return Scope{}, errors.New("-remote is empty; give CIDRs like 198.51.100.0/24 and/or LocalSubnet")
	}
	items := strings.Split(list, ",")
	if len(items) > MaxRemote {
		return Scope{}, fmt.Errorf("-remote has %d entries; at most %d", len(items), MaxRemote)
	}
	var sc Scope
	all := 0
	for _, it := range items {
		it = strings.TrimSpace(it)
		switch {
		case it == "":
			return Scope{}, fmt.Errorf("-remote %q has an empty entry", list)
		case strings.EqualFold(it, "LocalSubnet"):
			if sc.LocalSubnet {
				return Scope{}, errors.New("-remote lists LocalSubnet twice")
			}
			sc.LocalSubnet = true
			continue
		}
		p, err := netip.ParsePrefix(it)
		if err != nil {
			if a, aerr := netip.ParseAddr(it); aerr == nil && a.Zone() == "" {
				return Scope{}, fmt.Errorf("-remote %q: a single address needs a prefix length (%s/%d)", it, a, a.BitLen())
			}
			return Scope{}, fmt.Errorf("-remote %q is not an IPv4/IPv6 CIDR (like 198.51.100.0/24) or LocalSubnet", it)
		}
		if p.Addr().Is4In6() {
			return Scope{}, fmt.Errorf("-remote %q: write IPv4 prefixes in dotted form", it)
		}
		if p != p.Masked() {
			return Scope{}, fmt.Errorf("-remote %q has host bits set; did you mean %s (or %s/%d for one host)?", it, p.Masked(), p.Addr(), p.Addr().BitLen())
		}
		if p.Bits() == 0 {
			if !anyRemote {
				return Scope{}, fmt.Errorf("-remote %q allows every address; pass -any-remote if that is what you want", it)
			}
			all++
			continue
		}
		if slices.Contains(sc.Prefixes, p) {
			return Scope{}, fmt.Errorf("-remote lists %s twice", p)
		}
		sc.Prefixes = append(sc.Prefixes, p)
	}
	if anyRemote {
		if all == 0 || sc.LocalSubnet || len(sc.Prefixes) > 0 {
			return Scope{}, errors.New("-any-remote allows every address; drop -remote, or limit the scope with -remote alone")
		}
		return Scope{Any: true}, nil
	}
	sortPrefixes(sc.Prefixes)
	return sc, nil
}

func sortPrefixes(ps []netip.Prefix) {
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
}

// Empty reports whether the scope allows nothing (an invalid rule).
func (sc Scope) Empty() bool { return !sc.Any && !sc.LocalSubnet && len(sc.Prefixes) == 0 }

// Netsh is the scope as a netsh remoteip= value.
func (sc Scope) Netsh() string {
	if sc.Any {
		return "any"
	}
	return strings.Join(sc.items(), ",")
}

// String is the scope for people.
func (sc Scope) String() string {
	switch {
	case sc.Any:
		return "any address"
	case sc.Empty():
		return "none"
	}
	return strings.Join(sc.items(), ", ")
}

func (sc Scope) items() []string {
	var s []string
	if sc.LocalSubnet {
		s = append(s, "LocalSubnet")
	}
	for _, p := range sc.Prefixes {
		s = append(s, p.String())
	}
	return s
}

// Equal reports whether two scopes allow the same addresses as written.
func (sc Scope) Equal(o Scope) bool {
	if sc.Any || o.Any {
		return sc.Any == o.Any
	}
	return sc.LocalSubnet == o.LocalSubnet && slices.Equal(sc.Prefixes, o.Prefixes)
}

// ParseRuleRemote reads the firewall's RemoteAddresses value ("*",
// "LocalSubnet", "198.51.100.0/255.255.255.0", "fd00::/64", "10.0.0.5",
// comma-separated). ok is false for entries this package never writes
// (ranges, other keywords); the scope then holds only what was understood.
func ParseRuleRemote(v string) (sc Scope, ok bool) {
	ok = true
	for _, it := range strings.Split(v, ",") {
		it = strings.TrimSpace(it)
		switch {
		case it == "*" || strings.EqualFold(it, "any"):
			return Scope{Any: true}, true
		case strings.EqualFold(it, "LocalSubnet"):
			sc.LocalSubnet = true
			continue
		}
		p, good := ruleAddr(it)
		if !good {
			ok = false
			continue
		}
		if !slices.Contains(sc.Prefixes, p) {
			sc.Prefixes = append(sc.Prefixes, p)
		}
	}
	sortPrefixes(sc.Prefixes)
	return sc, ok && !sc.Empty()
}

func ruleAddr(s string) (netip.Prefix, bool) {
	addr, mask, slash := strings.Cut(s, "/")
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	bits := a.BitLen()
	if slash {
		if m, err := netip.ParseAddr(mask); err == nil {
			if bits = maskBits(m); bits < 0 || !a.Is4() {
				return netip.Prefix{}, false
			}
		} else if bits, err = strconv.Atoi(mask); err != nil || bits < 0 || bits > a.BitLen() {
			return netip.Prefix{}, false
		}
	}
	return netip.PrefixFrom(a, bits).Masked(), true
}

// maskBits is the length of a contiguous IPv4 netmask, or -1.
func maskBits(m netip.Addr) int {
	if !m.Is4() {
		return -1
	}
	b := m.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n := 0
	for v&0x80000000 != 0 {
		n++
		v <<= 1
	}
	if v != 0 {
		return -1
	}
	return n
}

// Spec is what LazyWolf wants.
type Spec struct {
	Port    uint16 // WireGuard UDP listen port (state.json settings)
	Console uint16 // console TCP port when the console is LAN-enabled; 0 = no console rule
	Program string // absolute path of lazywolf.exe
	Public  bool   // also allow on the Public profile (default: Domain and Private only)
	Remote  Scope  // remote address scope (default LocalSubnet)
}

// Want is one rule of a Spec.
type Want struct {
	Kind Kind
	Port uint16
}

// Name is the rule name of w.
func (w Want) Name() string { return RuleName(w.Kind, w.Port) }

// Wants lists the rules of s: WireGuard always, the console when LAN-enabled.
func (s Spec) Wants() []Want {
	w := []Want{{WireGuard, s.Port}}
	if s.Console != 0 {
		w = append(w, Want{Console, s.Console})
	}
	return w
}

// Validate rejects a spec that would make a wrong or unparsable rule.
func (s Spec) Validate() error {
	switch {
	case s.Port == 0:
		return errors.New("firewall: no UDP port")
	case !filepath.IsAbs(s.Program) || !strings.EqualFold(filepath.Ext(s.Program), ".exe"):
		return fmt.Errorf("firewall: program %q is not an absolute .exe path", s.Program)
	case strings.ContainsAny(s.Program, "\"\r\n"):
		return fmt.Errorf("firewall: program path %q contains a quote or line break", s.Program)
	case s.Remote.Empty():
		return errors.New("firewall: empty remote address scope")
	}
	return nil
}

// Profiles lists the firewall profiles of the rules (netsh spelling).
func (s Spec) Profiles() []string {
	p := []string{"domain", "private"}
	if s.Public {
		p = append(p, "public")
	}
	return p
}

// ProfileBits is the Profile* mask of s.
func (s Spec) ProfileBits() int {
	b := ProfileDomain | ProfilePrivate
	if s.Public {
		b |= ProfilePublic
	}
	return b
}

// AddArgs are the netsh arguments that add rule w of s.
func AddArgs(s Spec, w Want) []string {
	return []string{"advfirewall", "firewall", "add", "rule",
		"name=" + w.Name(),
		"description=" + w.Kind.Description(),
		"dir=in",
		"action=allow",
		"protocol=" + w.Kind.ProtoName(),
		"localport=" + strconv.Itoa(int(w.Port)),
		"remoteip=" + s.Remote.Netsh(),
		"profile=" + strings.Join(s.Profiles(), ","),
		"program=" + s.Program,
		"interfacetype=any",
		"edge=no",
		"enable=yes",
	}
}

// DeleteArgs are the netsh arguments that delete the inbound rules named
// name (of that name's protocol). They refuse a name that is not ours.
func DeleteArgs(name string) ([]string, error) {
	k, _, ok := ParseName(name)
	if !ok {
		return nil, fmt.Errorf("firewall: refusing to delete rule %q: not a LazyWolf rule name", name)
	}
	return []string{"advfirewall", "firewall", "delete", "rule", "name=" + name, "dir=in", "protocol=" + k.ProtoName()}, nil
}

// AddError explains a failed add. removed says the old rule of the same
// name had been deleted just before, so nothing allows the port now.
func AddError(name string, removed bool, err error) error {
	if removed {
		return fmt.Errorf("the old rule %q was removed, but adding its replacement failed, so nothing allows this port now (%w); retry 'lazywolf firewall install' from an administrator prompt", name, err)
	}
	return fmt.Errorf("add rule %q: %w", name, err)
}

// statusScript prints LazyWolf's rules and the connected networks'
// categories as JSON. It only reads. A failure to read the rules is an
// error (exit status 1), never an empty list.
const statusScript = `$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$policy = New-Object -ComObject HNetCfg.FwPolicy2
$rules = @(foreach ($r in $policy.Rules) {
  if ($r.Name -like '` + NamePrefix + `*') {
    [pscustomobject]@{
      Name = [string]$r.Name; Enabled = [bool]$r.Enabled; Direction = [int]$r.Direction; Action = [int]$r.Action
      Protocol = [int]$r.Protocol; LocalPorts = [string]$r.LocalPorts; RemoteAddresses = [string]$r.RemoteAddresses
      Profiles = [int]$r.Profiles; Program = [string]$r.ApplicationName
    }
  }
})
$nets = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ Name = [string]$_.Name; Category = [string]$_.NetworkCategory }
})
ConvertTo-Json -InputObject ([pscustomobject]@{ Rules = $rules; Networks = $nets }) -Depth 4 -Compress
`

// EncodedStatusScript is statusScript for powershell -EncodedCommand.
func EncodedStatusScript() string {
	u := utf16.Encode([]rune(statusScript))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// Firewall COM constants (NET_FW_*).
const (
	DirIn       = 1
	ActionAllow = 1
	ProtoTCP    = 6
	ProtoUDP    = 17

	ProfileDomain  = 1
	ProfilePrivate = 2
	ProfilePublic  = 4
	profileAll     = 0x7fffffff
)

// Rule is one LazyWolf firewall rule as the firewall reports it.
type Rule struct {
	Name            string
	Enabled         bool
	Direction       int // DirIn
	Action          int // ActionAllow
	Protocol        int // ProtoUDP / ProtoTCP
	LocalPorts      string
	RemoteAddresses string // "LocalSubnet", "*", "198.51.100.0/255.255.255.0", ...
	Profiles        int    // Profile* bits
	Program         string
}

// Network is a connected network and its category (Public, Private,
// DomainAuthenticated).
type Network struct {
	Name     string
	Category string
}

// Status is what Query found.
type Status struct {
	Rules    []Rule // only rules with our exact name patterns
	Networks []Network
}

// ParseStatus decodes the status script's output.
func ParseStatus(out []byte) (Status, error) {
	out = []byte(strings.TrimSpace(strings.TrimPrefix(string(out), "\ufeff")))
	if len(out) == 0 {
		return Status{}, errors.New("firewall: empty status output")
	}
	var raw Status
	if err := json.Unmarshal(out, &raw); err != nil {
		return Status{}, fmt.Errorf("firewall: status output: %w", err)
	}
	st := Status{Networks: raw.Networks}
	for _, r := range raw.Rules {
		if IsOurs(r.Name) { // the script's wildcard is a prefix match; keep exact names only
			st.Rules = append(st.Rules, r)
		}
	}
	return st, nil
}

// Find returns the rules named name.
func (st Status) Find(name string) []Rule {
	var out []Rule
	for _, r := range st.Rules {
		if r.Name == name {
			out = append(out, r)
		}
	}
	return out
}

// Names returns the distinct rule names, sorted.
func (st Status) Names() []string {
	var out []string
	for _, r := range st.Rules {
		if !slices.Contains(out, r.Name) {
			out = append(out, r.Name)
		}
	}
	slices.Sort(out)
	return out
}

// CoversPublic reports whether r applies on Public networks.
func (r Rule) CoversPublic() bool { return r.Profiles&ProfilePublic != 0 }

// Scope is r's remote scope as far as it is understood (see ParseRuleRemote).
func (r Rule) Scope() (Scope, bool) { return ParseRuleRemote(r.RemoteAddresses) }

func profileNames(b int) string {
	if b&profileAll == profileAll {
		return "all"
	}
	var n []string
	for _, p := range []struct {
		bit  int
		name string
	}{{ProfileDomain, "domain"}, {ProfilePrivate, "private"}, {ProfilePublic, "public"}} {
		if b&p.bit != 0 {
			n = append(n, p.name)
		}
	}
	if len(n) == 0 {
		return "none"
	}
	return strings.Join(n, ",")
}

// SameProgram reports whether two program paths name the same file:
// equal ignoring case after cleaning, or after resolving symlinks.
func SameProgram(a, b string) bool {
	eq := func(x, y string) bool { return strings.EqualFold(filepath.Clean(x), filepath.Clean(y)) }
	if a == "" || b == "" {
		return a == b
	}
	if eq(a, b) {
		return true
	}
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	return err1 == nil && err2 == nil && eq(ra, rb)
}

// Check lists how r differs from rule w of s. With scope false the remote
// scope and profiles are not compared (they are shown, not judged: status
// without -remote/-any-remote/-public cannot know what was chosen).
func Check(r Rule, w Want, s Spec, scope bool) []string {
	var bad []string
	if !r.Enabled {
		bad = append(bad, "not enabled")
	}
	if r.Direction != DirIn {
		bad = append(bad, "not inbound")
	}
	if r.Action != ActionAllow {
		bad = append(bad, "action is not allow")
	}
	if r.Protocol != w.Kind.Protocol() {
		bad = append(bad, fmt.Sprintf("protocol %d, want %s (%d)", r.Protocol, w.Kind.ProtoName(), w.Kind.Protocol()))
	}
	if port := strconv.Itoa(int(w.Port)); r.LocalPorts != port {
		bad = append(bad, fmt.Sprintf("local port %q, want %s", r.LocalPorts, port))
	}
	if scope {
		if got, ok := r.Scope(); !ok || !got.Equal(s.Remote) {
			bad = append(bad, fmt.Sprintf("remote %q, want %s", r.RemoteAddresses, s.Remote))
		}
		if got, want := r.Profiles&(ProfileDomain|ProfilePrivate|ProfilePublic), s.ProfileBits(); got != want {
			bad = append(bad, fmt.Sprintf("profiles %s, want %s", profileNames(r.Profiles), profileNames(want)))
		}
	}
	if !SameProgram(r.Program, s.Program) {
		bad = append(bad, fmt.Sprintf("program %q is not this lazywolf.exe (%s)", r.Program, s.Program))
	}
	return bad
}

// RemoteText is r's remote scope for people.
func (r Rule) RemoteText() string {
	if sc, ok := r.Scope(); ok {
		return sc.String()
	}
	return r.RemoteAddresses
}

// Describe is a one-line summary of r.
func Describe(r Rule) string {
	en, dir, act := "enabled", "inbound", "allow"
	if !r.Enabled {
		en = "DISABLED"
	}
	if r.Direction != DirIn {
		dir = "outbound"
	}
	if r.Action != ActionAllow {
		act = "block"
	}
	proto := "protocol " + strconv.Itoa(r.Protocol)
	switch r.Protocol {
	case ProtoUDP:
		proto = "UDP"
	case ProtoTCP:
		proto = "TCP"
	}
	return fmt.Sprintf("%s, %s %s %s port %s, profiles %s", en, dir, act, proto, r.LocalPorts, profileNames(r.Profiles))
}
