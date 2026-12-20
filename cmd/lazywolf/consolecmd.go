package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/client"
	"lazywolf/internal/console"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/paths"
	"lazywolf/internal/tlscert"
	"lazywolf/internal/tlspin"
)

const consoleUsage = `usage: lazywolf console <command> [flags]

Administers a running LazyWolf through its console API (the same API as the
web page), signed in as the admin for this one command. The password is read
from the terminal without echo, or as one line from redirected stdin; never
from the command line. The session is kept in memory and signed out at exit.

Commands:
  devices                       list devices: id, name, status, purpose, tunnel IP, last handshake (no keys)
  device revoke <id>            revoke a device: it can no longer connect
  device delete <id>            permanently delete a revoked device with its grants and claims;
                                its tunnel IP and public key stay retired (never reused)
  services                      list services
  grants                        list which device may reach which service
  claim new -name <device> [-purpose home|office] [-grant <service>]... [-qr <file.png> [-qr-host <host>]]
                                add a device, grant it services (id or name; repeat -grant or
                                separate with commas) and print a one-time claim link + TLS pin,
                                and both as a lazywolf://claim URI for the phone app; -qr also
                                writes that URI as a QR code PNG (a new file; it holds the token),
                                for the link on -qr-host (default: the first link)
  claim new -device <id> [-grant <service>]... [-qr <file.png> [-qr-host <host>]]
                                a new claim link for an existing pending device

Flags (every command, before or after the arguments):
  -url <url>                    console address (default https://127.0.0.1:7660); http:// only
                                to a loopback console (one run without -allow-lan)
  -tls-spki-sha256 <pin>        the console's TLS public key SHA-256 ('lazywolf tls pin');
                                default: the local console certificate in the data dir, only
                                when -url is this machine (loopback, localhost or one of its own
                                interface IPs); a remote console needs the pin
  -data <dir>                   data dir holding that certificate (default %LOCALAPPDATA%\LazyWolf)
`

const (
	defaultConsoleURL = "https://127.0.0.1:7660"
	consoleTimeout    = 30 * time.Second // one request, login (argon2id) included
)

func cmdConsole(args []string) int { return runConsole(args, readSecretLine, os.Stdout, os.Stderr) }

// stringList is a repeatable, comma-separated flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*l = append(*l, s)
		}
	}
	return nil
}

func runConsole(args []string, read readFunc, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "-help" || args[0] == "--help" {
		fmt.Fprint(stderr, consoleUsage)
		return 2
	}
	cmd, args := args[0], args[1:]
	if cmd == "device" || cmd == "claim" {
		if len(args) == 0 {
			fmt.Fprint(stderr, consoleUsage)
			return 2
		}
		cmd, args = cmd+" "+args[0], args[1:]
	}
	if claimuri.LooksLikeClaim(cmd) {
		// A link or code pasted as the command: never echo it.
		fmt.Fprintf(stderr, "lazywolf console: unknown command: %s\n\n%s", claimuri.NotA("a console command"), consoleUsage)
		return 2
	}
	if pastedFlagArg("lazywolf console "+cmd, args, stderr) {
		return 2
	}
	fs := flag.NewFlagSet("lazywolf console "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	rawURL := fs.String("url", defaultConsoleURL, "console address")
	pinFlag := fs.String("tls-spki-sha256", "", "console TLS public key SHA-256 (default: the local console certificate)")
	dataFlag := fs.String("data", "", dataFlagHelp)
	var name, device, purpose, qrPath, qrHost string
	var grants stringList
	nargs := 0
	switch cmd {
	case "devices", "services", "grants":
	case "device revoke", "device delete":
		nargs = 1
	case "claim new":
		fs.StringVar(&purpose, "purpose", "", "new device purpose: home (default) or office (enhanced mode)")
		fs.StringVar(&name, "name", "", "name of the new device")
		fs.StringVar(&device, "device", "", "id of an existing pending device (instead of -name)")
		fs.Var(&grants, "grant", "service id or name to grant (repeatable, comma-separated)")
		fs.StringVar(&qrPath, "qr", "", "write the claim URI as a QR code to this new PNG file")
		fs.StringVar(&qrHost, "qr-host", "", "with -qr: the link host (or host:port) to encode (default: the first link)")
	default:
		fmt.Fprintf(stderr, "lazywolf console: unknown command %q\n\n%s", cmd, consoleUsage)
		return 2
	}
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != nargs {
		fmt.Fprintf(stderr, "lazywolf console %s: expected %d argument(s), got %d (lazywolf console help)\n", cmd, nargs, len(pos))
		return 2
	}
	// Checked before anything reaches the console: a pasted link or code
	// must neither be echoed nor become a device name.
	vals := []struct{ what, v string }{{"-name: " + claimuri.NotA("a device name"), name}, {"-device: " + claimuri.NotA("a device id"), device},
		{"-qr: " + claimuri.NotA("a file name"), qrPath}, {"-qr-host: " + claimuri.NotA("a host"), qrHost}}
	for _, g := range grants {
		vals = append(vals, struct{ what, v string }{"-grant: " + claimuri.NotA("a service id or name"), g})
	}
	for _, p := range pos {
		vals = append(vals, struct{ what, v string }{"argument: " + claimuri.NotA("a device id"), p})
	}
	for _, x := range vals {
		if claimuri.LooksLikeClaim(x.v) {
			fmt.Fprintf(stderr, "lazywolf console %s: %s\n", cmd, x.what)
			return 2
		}
	}
	if cmd == "claim new" && (name == "") == (device == "") {
		fmt.Fprintln(stderr, "lazywolf console claim new: give exactly one of -name <new device> or -device <pending device id>")
		return 2
	}
	if purpose != "" && (name == "" || !devicecatalog.ValidTarget(purpose)) {
		fmt.Fprintln(stderr, "lazywolf console claim new: -purpose home|office requires a new device (-name)")
		return 2
	}
	if qrHost != "" && qrPath == "" {
		fmt.Fprintln(stderr, "lazywolf console claim new: -qr-host needs -qr <file.png>")
		return 2
	}
	if qrPath != "" {
		// Checked before anything is created: the file must be new.
		if _, err := os.Lstat(qrPath); err == nil || !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "lazywolf console claim new: -qr %s: the file exists (or cannot be checked); give a new file name\n", qrPath)
			return 2
		}
	}
	c, code := newAdminClient(*rawURL, *pinFlag, *dataFlag, stderr)
	if c == nil {
		return code
	}
	defer c.hc.CloseIdleConnections()
	if err := c.login(read); err != nil {
		fmt.Fprintf(stderr, "lazywolf console: sign-in failed: %v\n", err)
		return 1
	}
	defer c.logout()
	switch cmd {
	case "devices":
		err = c.listDevices(stdout)
	case "services":
		err = c.listServices(stdout)
	case "grants":
		err = c.listGrants(stdout)
	case "device revoke":
		var d apiDevice
		if err = c.do("POST", "/api/devices/"+url.PathEscape(pos[0])+"/revoke", nil, &d); err == nil {
			fmt.Fprintf(stdout, "device %q (%s) revoked\n", d.Name, d.ID)
		}
	case "device delete":
		if err = c.do("DELETE", "/api/devices/"+url.PathEscape(pos[0]), nil, nil); err == nil {
			fmt.Fprintf(stdout, "device %s deleted; its tunnel IP and public key stay retired\n", pos[0])
		}
	case "claim new":
		err = c.claimNew(name, device, purpose, grants, qrPath, qrHost, stdout, stderr)
	}
	if err != nil {
		fmt.Fprintf(stderr, "lazywolf console %s: %v\n", cmd, err)
		return 1
	}
	return 0
}

// adminClient is one signed-in console session over a pinned connection.
type adminClient struct {
	base   string // scheme://host:port
	hc     *http.Client
	cookie string // session token, memory only
}

// apiError is a non-2xx console reply.
type apiError struct {
	Status  int
	Kind    string
	Message string
}

func (e *apiError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("%s (%s, HTTP %d)", e.Message, e.Kind, e.Status)
}

func newAdminClient(rawURL, pinFlag, dataFlag string, stderr io.Writer) (*adminClient, int) {
	if claimuri.LooksLikeClaimLink(rawURL) {
		// https:// is normal here; a claim path or code is not.
		fmt.Fprintf(stderr, "lazywolf console: -url: %s; want https://host:port\n", claimuri.NotA("a console address"))
		return nil, 2
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		fmt.Fprintf(stderr, "lazywolf console: -url %q: want https://host:port\n", rawURL)
		return nil, 2
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	base := u.Scheme + "://" + u.Host
	switch u.Scheme {
	case "http":
		if !claimuri.IsLoopbackHost(u.Hostname()) {
			fmt.Fprintf(stderr, "lazywolf console: plain http:// only to a loopback console (127.0.0.1, ::1, localhost); use https:// (the console's -allow-lan mode) with its pin\n")
			return nil, 2
		}
		tr := &http.Transport{Proxy: nil, MaxResponseHeaderBytes: 64 << 10, ResponseHeaderTimeout: consoleTimeout}
		return &adminClient{base: base, hc: &http.Client{Transport: tr, CheckRedirect: noRedirect}}, 0
	case "https":
	default:
		fmt.Fprintf(stderr, "lazywolf console: -url %q: want https://host:port\n", rawURL)
		return nil, 2
	}
	var pin tlspin.Pin
	if pinFlag != "" {
		if pin, err = tlspin.Parse(pinFlag); err != nil {
			fmt.Fprintf(stderr, "lazywolf console: -tls-spki-sha256: %v\n", err)
			return nil, 2
		}
	} else {
		// The local certificate is this machine's console: its pin says
		// nothing about a console elsewhere, and trusting it for another
		// host would make a wrong pin look like an attack (or hide one).
		// Decided from the -url host alone, before any connection.
		if !isLocalHost(u.Hostname()) {
			fmt.Fprintf(stderr, "lazywolf console: remote console: pass -tls-spki-sha256 (get it with `lazywolf tls pin` on that machine); %s is not a loopback or local interface address, so the local certificate's pin is not used\n", u.Hostname())
			return nil, 2
		}
		dir, err := paths.Resolve(dataFlag)
		if err != nil {
			fmt.Fprintf(stderr, "lazywolf console: data dir: %v\n", err)
			return nil, 2
		}
		in := tlscert.Inspect(dir)
		if !in.Present || in.Err != nil || in.Pin.IsZero() {
			fmt.Fprintf(stderr, "lazywolf console: needs -tls-spki-sha256 <pin>: no readable console certificate in %s to take the local pin from (on the LazyWolf PC: lazywolf tls pin -q)\n", dir)
			return nil, 2
		}
		pin = in.Pin
		fmt.Fprintf(stderr, "console TLS pin %s (local certificate in %s)\n", pin, dir)
	}
	// The shared pinned client (internal/tlspin): pinned TLS dial only, no
	// proxy, HTTP/1.1, no redirects. Keep-alive: login, the calls and
	// logout reuse one pinned connection.
	hc, err := tlspin.HTTPClient(pin, tlspin.HTTPOptions{KeepAlive: true, Timeout: consoleTimeout})
	if err != nil {
		fmt.Fprintf(stderr, "lazywolf console: %v\n", err)
		return nil, 2
	}
	return &adminClient{base: base, hc: hc}, 0
}

// localAddrs lists this machine's interface addresses (a variable so tests
// can supply their own).
var localAddrs = func() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// isLocalHost reports whether a -url host is this machine: loopback,
// "localhost", or an IP literal equal to one of its interface addresses.
// Other host names count as remote (no DNS lookup is made to find out);
// so do unspecified addresses, and everything if the interfaces cannot
// be listed.
func isLocalHost(h string) bool {
	if claimuri.IsLoopbackHost(h) {
		return true
	}
	a, err := netip.ParseAddr(h)
	if err != nil || a.IsUnspecified() {
		return false
	}
	a = a.Unmap().WithZone("")
	addrs, err := localAddrs()
	if err != nil {
		return false
	}
	for _, l := range addrs {
		if l.WithZone("") == a {
			return true
		}
	}
	return false
}

// do sends one API request; out (if non-nil) receives a JSON reply.
func (c *adminClient) do(method, path string, body []byte, out any) error {
	_, err := c.send(method, path, body, out)
	return err
}

func (c *adminClient) send(method, path string, body []byte, out any) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), consoleTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if method != "GET" {
		req.Header.Set(console.CSRFHeader, "1")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: console.SessionCookie, Value: c.cookie})
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &apiError{Status: resp.StatusCode}
		var m struct{ Error, Message string }
		if json.Unmarshal(data, &m) == nil {
			e.Kind, e.Message = m.Error, m.Message
		}
		return nil, e
	}
	if out != nil && resp.StatusCode != http.StatusNoContent {
		if err := json.Unmarshal(data, out); err != nil {
			return nil, fmt.Errorf("%s %s: bad reply: %v", method, path, err)
		}
	}
	return resp, nil
}

// login reads the admin password once and signs in. The password and the
// request body holding it are wiped after the request.
func (c *adminClient) login(read readFunc) error {
	pw, _, err := read("console admin password: ")
	defer clear(pw)
	if err != nil {
		return fmt.Errorf("reading the password: %w", err)
	}
	if len(pw) == 0 {
		return errors.New("empty password")
	}
	body, err := loginBody(pw)
	defer clear(body)
	if err != nil {
		return err
	}
	resp, err := c.send("POST", "/api/login", body, nil)
	if err != nil {
		return err
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == console.SessionCookie && ck.Value != "" {
			c.cookie = ck.Value
		}
	}
	if c.cookie == "" {
		return errors.New("the console sent no session")
	}
	return nil
}

// loginBody is {"password":"..."} built in one preallocated buffer (no
// intermediate strings to linger), so the caller can wipe it.
//
// What clear() cannot reach on this path: on the client side there is no
// string or encoding/json copy of the password (readLine fills one
// preallocated []byte, ranging over pw yields bytes, errors never quote
// it), but net/http copies the body into its connection's bufio.Writer
// and crypto/tls into its record buffers before encryption; those are
// internal []byte buffers we cannot wipe (kept for the life of the
// keep-alive connection, then garbage). The OS keeps its own copies (the
// stdin pipe or console buffer, socket buffers). On the server, the
// console decodes the body into an immutable string (api.go
// loginRequest.Password) before converting it to []byte; that copy lives
// until garbage-collected and cannot be wiped either.
func loginBody(pw []byte) ([]byte, error) {
	if !utf8.Valid(pw) {
		return nil, errors.New("the password is not valid UTF-8")
	}
	const hex = "0123456789abcdef"
	b := make([]byte, 0, len(`{"password":""}`)+6*len(pw))
	b = append(b, `{"password":"`...)
	for _, ch := range pw {
		switch {
		case ch == '"' || ch == '\\':
			b = append(b, '\\', ch)
		case ch < 0x20 || ch == 0x7f:
			b = append(b, '\\', 'u', '0', '0', hex[ch>>4], hex[ch&15])
		default:
			b = append(b, ch)
		}
	}
	return append(b, '"', '}'), nil
}

// logout ends the session (best effort; it also expires on its own).
func (c *adminClient) logout() {
	if c.cookie != "" {
		_ = c.do("POST", "/api/logout", nil, nil)
		c.cookie = ""
	}
}

// API views: only the fields printed (public keys are never decoded).
type apiDevice struct {
	Purpose       string     `json:"purpose"`
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Status        string     `json:"status"`
	TunnelIP      string     `json:"tunnel_ip"`
	LastHandshake *time.Time `json:"last_handshake"`
	Inconsistent  bool       `json:"inconsistent"`
}

type apiService struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	VirtualIP       string `json:"virtual_ip"`
	Port            uint16 `json:"port"`
	Proto           string `json:"proto"`
	TargetHost      string `json:"target_host"`
	TargetPort      uint16 `json:"target_port"`
	StrictRateLimit bool   `json:"strict_rate_limit"`
}

type apiGrant struct {
	DeviceID  string `json:"device_id"`
	ServiceID string `json:"service_id"`
}

type apiClaim struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
	Path      string    `json:"path"`
	URLs      []string  `json:"urls"`
	TLS       *struct {
		SPKISHA256 string `json:"spki_sha256"`
	} `json:"tls"`
}

func (d apiDevice) ip() string { return strings.TrimSuffix(d.TunnelIP, "/32") }

func (c *adminClient) devices() ([]apiDevice, error) {
	var ds []apiDevice
	return ds, c.do("GET", "/api/devices", nil, &ds)
}

func (c *adminClient) services() ([]apiService, error) {
	var ss []apiService
	return ss, c.do("GET", "/api/services", nil, &ss)
}

func (c *adminClient) listDevices(w io.Writer) error {
	ds, err := c.devices()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tPURPOSE\tTUNNEL IP\tLAST HANDSHAKE")
	for _, d := range ds {
		st, hs := d.Status, "-"
		if d.Inconsistent {
			st += " (inconsistent)"
		}
		if d.LastHandshake != nil {
			hs = d.LastHandshake.Local().Format("2006-01-02 15:04:05")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", d.ID, d.Name, st, d.Purpose, d.ip(), hs)
	}
	return tw.Flush()
}

func (c *adminClient) listServices(w io.Writer) error {
	ss, err := c.services()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tADDRESS\tTARGET\tRATE LIMIT")
	for _, s := range ss {
		rl := "normal"
		if s.StrictRateLimit {
			rl = "strict"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%s\t%s\n", s.ID, s.Name, net.JoinHostPort(s.VirtualIP, strconv.Itoa(int(s.Port))), s.Proto,
			net.JoinHostPort(s.TargetHost, strconv.Itoa(int(s.TargetPort))), rl)
	}
	return tw.Flush()
}

func (c *adminClient) listGrants(w io.Writer) error {
	ds, err := c.devices()
	if err != nil {
		return err
	}
	ss, err := c.services()
	if err != nil {
		return err
	}
	var gs []apiGrant
	if err := c.do("GET", "/api/grants", nil, &gs); err != nil {
		return err
	}
	dn, sn := map[string]apiDevice{}, map[string]string{}
	for _, d := range ds {
		dn[d.ID] = d
	}
	for _, s := range ss {
		sn[s.ID] = s.Name
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tDEVICE ID\tSTATUS\tSERVICE\tSERVICE ID")
	for _, g := range gs {
		d := dn[g.DeviceID]
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.Name, g.DeviceID, d.Status, sn[g.ServiceID], g.ServiceID)
	}
	return tw.Flush()
}

// claimNew adds a device (or takes a pending one), grants it services and
// opens a one-time claim link. Service names are resolved before anything
// is changed; a failure after the device was added revokes and deletes it.
func (c *adminClient) claimNew(name, deviceID, purpose string, grants []string, qrPath, qrHost string, stdout, stderr io.Writer) error {
	ss, err := c.services()
	if err != nil {
		return err
	}
	var svc []apiService
	seen := map[string]bool{}
	for _, g := range grants {
		var hit []apiService
		for _, s := range ss {
			if s.ID == g {
				hit = []apiService{s}
				break
			}
			if strings.EqualFold(s.Name, g) {
				hit = append(hit, s)
			}
		}
		switch {
		case len(hit) == 0:
			return fmt.Errorf("-grant %q: no service with that id or name (lazywolf console services)", g)
		case len(hit) > 1:
			return fmt.Errorf("-grant %q: several services have that name; use the id", g)
		}
		if !seen[hit[0].ID] {
			seen[hit[0].ID] = true
			svc = append(svc, hit[0])
		}
	}

	var d apiDevice
	created := false
	if name != "" {
		invite := map[string]string{"name": name}
		if purpose != "" {
			invite["purpose"] = purpose
		}
		body, _ := json.Marshal(invite)
		if err := c.do("POST", "/api/devices", body, &d); err != nil {
			return fmt.Errorf("adding the device: %w", err)
		}
		created = true
	} else {
		ds, err := c.devices()
		if err != nil {
			return err
		}
		for _, x := range ds {
			if x.ID == deviceID {
				d = x
			}
		}
		if d.ID == "" {
			return fmt.Errorf("no device %s (lazywolf console devices)", deviceID)
		}
	}
	fail := func(step string, err error) error {
		if !created {
			return fmt.Errorf("%s: %w", step, err)
		}
		path := "/api/devices/" + url.PathEscape(d.ID)
		rerr := c.do("POST", path+"/revoke", nil, nil)
		if rerr == nil {
			rerr = c.do("DELETE", path, nil, nil)
		}
		if rerr != nil {
			return fmt.Errorf("%s: %w; removing the new device %s also failed (%v): revoke and delete it", step, err, d.ID, rerr)
		}
		fmt.Fprintf(stderr, "the new device %q (%s) was revoked and deleted again\n", d.Name, d.ID)
		return fmt.Errorf("%s: %w", step, err)
	}
	for _, s := range svc {
		if err := c.do("PUT", "/api/grants/"+url.PathEscape(d.ID)+"/"+url.PathEscape(s.ID), nil, nil); err != nil {
			return fail("granting "+s.Name, err)
		}
	}
	var cl apiClaim
	if err := c.do("POST", "/api/devices/"+url.PathEscape(d.ID)+"/claims", []byte(`{"kind":"link"}`), &cl); err != nil {
		return fail("opening the claim link", err)
	}

	fmt.Fprintf(stdout, "device %q (%s), tunnel IP %s, %s\n", d.Name, d.ID, d.ip(), d.Status)
	var gn []string
	for _, s := range svc {
		gn = append(gn, fmt.Sprintf("%s (%s)", s.Name, s.ID))
	}
	if len(gn) == 0 {
		gn = []string{"none added"}
	}
	fmt.Fprintf(stdout, "granted: %s\n", strings.Join(gn, ", "))
	urls := cl.URLs
	if len(urls) == 0 {
		urls = []string{c.base + cl.Path}
	}
	fmt.Fprintf(stdout, "one-time claim link (until %s; whoever opens it first gets the device: send it privately):\n",
		cl.ExpiresAt.Local().Format("2006-01-02 15:04:05 -07:00"))
	for _, l := range urls {
		fmt.Fprintf(stdout, "  %s\n", l)
	}
	pin := ""
	if cl.TLS != nil {
		pin = cl.TLS.SPKISHA256
	}
	if pin == "" {
		fmt.Fprintln(stdout, "console TLS pin: none (plain HTTP console)")
		if qrPath != "" {
			return errors.New("-qr: a plain HTTP console has no claim URI (the link is still valid)")
		}
		return nil
	}
	profile := "<profile>"
	if client.ValidName(d.Name) == nil {
		profile = d.Name
	}
	fmt.Fprintf(stdout, "console TLS pin (SPKI SHA-256): %s\n", pin)
	fmt.Fprintf(stdout, "on the device: lazywolf client claim %s -tls-spki-sha256 %s -name %s\n", urls[0], pin, profile)
	// The same with the claim code (it carries the pin), for the first
	// link it can be built for (not an IPv6 link), naming that link's
	// host since it may not be the first. Printed in full like the link
	// above: stdout is where the one-time token is handed over.
	for _, l := range urls {
		if uri, err := claimuri.Build(l, pin); err == nil {
			host := ""
			if pu, err := url.Parse(l); err == nil {
				host = "   (host " + pu.Host + ")"
			}
			fmt.Fprintf(stdout, "  or with the claim code (pin included): lazywolf client claim \"%s\" -name %s%s\n", uri, profile, host)
			break
		}
	}
	return claimURIs(urls, pin, qrPath, qrHost, stdout)
}

// claimURIs prints each link with the pin as a lazywolf://claim URI (the
// phone app scans it as a QR code: internal/claimuri) and with -qr
// writes the chosen one as a PNG. The claim is already open: a failure
// here leaves the printed link usable.
func claimURIs(urls []string, pin, qrPath, qrHost string, stdout io.Writer) error {
	fmt.Fprintln(stdout, "claim URI for the LazyWolf phone app (link + pin; the same one-time token, send it privately):")
	var uris, hosts []string
	for _, l := range urls {
		uri, err := claimuri.Build(l, pin)
		if err != nil {
			continue
		}
		u, _ := url.Parse(l)
		uris, hosts = append(uris, uri), append(hosts, u.Host)
		fmt.Fprintf(stdout, "  %s\n", uri)
		if claimuri.IsLoopbackHost(u.Hostname()) {
			fmt.Fprintf(stdout, "  warning: %s is this PC only, a phone cannot reach it: start LazyWolf with -allow-lan for a LAN address\n", u.Host)
		}
	}
	if len(uris) == 0 {
		fmt.Fprintln(stdout, "  none (no https:// link)")
		if qrPath != "" {
			return errors.New("-qr: no claim URI to encode (the link is still valid)")
		}
		return nil
	}
	if qrPath == "" {
		return nil
	}
	i := 0
	if qrHost != "" {
		i = -1
		for j, h := range hosts {
			if hn, _, err := net.SplitHostPort(h); strings.EqualFold(h, qrHost) || (err == nil && strings.EqualFold(hn, strings.Trim(qrHost, "[]"))) {
				i = j
				break
			}
		}
		if i < 0 {
			return fmt.Errorf("-qr-host %q: no link on that host (links: %s); the link is still valid", qrHost, strings.Join(hosts, ", "))
		}
	}
	png, err := console.DefaultQR.EncodePNG([]byte(uris[i]))
	if err != nil {
		return fmt.Errorf("-qr: %w (the link is still valid)", err)
	}
	if err := writeNewFile(qrPath, png); err != nil {
		return fmt.Errorf("-qr: %w (the link is still valid)", err)
	}
	fmt.Fprintf(stdout, "QR code of the claim URI for %s written to %s (it holds the token: delete it after the phone has scanned it)\n", hosts[i], qrPath)
	return nil
}

// writeNewFile writes a new file (never over an existing one), creating
// its directory. The file is made owner-only before anything is written
// (paths.Restrict: on Windows a protected DACL for the current user,
// SYSTEM and Administrators instead of the folder's inherited one;
// elsewhere mode 0600).
func writeNewFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := paths.Restrict(path); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("making the file owner-only: %w", err)
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}
