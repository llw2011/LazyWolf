// Command client exercises the isolated TestShelf fixture through a standalone
// relay. Feed a pinned claim URI or MANUAL <https-link> <spki> on private
// stdin, never as a command-line argument. With -steps, wait for READY and
// send GET, OUTAGE, RESUMED, RECONNECT, REVOKED, NOUPDATE, NOWINDOWS, NOANDROID,
// WINDOWS, ANDROID or EXIT. Set -windows-sha256 or -android-sha256 to
// the independent EXE or APK digest for the respective download command.
// Downloaded updates are verified and discarded.
// The device, its keys and the network stack only live for this process.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"lazywolf/internal/claimclient"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/keys"
	"lazywolf/internal/ota"
	"lazywolf/internal/relay"
	"lazywolf/internal/tlspin"
	"lazywolf/internal/tunnel"
	"lazywolf/internal/wgnet"
)

type check struct {
	addr    string
	expect  string
	hashes  map[string]string
	pin     tlspin.Pin
	private keys.PrivateKey
	profile claimclient.Reply
	shelf   devicecatalog.Service
	session *relay.DeviceSession
	wg      *tunnel.Tunnel
	stack   *netstack.Net
	lastOK  time.Time
}

func main() {
	// Do not echo bad flags (an invitation may have been pasted by mistake).
	flags := flag.NewFlagSet("relay-check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	c := new(check)
	flags.StringVar(&c.addr, "relay", "", "public host:port")
	flags.StringVar(&c.expect, "expect", "", "synthetic page marker")
	win := flags.String("windows-sha256", "", "expected desktop EXE digest")
	apk := flags.String("android-sha256", "", "expected Android APK digest")
	steps := flags.Bool("steps", false, "read further commands on stdin")
	digest := regexp.MustCompile("^(?:[A-Fa-f0-9]{64})?$")
	if flags.Parse(os.Args[1:]) != nil || flags.NArg() != 0 ||
		!digest.MatchString(*win) || !digest.MatchString(*apk) ||
		c.addr == "" || !regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$").MatchString(c.expect) {
		fmt.Println("FAIL arguments")
		os.Exit(2)
	}
	c.hashes = map[string]string{ota.Windows: *win, ota.Android: *apk}
	if err := c.run(*steps); err != nil {
		// Only fixed stage labels reach stdout, never network/parser errors.
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
}

func (c *check) run(steps bool) error {
	limit := 10 * time.Minute
	if steps {
		limit = 30 * time.Minute
	}
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	defer c.private.Zero()
	defer c.profile.Zero()
	defer c.disconnect()
	lines := make(chan string)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 4096), 8192)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-ctx.Done():
				return
			}
		}
	}()
	first := true
	for {
		select {
		case <-ctx.Done():
			return errors.New("timeout")
		case line, ok := <-lines:
			if !ok {
				return errors.New("input")
			}
			if first {
				if err := c.claim(ctx, line); err != nil {
					return err
				}
				first = false
				line = "INITIAL"
			} else if line == "INITIAL" {
				return errors.New("command")
			}
			if err := c.step(ctx, line); err != nil {
				return err
			}
			fmt.Println("READY")
			if !steps || line == "EXIT" {
				return nil
			}
		}
	}
}

func parseInvitation(input, expectedHost string) (claimclient.Link, tlspin.Pin, error) {
	var pinText string
	if manual, ok := strings.CutPrefix(input, "MANUAL "); ok {
		fields := strings.Fields(manual)
		if len(fields) != 2 || claimclient.IsClaimURI(fields[0]) {
			return claimclient.Link{}, tlspin.Pin{}, errors.New("invitation")
		}
		input, pinText = fields[0], fields[1]
	} else if !claimclient.IsClaimURI(input) {
		return claimclient.Link{}, tlspin.Pin{}, errors.New("invitation")
	}
	raw, pin, err := claimclient.ResolveInput(input, pinText)
	if err != nil || pin.IsZero() {
		return claimclient.Link{}, tlspin.Pin{}, errors.New("invitation-pin")
	}
	link, err := claimclient.ParseLink(raw)
	if err != nil || !strings.EqualFold(link.Host, expectedHost) {
		return claimclient.Link{}, tlspin.Pin{}, errors.New("invitation-host")
	}
	return link, pin, nil
}

func (c *check) claim(parent context.Context, input string) error {
	link, pin, err := parseInvitation(input, c.addr)
	if err != nil {
		return err
	}
	c.pin = pin
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	hc, err := claimclient.NewHTTPClient(pin, 8*time.Second)
	if err != nil {
		return errors.New("http-client")
	}
	defer hc.CloseIdleConnections()
	for _, path := range []string{"/", "/api/session"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+link.Host+path, nil)
		if err != nil {
			return errors.New("admin-request")
		}
		resp, err := hc.Do(req)
		if err != nil {
			return errors.New("admin-transport")
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusForbidden {
			return errors.New("admin-not-denied")
		}
		fmt.Printf("PASS admin path=%s status=%d\n", path, resp.StatusCode)
	}
	c.private, err = keys.NewPrivateKey()
	if err != nil {
		return errors.New("private-key")
	}
	pub, err := c.private.PublicKey()
	if err != nil {
		return errors.New("public-key")
	}
	c.profile, err = claimclient.ClaimKey(ctx, hc, link, pub)
	if err != nil {
		return errors.New("claim")
	}
	r := c.profile.Relay
	if r == nil || !strings.EqualFold(r.URL, c.addr) || r.SPKISHA256 != pin.String() ||
		len(r.Secret) != relay.SecretSize || c.profile.Path != tunnel.PathForceRelayTLS ||
		c.profile.CatalogVersion != devicecatalog.Version {
		return errors.New("claim-scope")
	}
	if strings.HasPrefix(input, "MANUAL ") {
		fmt.Println("PASS claim pinned=true manual=true")
	} else {
		fmt.Println("PASS claim pinned=true")
	}
	return nil
}

func (c *check) catalog(ctx context.Context, revoked bool) error {
	p := &c.profile
	cat, _, err := devicecatalog.FetchWithPrefix(ctx, "https://"+c.addr, p.APIPrefix, c.pin, p.DeviceID, p.ServerPublicKey, p.PresharedKey)
	if err != nil {
		return errors.New("catalog")
	}
	return c.authorize(cat, revoked)
}

func (c *check) authorize(cat devicecatalog.Reply, revoked bool) error {
	if cat.ConnectPath != "enhanced" {
		return errors.New("catalog-mode")
	}
	if revoked {
		if len(cat.Services) != 0 || c.shelf.ID == "" {
			return errors.New("grant-not-removed")
		}
		return nil
	}
	if len(cat.Services) != 1 {
		return errors.New("grant-count")
	}
	s := cat.Services[0]
	ip, err := netip.ParseAddr(s.VirtualIP)
	if err != nil || !ip.Is4() || !ip.IsPrivate() || s.Name != "TestShelf" || s.Proto != "tcp" ||
		s.Port != 80 || s.Browser || (c.shelf.ID != "" && c.shelf != s) {
		return errors.New("grant-scope")
	}
	for _, prefix := range c.profile.AllowedIPs {
		if prefix.Contains(ip) {
			c.shelf = s
			return nil
		}
	}
	return errors.New("grant-address")
}

func (c *check) step(parent context.Context, command string) error {
	switch command {
	case "EXIT":
		c.disconnect()
		fmt.Println("PASS EXIT")
		return nil
	case "NOUPDATE", "NOWINDOWS", "NOANDROID", "WINDOWS", "ANDROID":
		return c.updateStep(parent, command)
	case "INITIAL", "GET", "RESUMED", "RECONNECT", "REVOKED", "OUTAGE":
	default:
		return errors.New("command")
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	outage, revoked := command == "OUTAGE", command == "REVOKED"
	if !outage {
		if err := c.catalog(ctx, revoked); err != nil {
			return err
		}
	}
	if command == "INITIAL" || command == "RECONNECT" || revoked {
		// A fresh handshake also distinguishes grant revocation from a dead
		// relay. Keep the last authorized target for the negative request.
		c.disconnect()
		if err := c.connect(ctx); err != nil {
			return err
		}
	}
	if c.stack == nil {
		return errors.New("no-session")
	}
	start := time.Now()
	err := c.get(ctx)
	state := c.wg.State()
	if ctx.Err() != nil || state.Path != tunnel.PathForceRelayTLS ||
		(!outage && (!state.Connected || state.LastHandshake.IsZero())) {
		return errors.New("handshake")
	}
	if outage || revoked {
		if !errors.Is(err, errDialFailed) {
			return errors.New("expected-tcp-denial")
		}
		if outage {
			fmt.Println("PASS OUTAGE tcp=unreachable")
		} else {
			fmt.Println("PASS REVOKED grants=0 handshake=true tcp=unreachable")
		}
		return nil
	}
	if err != nil {
		return err
	}
	// A restarted home has lost the previous in-memory session. Require
	// a fresh authenticated handshake without rebuilding this client.
	renewed := !c.lastOK.IsZero() && state.LastHandshake.After(c.lastOK)
	if command == "RESUMED" && !renewed {
		return errors.New("stale-handshake")
	}
	c.lastOK = state.LastHandshake
	fmt.Printf("PASS %s path=relay-tls handshake=true service=TestShelf http=200 marker=%s renewed=%t request_ms=%d\n",
		command, c.expect, renewed, time.Since(start).Milliseconds())
	return nil
}

var errDialFailed = errors.New("shelf-dial")

func (c *check) get(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	addr := net.JoinHostPort(c.shelf.VirtualIP, strconv.Itoa(c.shelf.Port))
	// Only a failed TCP connect counts as a denial, not a malformed HTTP
	// response, a different marker, a redirect, or a timeout reading a page.
	stream, err := c.stack.DialContext(ctx, "tcp", addr)
	if err != nil {
		return errDialFailed
	}
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	if stream.SetDeadline(deadline) != nil {
		return errors.New("shelf-deadline")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/", nil)
	if err != nil {
		return errors.New("shelf-request")
	}
	req.Close = true
	if req.Write(stream) != nil {
		return errors.New("shelf-request")
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(stream, 64<<10)), req)
	if err != nil {
		return errors.New("shelf-response")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(c.expect)) {
		return errors.New("shelf-content")
	}
	return nil
}

func (c *check) connect(ctx context.Context) error {
	id, err := relay.NewNodeID()
	if err != nil {
		return errors.New("node-id")
	}
	p := &c.profile
	c.session, err = relay.DialDevice(ctx, c.addr, c.pin, id, p.Relay.Secret, nil)
	if err != nil {
		return errors.New("relay-auth")
	}
	mtu := p.MTU
	if mtu == 0 {
		mtu = 1280
	}
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{p.Address.Addr()}, nil, mtu)
	if err != nil {
		return errors.New("netstack")
	}
	session := c.session
	bind := &wgnet.PathBind{Inner: noUDP{}, TLSDial: func() (wgnet.DataStream, error) { return session, nil }}
	c.wg, err = tunnel.Start(ctx, tunnel.Config{
		PrivateKey: &c.private, ServerPublicKey: p.ServerPublicKey, PresharedKey: &p.PresharedKey,
		AllowedIPs: p.AllowedIPs, PersistentKeepalive: p.PersistentKeepalive,
		TUN: tun, Bind: bind, PathForce: tunnel.PathForceRelayTLS,
		RelayTLSHostPort: c.addr, Endpoints: []string{"relay-tls://" + c.addr}, Resolve: resolveRelay,
	})
	if err != nil {
		return errors.New("wireguard")
	}
	c.stack = stack
	return nil
}

func (c *check) disconnect() {
	if c.wg != nil {
		c.wg.Close()
		c.wg, c.stack = nil, nil
	}
	if c.session != nil {
		c.session.Close()
		c.session = nil
	}
}

// Only the tunnel state needs a numeric endpoint. TLS authenticates the
// invitation's exact host and public key. WireGuard always uses the TLS marker.
func resolveRelay(ctx context.Context, marker string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(tunnel.RelayTLSRaw(marker))
	if err != nil {
		return netip.AddrPort{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, errors.New("relay-address")
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(n)), nil
}

// PathBind adds the LWRP receive loop. Never even open a UDP listener.
type noUDP struct{}

func (noUDP) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, nil }
func (noUDP) Close() error                                    { return nil }
func (noUDP) SetMark(uint32) error                            { return nil }
func (noUDP) BatchSize() int                                  { return 1 }
func (noUDP) Send([][]byte, conn.Endpoint) error              { return net.ErrClosed }
func (noUDP) ParseEndpoint(string) (conn.Endpoint, error)     { return nil, net.ErrClosed }
