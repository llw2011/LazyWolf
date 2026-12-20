package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/client"
	"lazywolf/internal/paths"
	"lazywolf/internal/tlspin"
)

const clientUsage = `Usage:
  lazywolf client claim <https://host:7660/claim/<token>> -tls-spki-sha256 <hex> [-name home] [-server-key]
                                                         create profile <name> from a one-time claim link; the
                                                         pin is shown with the link (or 'lazywolf tls pin' on
                                                         the server). The key pair is generated on this PC and
                                                         only the public key is sent (client-key/1 consoles);
                                                         -server-key lets the console generate it instead (older
                                                         consoles). Secrets never touch the disk unsealed
  lazywolf client claim "lazywolf://claim?v=1&u=...&spki=<hex>" [-name home] [-server-key]
                                                         the same from the console's claim code (the QR text,
                                                         'console claim new' prints it): the pin is its spki;
                                                         a -tls-spki-sha256 that differs is refused (the prefix
                                                         may be upper case, as some QR apps give it). Quote it
  lazywolf client import <file.conf> [-name home]       create profile <name> from a WireGuard .conf
  lazywolf client endpoint add [-first] <host:port>     add a server endpoint (last, or first with -first)
  lazywolf client endpoint rm <host:port>
  lazywolf client endpoint list
  lazywolf client forward add [udp:][127.0.0.1:]port=ip:port
                                                         forward a local TCP port (udp: a UDP port) to a
                                                         service IP:port; UDP sessions (one per local sender)
                                                         end after 60 s idle, at most 256 per forward
  lazywolf client forward rm  [udp:][127.0.0.1:]port
  lazywolf client forward list
  lazywolf client run [-L [udp:][127.0.0.1:]port=ip:port ...] [-dns 223.5.5.5:53] [-allow-lan] [-verbose]
                                                         [-path-force=direct|relay-udp|relay-tls] [-relay host:port] [-relay-spki hex] [-relay-secret hex]
                                                         connect and serve the forwards (foreground, Ctrl+C stops)
  lazywolf client status                                 show the profile and live state (read-only; never shows keys)
  lazywolf client remove                                 delete the profile from this PC (local only)
Every client command takes [-name <profile>] (default home) and [-data <dir>].
Profiles live in <data>\client\<name>\: profile.json (settings), secrets.dpapi (private key
and preshared key, DPAPI current user), client.lock and status.json (used by client run).
`

// clientFlags are common to every client subcommand.
type clientFlags struct {
	fs    *flag.FlagSet
	name  *string
	data  *string
	first *bool
}

func newClientFlags(cmd string, withFirst bool, stderr io.Writer) clientFlags {
	fs := flag.NewFlagSet("client "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, clientUsage) }
	c := clientFlags{
		fs:   fs,
		name: fs.String("name", client.DefaultName, "profile name"),
		data: fs.String("data", "", dataFlagHelp),
	}
	if withFirst {
		c.first = fs.Bool("first", false, "put the endpoint first (preferred)")
	}
	return c
}

// parseInterspersed parses flags anywhere among the positional args
// (`client import x.conf -name home` and `client import -name home x.conf`).
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func cmdClient(args []string) int {
	return runClient(args, os.Stdout, os.Stderr)
}

func runClient(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "-help" {
		fmt.Fprint(stderr, clientUsage)
		return 2
	}
	sub, args := args[0], args[1:]
	verb := ""
	if sub == "endpoint" || sub == "forward" {
		if len(args) == 0 {
			fmt.Fprint(stderr, clientUsage)
			return 2
		}
		verb, args = args[0], args[1:]
	}
	if pastedFlagArg("client", args, stderr, "L") {
		return 2
	}
	f := newClientFlags(strings.TrimSpace(sub+" "+verb), sub == "endpoint" && verb == "add", stderr)
	var rf runFlags
	var pinFlag string
	var serverKey bool
	if sub == "claim" {
		f.fs.StringVar(&pinFlag, "tls-spki-sha256", "", "console TLS pin (SHA-256 of its public key, 64 hex digits); required with a link, optional with a lazywolf://claim code (must then match its spki)")
		f.fs.BoolVar(&serverKey, "server-key", false, "let the console generate the key pair and send the private key (for consoles too old for client-key/1); never chosen automatically")
	}
	if sub == "run" {
		f.fs.Var(&rf.extra, "L", "extra forward [udp:][127.0.0.1:]port=ip:port for this run (repeatable)")
		f.fs.StringVar(&rf.dns, "dns", "", "resolver for endpoint host names, ip[:port] (default: system resolver)")
		f.fs.BoolVar(&rf.allowLAN, "allow-lan", false, "let -L forwards listen on a specific non-loopback IPv4 address of this PC (never 0.0.0.0)")
		f.fs.BoolVar(&rf.verbose, "verbose", false, "also log wireguard-go's verbose lines")
		f.fs.StringVar(&rf.pathForce, "path-force", "", "force path: direct, relay-udp, or relay-tls (acceptance / M2)")
		f.fs.StringVar(&rf.relay, "relay", "", "relay host:port when -path-force=relay-tls (else load from profile)")
		f.fs.StringVar(&rf.relaySPKI, "relay-spki", "", "relay TLS SPKI pin (64 hex) when -relay is set")
		f.fs.StringVar(&rf.relaySecret, "relay-secret", "", "relay HELLO secret (64 hex) when -relay is set")
	}
	pos, err := parseInterspersed(f.fs, args)
	if err != nil {
		return 2
	}
	dataDir, err := paths.Resolve(*f.data)
	if err != nil {
		fmt.Fprintf(stderr, "client: %v\n", err)
		return 1
	}
	name := *f.name
	want := func(n int, what string) bool {
		if len(pos) != n {
			fmt.Fprintf(stderr, "client %s: expected %s\n%s", strings.TrimSpace(sub+" "+verb), what, clientUsage)
			return false
		}
		return true
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%v\n", err)
		if errors.Is(err, client.ErrNotFound) {
			fmt.Fprintf(stderr, "profiles in %s: %s\n", client.Root(dataDir), client.Names(dataDir))
		}
		return 1
	}

	switch sub + " " + verb {
	case "import ":
		if !want(1, "one .conf file") {
			return 2
		}
		return clientImport(stdout, dataDir, name, pos[0], fail)
	case "claim ":
		if len(pos) != 1 {
			// Never echo the arguments: one of them may be the link.
			fmt.Fprintf(stderr, "client claim: expected one https://host:port/claim/<token> link or one lazywolf://claim?... code\n%s", clientUsage)
			return 2
		}
		// A lazywolf://claim code carries the pin; a link needs the flag.
		link, pin, err := client.ResolveClaimInput(pos[0], pinFlag)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		return clientClaim(stdout, dataDir, name, link, pin, serverKey, fail)
	case "run ":
		if !want(0, "no arguments") {
			return 2
		}
		return clientRun(stderr, dataDir, name, rf, fail)
	case "status ", "remove ", "endpoint list", "forward list":
		if !want(0, "no arguments") {
			return 2
		}
	case "endpoint add", "endpoint rm", "forward add", "forward rm":
		if !want(1, "one argument") {
			return 2
		}
	default:
		if claimuri.LooksLikeClaim(sub + " " + verb) {
			// A link or code pasted without "claim": never echo it.
			fmt.Fprintf(stderr, "client: unknown command: %s; to claim, run: lazywolf client claim <link or code>\n%s", claimuri.NotA("a client command"), clientUsage)
			return 2
		}
		fmt.Fprintf(stderr, "client: unknown command %q\n%s", strings.TrimSpace(sub+" "+verb), clientUsage)
		return 2
	}

	dir, err := client.Dir(dataDir, name)
	if err != nil {
		return fail(err)
	}
	if sub == "remove" {
		if err := client.Remove(dataDir, name); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "client: profile %s removed from this PC (%s)\n", name, dir)
		fmt.Fprintln(stdout, "The device is still registered on the LazyWolf server: revoke it in the server console if it is no longer used.")
		return 0
	}
	p, err := client.Load(dataDir, name)
	if err != nil {
		return fail(err)
	}
	running, err := client.Running(dir)
	if err != nil {
		return fail(err)
	}
	switch sub + " " + verb {
	case "status ":
		client.WriteStatus(stdout, dir, p, running)
		return 0
	case "endpoint list":
		for i, e := range p.Endpoints {
			fmt.Fprintf(stdout, "%d. %s\n", i+1, e)
		}
		if len(p.Endpoints) == 0 {
			fmt.Fprintln(stdout, "no endpoints")
		}
		return 0
	case "forward list":
		for _, fw := range p.Forwards {
			fmt.Fprintln(stdout, fw)
		}
		if len(p.Forwards) == 0 {
			fmt.Fprintln(stdout, "no forwards")
		}
		return 0
	}

	var msg string
	switch sub + " " + verb {
	case "endpoint add":
		if err := p.AddEndpoint(pos[0], *f.first); err != nil {
			return fail(err)
		}
		msg = fmt.Sprintf("endpoint %s added (%d in the list)", strings.TrimSpace(pos[0]), len(p.Endpoints))
	case "endpoint rm":
		if err := p.RemoveEndpoint(pos[0]); err != nil {
			return fail(err)
		}
		msg = fmt.Sprintf("endpoint %s removed (%d left)", strings.TrimSpace(pos[0]), len(p.Endpoints))
	case "forward add":
		fw, err := client.ParseForward(pos[0])
		if err != nil {
			return fail(err)
		}
		if err := p.AddForward(fw); err != nil {
			return fail(err)
		}
		msg = "forward added: " + fw.String()
	case "forward rm":
		fw, err := p.RemoveForward(pos[0])
		if err != nil {
			return fail(err)
		}
		msg = "forward removed: " + fw.String()
	}
	if err := client.Save(dataDir, p); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "client %s: %s\n", name, msg)
	if running {
		fmt.Fprintln(stdout, "client run is active: restart it to apply the change.")
	}
	return 0
}

func clientImport(stdout io.Writer, dataDir, name, file string, fail func(error) int) int {
	if claimuri.LooksLikeClaim(file) {
		// os errors carry the path: never let them repeat a token.
		return fail(errors.New("client import: " + claimuri.NotA("a .conf file")))
	}
	st, err := os.Stat(file)
	if err != nil {
		return fail(fmt.Errorf("client import: %w", err))
	}
	if !st.Mode().IsRegular() || st.Size() > client.MaxConfSize {
		return fail(fmt.Errorf("client import: %s is not a regular file of at most %d bytes", file, client.MaxConfSize))
	}
	conf, err := os.ReadFile(file)
	if err != nil {
		return fail(fmt.Errorf("client import: %w", err))
	}
	defer clear(conf)
	p, err := client.Import(dataDir, name, conf)
	if err != nil {
		return fail(err)
	}
	dir, _ := client.Dir(dataDir, name)
	what := "private key"
	if p.PresharedKey {
		what = "private key and preshared key"
	}
	fmt.Fprintf(stdout, "client: profile %s imported into %s\n", name, dir)
	fmt.Fprintf(stdout, "  tunnel address %s, %d endpoint(s), %d allowed IP range(s)\n", p.Address, len(p.Endpoints), len(p.AllowedIPs))
	fmt.Fprintf(stdout, "  %s sealed with DPAPI (current user) in %s\n", what, client.SecretsFile)
	if len(p.Endpoints) == 0 {
		fmt.Fprintf(stdout, "  the .conf had no Endpoint: add one with  lazywolf client endpoint add -name %s <host:port>\n", name)
	}
	fmt.Fprintf(stdout, "REMINDER: %s still contains the private key in plain text.\n", file)
	fmt.Fprintln(stdout, "  The profile no longer needs it: delete it (and any copies, e.g. in Downloads or chat apps) once you no longer need it.")
	return 0
}

func clientClaim(stdout io.Writer, dataDir, name, link string, pin tlspin.Pin, serverKey bool, fail func(error) int) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, err := client.Claim(ctx, dataDir, name, link, pin, client.ClaimOptions{ServerKey: serverKey})
	if err != nil {
		return fail(err)
	}
	p := r.Profile
	dir, _ := client.Dir(dataDir, name)
	what := "private key"
	if p.PresharedKey {
		what = "private key and preshared key"
	}
	fmt.Fprintf(stdout, "client: profile %s claimed from %s into %s\n", name, r.Link, dir)
	fmt.Fprintf(stdout, "  console TLS key matched pin %s\n", p.ConsoleSPKISHA256)
	fmt.Fprintf(stdout, "  tunnel address %s, %d allowed IP range(s)\n", p.Address, len(p.AllowedIPs))
	if r.ClientKey {
		fmt.Fprintln(stdout, "  key pair generated on this PC; only the public key was sent to the console")
	} else {
		fmt.Fprintln(stdout, "  key pair generated by the console (-server-key); its private key came over the pinned TLS link")
	}
	fmt.Fprintf(stdout, "  %s sealed with DPAPI (current user) in %s; no plain-text copy was written\n", what, client.SecretsFile)
	if len(p.Endpoints) == 0 {
		fmt.Fprintf(stdout, "  the config had no Endpoint: add one with  lazywolf client endpoint add -name %s <host:port>\n", name)
	}
	for i, e := range p.Endpoints {
		fmt.Fprintf(stdout, "  endpoint %d. %s\n", i+1, e)
	}
	fmt.Fprintf(stdout, "Next: lazywolf client forward add -name %s [udp:][127.0.0.1:]port=ip:port (udp: for a UDP service), then lazywolf client run -name %s\n", name, name)
	return 0
}

// runFlags are the client run options.
type runFlags struct {
	extra       forwardList
	dns         string
	allowLAN    bool
	verbose     bool
	pathForce   string
	relay       string
	relaySPKI   string
	relaySecret string // 64 hex digits = 32 bytes; acceptance only
}

// forwardList collects repeated -L specs.
type forwardList []client.Forward

func (l *forwardList) String() string { return fmt.Sprint(len(*l), " forwards") }

func (l *forwardList) Set(s string) error {
	f, err := client.ParseForward(s)
	if err != nil {
		return err
	}
	*l = append(*l, f)
	return nil
}

func clientRun(stderr io.Writer, dataDir, name string, rf runFlags, fail func(error) int) int {
	dns, err := parseDNS(rf.dns)
	if err != nil {
		fmt.Fprintf(stderr, "client run: -dns: %v\n", err)
		return 2
	}
	if dns.IsValid() && !dns.Addr().Is4() {
		fmt.Fprintln(stderr, "client run: -dns must be an IPv4 address (客户端仅支持 IPv4)")
		return 2
	}
	logger := log.New(stderr, "", log.LstdFlags)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	opt := client.RunOptions{
		Extra:     rf.extra,
		AllowLAN:  rf.allowLAN,
		DNS:       dns,
		Logf:      logger.Printf,
		Verbose:   rf.verbose,
		PathForce: rf.pathForce,
	}
	if rf.relay != "" || rf.relaySPKI != "" || rf.relaySecret != "" {
		dial, err := client.RelayDialFromFlags(rf.relay, rf.relaySPKI, rf.relaySecret)
		if err != nil {
			return fail(err)
		}
		opt.Relay = dial
		defer clear(opt.Relay.Secret)
	}
	// With -path-force=relay-tls and no -relay flags, Run loads the
	// claim-saved relay from profile.json + relay.dpapi.
	err = client.Run(ctx, dataDir, name, opt)
	if err != nil {
		return fail(err)
	}
	return 0
}
