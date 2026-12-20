// LazyWolf server: console + WireGuard engine in one binary.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	legal "lazywolf"
	"lazywolf/internal/audit"
	"lazywolf/internal/authguard"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/console"
	"lazywolf/internal/engine"
	"lazywolf/internal/homerelay"
	"lazywolf/internal/lock"
	"lazywolf/internal/paths"
	"lazywolf/internal/secret"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
	"lazywolf/internal/version"
)

func usage() {
	fmt.Fprintf(os.Stderr, `LazyWolf %s

Usage:
  lazywolf run    [-console 127.0.0.1:7660] [-allow-lan [-insecure-http]] [-data <dir>]
                 [-console-host name[,name]] [-wg-listen 0.0.0.0] [-dns <ip[:port]>]
                                                             start console + WireGuard engine (foreground, manual run)
  lazywolf passwd [-data <dir>]                              set the console admin password (LazyWolf must be stopped)
  lazywolf doctor [-console 127.0.0.1:7660] [-wg-listen 0.0.0.0] [-allow-lan [-insecure-http]] [-data <dir>]
                                                             check environment and engine config (does not start it)
  lazywolf firewall install [-console <addr> -allow-lan] [-remote <list> | -any-remote] [-public] [-data <dir>]
                                                             add/replace the inbound Windows Firewall rules
                                                             "LazyWolf WireGuard UDP <port>" and, for a LAN console,
                                                             "LazyWolf Console TCP <port>" (needs an admin prompt)
  lazywolf firewall uninstall                                remove all LazyWolf firewall rules (admin)
  lazywolf firewall status  [same flags as install]          show the rules and the network categories
  lazywolf client import|endpoint|forward|run|status|remove ...  client mode (lazywolf client help)
  lazywolf tls pin [-q] [-data <dir>]                         print the console TLS SPKI pin and certificate fingerprint
                                                             (read-only; -q: the pin only)
  lazywolf console devices|device revoke|device delete|services|grants|claim new ...
                                                             administer a running console from the command line
                                                             (lazywolf console help)
  lazywolf service check|ready|install|uninstall|start|stop|status ...
                                                             Windows service (LocalSystem; see 'lazywolf service help')
  lazywolf version
  lazywolf --licenses                                        print all license texts offline

-allow-lan serves the console over HTTPS with a self-signed certificate kept in the data dir
(console-tls.crt, key sealed with DPAPI in console-tls.key.dpapi); its SHA-256 fingerprint is
printed at start and by doctor. It is renewed when it expires within 30 days or no longer
covers the console's host names/IPs, on the same key: the TLS public key SHA-256 (SPKI pin,
64 lowercase hex digits; 'lazywolf tls pin') that 'client claim -tls-spki-sha256' checks stays
the same. A key file this Windows account cannot decrypt is renamed to console-tls.key.bak-<time>,
never overwritten, before a new key is made. Delete both files (LazyWolf stopped) to force a new
key and pin.
-insecure-http (development only) serves plain HTTP instead.

The firewall rules allow inbound UDP on the configured WireGuard port and, when -console is a
LAN address with -allow-lan (as for 'run'), inbound TCP on the console port, for this
lazywolf.exe (its absolute path) on the Domain and Private profiles. Remote scope: LocalSubnet
by default; -remote takes comma-separated IPv4/IPv6 CIDRs and/or LocalSubnet (quote the list in
PowerShell, e.g. -remote 'LocalSubnet,192.0.2.0/24'); -any-remote allows every address;
-public adds the Public profile. status checks the scope only when those flags are given.
Only rules with LazyWolf's names are ever changed; reinstall after moving the exe or changing
a port. No UAC prompt is raised: open an admin prompt yourself.

Data dir: default %%LOCALAPPDATA%%\LazyWolf (never next to the exe); holds state.json.
WireGuard UDP port, MTU and address ranges come from state.json settings (default 51888, 1412,
10.66.66.0/24 devices, 10.66.67.0/24 services).
`, version.Version)
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--licenses" {
		if err := legal.WriteLicenses(os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	if code, handled := maybeRunWindowsService(); handled {
		os.Exit(code)
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run", "doctor", "passwd", "firewall", "tls":
		if pastedArg("lazywolf "+os.Args[1], os.Args[2:], os.Stderr) {
			os.Exit(2)
		}
	}
	switch os.Args[1] {
	case "run":
		os.Exit(cmdRun(os.Args[2:]))
	case "doctor":
		os.Exit(cmdDoctor(os.Args[2:]))
	case "passwd":
		os.Exit(cmdPasswd(os.Args[2:]))
	case "firewall":
		os.Exit(cmdFirewall(os.Args[2:]))
	case "client":
		os.Exit(cmdClient(os.Args[2:]))
	case "tls":
		os.Exit(cmdTLS(os.Args[2:], os.Stdout, os.Stderr))
	case "console":
		os.Exit(cmdConsole(os.Args[2:]))
	case "service":
		os.Exit(cmdService(os.Args[2:]))
	case "version", "-v", "--version":
		fmt.Printf("lazywolf %s (%s)\n", version.Version, version.Commit)
	default:
		usage()
		os.Exit(2)
	}
}

const dataFlagHelp = `data directory (default %LOCALAPPDATA%\LazyWolf)`

func cmdRun(args []string) int {
	return cmdRunWithStop(args, nil, nil, nil)
}

func runStopContext(runStop context.Context) (context.Context, context.CancelFunc) {
	if runStop != nil {
		return context.WithCancel(runStop)
	}
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// runStop, when non-nil, is cancelled by the Windows service control handler
// instead of os.Interrupt / SIGTERM.
func cmdRunWithStop(args []string, runStop context.Context, ready chan<- struct{}, desktop <-chan struct{}) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	addr := fs.String("console", "127.0.0.1:7660", "console listen address (loopback only unless -allow-lan)")
	allowLAN := fs.Bool("allow-lan", false, "allow a non-loopback console address (opt-in); the console then serves HTTPS with a self-signed certificate")
	insecureHTTP := fs.Bool("insecure-http", false, "DEVELOPMENT ONLY: with -allow-lan, serve the console over plain HTTP instead of HTTPS")
	consoleHost := fs.String("console-host", "", "extra host names the console may be reached by (comma-separated; DNS-rebinding allowlist)")
	dataFlag := fs.String("data", "", dataFlagHelp)
	wgListen := fs.String("wg-listen", "0.0.0.0", "IPv4 address the WireGuard UDP port binds to (0.0.0.0 = all)")
	dnsFlag := fs.String("dns", "", "upstream resolver for in-tunnel DNS, ip or ip:port (default: first system resolver)")
	_ = fs.Parse(args)

	if err := checkConsoleAddr(*addr, *allowLAN); err != nil {
		log.Printf("console: %v", err)
		return 2
	}
	wgAddr, err := parseWGListen(*wgListen)
	if err != nil {
		log.Printf("wg-listen: %v", err)
		return 2
	}
	dnsUp, err := parseDNS(*dnsFlag)
	if err != nil {
		log.Printf("dns: %v", err)
		return 2
	}
	dataDir, err := paths.Resolve(*dataFlag)
	if err != nil {
		log.Printf("data: %v", err)
		return 2
	}
	if err := paths.Ensure(dataDir); err != nil {
		log.Printf("data: %v", err)
		return 1
	}
	lk, err := lock.Acquire(lock.Path(dataDir))
	if errors.Is(err, lock.ErrHeld) {
		log.Printf("another LazyWolf instance is running (lock: %s)", lock.Path(dataDir))
		return 1
	} else if err != nil {
		log.Printf("single-instance lock: %v", err)
		return 1
	}
	defer lk.Release() // held for the whole run; the OS also drops it if the process dies

	st, err := store.Open(dataDir)
	if err != nil {
		log.Printf("%v", err)
		return 1
	}
	defer st.Close() // wipes in-memory key material
	log.Printf("data dir %s (schema v%d, %d devices, %d services)", st.Dir(), store.SchemaVersion, len(st.Devices()), len(st.Services()))
	for _, w := range st.Warnings() {
		log.Printf("store: %s", w)
	}
	log.Printf("server public key %s", st.ServerPublicKey()) // public; the private key is never logged
	if !st.HasAdminPassword() {
		log.Printf("WARN no console admin password is set: the console API stays disabled; stop LazyWolf, run 'lazywolf passwd', then start it again")
	}

	writer, auditErr := audit.Open(dataDir)
	auditUnavailable := auditErr != nil
	if auditErr != nil {
		// Server log only: include the Open error so operators can diagnose
		// a failed writer. This text is never shown in the console UI.
		log.Printf("WARN audit logs unavailable; security operations remain enabled: %v", auditErr)
	}
	var sink auditWriter
	if auditErr == nil {
		sink = writer
	}
	auditing := newAuditRuntime(sink)
	defer func() {
		auditing.close()
		if auditing.failed.Load() || auditing.dropped.Load() != 0 {
			log.Printf("WARN audit logs incomplete (%d events dropped)", auditing.dropped.Load())
		}
	}()

	cfg := engine.DefaultConfig(st.Settings())
	cfg.ListenAddr = wgAddr
	cfg.DNSUpstream = dnsUp
	cfg.PrivateKey = st.ServerPrivateKey()
	cfg.Logf = log.Printf
	cfg.AuditEvents = auditing.flows
	eng, err := engine.Start(cfg, st) // zeroes its copy of the key
	cfg.PrivateKey.Zero()
	if err != nil {
		log.Printf("%v", err)
		return 1
	}
	defer eng.Close() // runs before st.Close: flows and UDP socket first
	relaySrv, _, err := startEmbeddedRelay(dataDir, st, eng.ListenPort(), log.Printf)
	if err != nil {
		log.Printf("relay: %v", err)
		return 1
	}
	if relaySrv != nil {
		defer relaySrv.Close()
	}
	st.OnChange(func() {
		syncAfterStoreChange(eng, st.StateUncertain, log.Printf)
	})

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Printf("console listen %s: %v", *addr, err)
		return 1
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	hosts := console.AllowedHosts(tcpAddr, splitList(*consoleHost))
	useTLS := *allowLAN && !*insecureHTTP
	scheme := "http"
	var tlsRes tlscert.Result
	if useTLS {
		tcfg, res, err := consoleTLS(dataDir, hosts, time.Now(), log.Printf)
		tlsRes = res
		if err != nil {
			ln.Close()
			log.Printf("console: %v", err)
			return 1
		}
		ln = tls.NewListener(ln, tcfg)
		scheme = "https"
	}
	consoleCfg := console.Config{
		UpdateDir: filepath.Join(dataDir, "updates"),
		Store:     st,
		Runtime:   engineRuntime{eng},
		IsLocal:   engine.LocalTargetDetector(),
		Hosts:     hosts,
		Logf:      log.Printf,
		TLS:       useTLS,
		TLSInfo:   consoleTLSInfo(tlsRes),
		Audit:     auditing.emit,
		AuditHealth: func() console.AuditHealth {
			dropped := auditing.dropped.Load() + eng.AuditDropped()
			redacted := eng.AuditInvalidIDs()
			failed := auditing.failed.Load()
			rtFirst, rtLast := auditing.droppedRange()
			engFirst, engLast := eng.AuditDroppedRange()
			first, last := mergeDropTimes(rtFirst, rtLast, engFirst, engLast)
			return console.AuditHealth{Degraded: auditUnavailable || failed || dropped != 0 || redacted != 0, Dropped: dropped, RedactedIDs: redacted, Failed: failed, Unavailable: auditUnavailable, FirstDroppedAt: first, LastDroppedAt: last}
		},
		AuditLog: func() (console.AuditLogSnapshot, error) {
			recs, stats, err := audit.Read(dataDir)
			if err != nil {
				return console.AuditLogSnapshot{}, errAuditUnread
			}
			out := console.AuditLogSnapshot{Skipped: stats.Skipped, Records: make([]console.AuditLogRecord, 0, len(recs))}
			for _, rec := range recs {
				out.Records = append(out.Records, console.AuditLogRecord{
					Time: rec.Time, Kind: rec.Kind, Actor: string(rec.Actor), Action: string(rec.Action),
					Outcome: string(rec.Outcome), DeviceID: rec.DeviceID, ServiceID: rec.ServiceID,
					ClaimID: rec.ClaimID, TokenID: rec.TokenID, Protocol: string(rec.Protocol), Reason: rec.Reason,
					PostCommitError: rec.PostCommitError, BytesUp: rec.BytesUp, BytesDown: rec.BytesDown,
					DurationMillis: rec.DurationMillis,
				})
			}
			return out, nil
		},
		HomeSessionChanges: desktop,
		HomeIPv4:           homeIPv4,
		LoopbackClosed:     closedLocalPorts,
	}
	var independent *homerelay.Manager
	if useTLS {
		independent = homerelay.New(st, tlsRes.Cert, eng.ListenPort())
		consoleCfg.ExternalSource = independent.Source
		consoleCfg.RelayAdmin = independent.Admin
	}
	consoleCfg.RelayAuth = func() authguard.Stats {
		var totals authguard.Stats
		if relaySrv != nil {
			totals = relaySrv.AuthenticationStats()
		}
		if independent != nil {
			extra := independent.AuthenticationStats()
			totals.Failed += extra.Failed
			totals.Throttled += extra.Throttled
			totals.Busy += extra.Busy
			totals.Pending += extra.Pending
		}
		return totals
	}
	csrv, err := console.New(consoleCfg)
	if err != nil {
		ln.Close()
		log.Printf("%v", err)
		return 1
	}
	switch {
	case !useTLS && !tcpAddr.IP.IsLoopback(): // checkConsoleAddr allowed it: -allow-lan -insecure-http
		for _, line := range insecureHTTPWarning {
			log.Printf("WARN %s", line)
		}
	case *insecureHTTP && !*allowLAN:
		log.Printf("console: -insecure-http has no effect without -allow-lan")
	}
	srv := &http.Server{
		Handler:           csrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		// Browsers that do not trust the self-signed certificate fail a
		// TLS handshake on every attempt: coalesce those per remote IP.
		ErrorLog: console.NewTLSErrorLog(log.Printf, time.Minute),
	}

	ctx, stop := runStopContext(runStop)
	defer stop()
	if independent != nil {
		if err := independent.Attach(ctx, csrv.DeviceHandler()); err != nil {
			log.Printf("independent relay unavailable; check local pairing settings")
		}
		defer independent.Close()
	}
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		csrv.Close() // end long-lived event streams before graceful shutdown
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	if runStop != nil {
		log.Printf("lazywolf %s console on %s://%s (Windows service; stop the service to shut down)", version.Version, scheme, ln.Addr())
	} else {
		log.Printf("lazywolf %s console on %s://%s (Ctrl+C to stop; signing out of Windows stops it)", version.Version, scheme, ln.Addr())
	}
	// The engine, console socket, TLS configuration and handlers are all
	// ready. Earlier failures must never report SERVICE_RUNNING to Windows.
	if ready != nil {
		close(ready)
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("console: %v", err)
		stop()
		<-shutdownDone
		return 1
	}
	<-shutdownDone
	log.Printf("stopped")
	return 0
}

// parseWGListen accepts an IPv4 address for the WireGuard UDP socket.
func parseWGListen(s string) (netip.Addr, error) {
	if claimuri.LooksLikeClaim(s) {
		return netip.Addr{}, errors.New(claimuri.NotA("an IPv4 address"))
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Unmap().Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", s)
	}
	return a.Unmap(), nil
}

// parseDNS accepts "", "ip" or "ip:port" ("" = system resolver).
func parseDNS(s string) (netip.AddrPort, error) {
	if s == "" {
		return netip.AddrPort{}, nil
	}
	if claimuri.LooksLikeClaim(s) {
		return netip.AddrPort{}, errors.New(claimuri.NotA("ip or ip:port"))
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a.Unmap(), 53), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("%q is not ip or ip:port", s)
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	dataFlag := fs.String("data", "", dataFlagHelp)
	addr := fs.String("console", "127.0.0.1:7660", "console address 'run' would use")
	wgListen := fs.String("wg-listen", "0.0.0.0", "IPv4 address the WireGuard UDP port would bind to")
	allowLAN := fs.Bool("allow-lan", false, "as for 'run'")
	insecureHTTP := fs.Bool("insecure-http", false, "as for 'run'")
	_ = fs.Parse(args)
	console, _ := consoleRulePort(*addr, *allowLAN) // a refused address is reported by doctorConsole

	host, _ := os.Hostname()
	fmt.Printf("lazywolf %s doctor\n", version.Version)
	fmt.Printf("  host: %s\n", host)
	code := 0
	if _, err := parseWGListen(*wgListen); err != nil {
		fmt.Printf("  [fail] wg-listen: %v\n", err)
		code = 1
	}
	dataDir, err := paths.Resolve(*dataFlag)
	if err != nil {
		fmt.Printf("  [fail] data dir: %v\n", err)
		code = 1
	} else {
		if !paths.Exists(dataDir) {
			fmt.Println("  data dir: not initialized (doctor creates nothing; 'lazywolf passwd' or 'lazywolf run' creates it)")
			doctorEngine(store.Report{}, console)
			doctorPorts(os.Stdout, store.Report{}, *addr, *wgListen, *allowLAN, queryListenerTables())
			if !doctorConsole(os.Stdout, *addr, *allowLAN, *insecureHTTP, store.Report{}, "") {
				code = 1
			}
		} else {
			fmt.Println("  data dir exists: yes")
			switch ok, _, err := paths.CheckRestricted(dataDir); {
			case err != nil:
				fmt.Println("  [warn] data dir ACL: cannot read permissions")
			case ok:
				fmt.Println("  data dir ACL: restricted")
			default:
				fmt.Println("  [warn] data dir ACL: NOT restricted; review inheritance and allowed accounts")
			}
			doctorSecretACL(os.Stdout, dataDir, paths.CheckFileAccess)
			switch held, err := lock.Held(lock.Path(dataDir)); {
			case err != nil:
				fmt.Printf("  [warn] instance lock: cannot check: %v\n", err)
			case held:
				fmt.Println("  instance lock: held (a LazyWolf run is active)")
			default:
				fmt.Println("  instance lock: free (no LazyWolf run active)")
			}
			ok, r := doctorStore(dataDir, console)
			doctorPorts(os.Stdout, r, *addr, *wgListen, *allowLAN, queryListenerTables())
			if !doctorConsole(os.Stdout, *addr, *allowLAN, *insecureHTTP, r, dataDir) || !ok {
				code = 1
			}
		}
	}
	fmt.Println("  [note] manual run: an RDP disconnect keeps it running; signing out of Windows stops it.")
	return code
}

// doctorStore reports state.json / secrets.dpapi health. It prints only
// public data. It returns false on a condition that stops 'run'.
func doctorStore(dataDir string, console uint16) (bool, store.Report) {
	r := store.Inspect(dataDir)
	ok := true
	switch {
	case !r.StatePresent:
		fmt.Printf("  %s: absent: not initialized (doctor creates nothing; 'lazywolf passwd' or 'lazywolf run' creates it)\n", store.FileName)
	case r.StateErr != nil:
		fmt.Printf("  [fail] %s: %v\n", store.FileName, r.StateErr)
		ok = false
	default:
		if r.SchemaOnDisk != store.SchemaVersion {
			fmt.Printf("  %s: ok (schema v%d on disk; 'run' migrates it to v%d and keeps the old file as %s)\n",
				store.FileName, r.SchemaOnDisk, store.SchemaVersion, store.BackupName)
		} else {
			fmt.Printf("  %s: ok (schema v%d)\n", store.FileName, store.SchemaVersion)
		}
	}
	fmt.Printf("  secrets protection: %s\n", secret.SchemeMachine())
	switch {
	case !r.SecretsPresent:
		if r.StatePresent {
			fmt.Printf("  [fail] %s: absent, but %s exists ('run' refuses to start; restore it)\n", store.SecretsFile, store.FileName)
			ok = false
		} else {
			fmt.Printf("  %s: absent (server key generated on first run)\n", store.SecretsFile)
		}
	case r.SecretsErr != nil:
		fmt.Printf("  [fail] %s: does not decrypt for this Windows account: %v\n", store.SecretsFile, r.SecretsErr)
		ok = false
	default:
		fmt.Printf("  %s: decrypts ok\n", store.SecretsFile)
	}
	if r.SecretsPresent && r.SecretsErr == nil {
		switch {
		case !r.ServerKeyPresent:
			fmt.Println("  [fail] server key: missing from secrets")
			ok = false
		case r.ServerPublicKey == "":
			fmt.Println("  server key: present (no valid state.json to compare with)")
		case r.ServerKeyMatches:
			fmt.Println("  server key: present, matches state.json")
		default:
			fmt.Println("  [fail] server key: does NOT match the public key recorded in state.json")
			ok = false
		}
	}
	if r.ServerPublicKey != "" {
		fmt.Printf("  server public key: %s\n", r.ServerPublicKey)
	}
	doctorEngine(r, console)
	if r.OrphanPSKs > 0 {
		fmt.Printf("  [warn] %d orphan PSK(s) in %s (removed on next run)\n", r.OrphanPSKs, store.SecretsFile)
	}
	for _, d := range r.MissingPSK {
		fmt.Printf("  [warn] device %q (%s, %s): no PSK in %s; no config will be issued; revoke and re-add it\n", d.Name, d.ID, d.Status, store.SecretsFile)
	}
	return ok, r
}

// doctorConsole reports the console address and scheme, its TLS
// certificate (public data only), whether an admin password is set (never
// anything about the password itself) and the open device claims. dataDir
// is "" when it does not exist yet. It returns false if 'run' would refuse
// the address.
func doctorConsole(w io.Writer, addr string, allowLAN, insecureHTTP bool, r store.Report, dataDir string) bool {
	ok := true
	useTLS := allowLAN && !insecureHTTP
	host, _, _ := net.SplitHostPort(addr)
	loopback := host == "localhost" || net.ParseIP(host).IsLoopback()
	switch err := checkConsoleAddr(addr, allowLAN); {
	case err != nil:
		fmt.Fprintf(w, "  [fail] console: %v\n", err)
		ok = false
	case useTLS:
		fmt.Fprintf(w, "  console: https://%s (self-signed certificate; -allow-lan)\n", addr)
	case loopback:
		fmt.Fprintf(w, "  console: http://%s (loopback only)\n", addr)
	default:
		fmt.Fprintf(w, "  [warn] console: http://%s (LAN over plain HTTP via -allow-lan -insecure-http: DEVELOPMENT ONLY; the password, session cookie and device configs cross the network unencrypted)\n", addr)
	}
	if useTLS || dataDir != "" {
		doctorTLS(w, dataDir, useTLS, time.Now())
	}
	switch {
	case r.SecretsPresent && r.SecretsErr != nil:
		fmt.Fprintf(w, "  [warn] admin password: unknown (%s unreadable)\n", store.SecretsFile)
	case r.AdminPasswordSet:
		fmt.Fprintln(w, "  admin password: set")
	default:
		fmt.Fprintln(w, "  [warn] admin password: NOT set; the console API stays disabled until you run 'lazywolf passwd' (with LazyWolf stopped)")
	}
	if r.StatePresent && r.StateErr == nil {
		fmt.Fprintf(w, "  open device claims: %d\n", r.OpenClaims)
	}
	return ok
}

// doctorTLS prints the console certificate's fingerprint and expiry.
func doctorTLS(w io.Writer, dataDir string, used bool, now time.Time) {
	in := tlscert.Info{}
	if dataDir != "" {
		in = tlscert.Inspect(dataDir)
	}
	switch {
	case !in.Present && used:
		fmt.Fprintf(w, "  TLS certificate: absent (generated by the first 'run -allow-lan')\n")
	case !in.Present:
		fmt.Fprintf(w, "  TLS certificate: none (only -allow-lan uses one)\n")
	case in.Err != nil:
		fmt.Fprintf(w, "  [warn] TLS certificate: unreadable (%v); 'run -allow-lan' replaces it\n", in.Err)
	default:
		var names []string
		names = append(names, in.DNSNames...)
		for _, ip := range in.IPs {
			names = append(names, ip.String())
		}
		fmt.Fprintf(w, "  TLS certificate: SHA-256 %s\n", in.Fingerprint)
		fmt.Fprintf(w, "    TLS public key SHA-256 (SPKI pin): %s (kept across renewals)\n", in.Pin)
		fmt.Fprintf(w, "    expires %s; covers %s\n", in.NotAfter.Format("2006-01-02"), strings.Join(names, ", "))
		if in.NotAfter.Sub(now) < tlscert.RenewBefore {
			fmt.Fprintf(w, "    [warn] expires within %d days: 'run -allow-lan' renews it (new fingerprint, same SPKI pin)\n", int(tlscert.RenewBefore.Hours()/24))
		}
		switch {
		case in.KeyErr == nil:
		case errors.Is(in.KeyErr, tlscert.ErrKeyMismatch):
			fmt.Fprintf(w, "    [warn] key: %v; 'run -allow-lan' re-issues the certificate on the stored key (same SPKI pin)\n", in.KeyErr)
		case errors.Is(in.KeyErr, fs.ErrNotExist):
			fmt.Fprintf(w, "    [warn] key: %v; 'run -allow-lan' generates a new key (new SPKI pin)\n", in.KeyErr)
		case errors.Is(in.KeyErr, tlscert.ErrKeyUnusable):
			fmt.Fprintf(w, "    [warn] key: %v; 'run -allow-lan' renames it to %s<time> and generates a new key (new SPKI pin); wrong Windows account?\n", in.KeyErr, tlscert.KeyBackupPrefix)
		default:
			fmt.Fprintf(w, "    [warn] key: %v; 'run -allow-lan' will not start until it can be read\n", in.KeyErr)
		}
		if !used {
			fmt.Fprintln(w, "    (not used without -allow-lan, or with -insecure-http)")
		}
	}
}

// doctorEngine prints the WireGuard engine configuration that 'run' would
// use, without starting it (no socket is opened).
// console is the LAN console port needing a firewall rule (0: loopback only).
func doctorEngine(r store.Report, console uint16) {
	set, src := store.DefaultSettings(), "defaults; no valid state.json yet"
	if r.StatePresent && r.StateErr == nil {
		set, src = r.Settings, store.FileName
	}
	fmt.Printf("  engine (%s): wireguard-go + gVisor netstack, not started by doctor\n", src)
	fmt.Printf("    listen: UDP %d (run -wg-listen picks the IPv4 address, default 0.0.0.0)\n", set.ListenPort)
	fmt.Printf("    MTU: %d\n", set.MTU)
	fmt.Printf("    device range: %s (server %s, also in-tunnel DNS)\n", set.DeviceCIDR, store.ServerIP(set.DeviceCIDR))
	fmt.Printf("    service range: %s (virtual IPs)\n", set.ServiceCIDR)
	if r.StatePresent && r.StateErr == nil {
		peers := "unknown (secrets unreadable)"
		if r.Peers >= 0 {
			peers = fmt.Sprint(r.Peers)
		}
		fmt.Printf("    peers: %s (active devices: %d), services: %d, grants: %d\n", peers, r.ActiveDevices, r.Services, r.Grants)
		if r.SuspendedAgents > 0 {
			fmt.Printf("    warning: %d assistant(s) suspended; check agent-policies against the matching backup\n", r.SuspendedAgents)
		}
		doctorLoginProtect(os.Stdout, r.ServiceList, engine.LocalTargetDetector())
	}
	doctorFirewall(os.Stdout, "    ", set, console)
	fmt.Println("    UAPI: program design uses in-process peer configuration, not a UAPI listener; live system UAPI and handshakes not verified by doctor")
	fmt.Println("    no adapter, no IP forwarding")
}

// doctorLoginProtect lists which services get the strict new-connection
// rate limit (plan 搂3.7) and why.
func doctorLoginProtect(w io.Writer, svcs []store.Service, isLocal func(string) bool) {
	fmt.Fprintf(w, "    strict rate limit (login-type services; auto for target ports %v on this host):\n", store.LoginPorts)
	if len(svcs) == 0 {
		fmt.Fprintln(w, "      (no services)")
	}
	for _, sv := range svcs {
		local := isLocal(sv.TargetHost)
		on, auto := sv.LoginProtected(local)
		var why string
		switch {
		case !auto && on:
			why = "login-protected (login_protect=true)"
		case !auto:
			why = "not protected (login_protect=false)"
		case on:
			why = fmt.Sprintf("login-protected (auto: local target port %d)", sv.TargetPort)
		case local:
			why = "not protected (auto: target port is not a login port)"
		default:
			why = "not protected (auto: target is another host)"
		}
		fmt.Fprintf(w, "      %s %s:%d -> %s: %s\n", sv.Name, sv.VirtualIP, sv.Port,
			net.JoinHostPort(sv.TargetHost, strconv.Itoa(int(sv.TargetPort))), why)
	}
}

// consoleTLS loads or (re)generates the console certificate for hosts
// (tlscert.Ensure) and logs its fingerprint in one line; a new
// certificate is a warning naming the reason and the old fingerprint,
// since browsers that trusted the old one will complain.
//
// A second line gives the SPKI pin ('client claim -tls-spki-sha256'): it
// stays the same across renewals on the stored key, so it is a warning
// only when the key itself is new and an old pin existed.
func consoleTLS(dataDir string, hosts []string, now time.Time, logf func(string, ...any)) (*tls.Config, tlscert.Result, error) {
	res, err := tlscert.Ensure(dataDir, hosts, now)
	if err != nil {
		return nil, res, fmt.Errorf("TLS certificate: %w", err)
	}
	exp := res.NotAfter.Format("2006-01-02")
	switch {
	case !res.Generated:
		logf("console: TLS certificate SHA-256 fingerprint %s (expires %s)", res.Fingerprint, exp)
	case res.Previous != "":
		logf("WARN console: TLS certificate regenerated (%s): SHA-256 fingerprint %s -> %s (expires %s); browsers will warn again", res.Reason, res.Previous, res.Fingerprint, exp)
	default:
		logf("WARN console: new self-signed TLS certificate (%s): SHA-256 fingerprint %s (expires %s); browsers warn until it is trusted", res.Reason, res.Fingerprint, exp)
	}
	switch {
	case res.KeyBackup != "":
		old := "unknown (the old key is unreadable and there was no readable certificate)"
		if !res.PreviousPin.IsZero() {
			old = res.PreviousPin.String() + " (from the previous certificate; the old key itself is unreadable)"
		}
		logf("WARN console: %s: moved it to %s and generated a new TLS key: TLS public key SHA-256 (SPKI pin) %s -> %s; clients pinned to the old key must claim again. If LazyWolf runs under the wrong Windows account, stop it, rename the backup back to %s and start it under the account that created it", res.KeyProblem, res.KeyBackup, old, res.Pin, tlscert.KeyFile)
	case res.NewKey && !res.PreviousPin.IsZero() && res.PreviousPin != res.Pin:
		logf("WARN console: new TLS key: TLS public key SHA-256 (SPKI pin) %s -> %s; clients pinned to the old key must claim again", res.PreviousPin, res.Pin)
	case res.Generated && !res.NewKey:
		logf("console: TLS public key SHA-256 (SPKI pin) %s (unchanged: certificate renewed on the same key)", res.Pin)
	default:
		logf("console: TLS public key SHA-256 (SPKI pin) %s", res.Pin)
	}
	return &tls.Config{Certificates: []tls.Certificate{res.Cert}, MinVersion: tls.VersionTLS12}, res, nil
}

// consoleTLSInfo is what the console shows about its certificate (nil
// without TLS).
func consoleTLSInfo(res tlscert.Result) *console.TLSInfo {
	if res.Pin.IsZero() {
		return nil
	}
	return &console.TLSInfo{CertSHA256: res.Fingerprint, SPKISHA256: res.Pin.String(), NotAfter: res.NotAfter}
}

// insecureHTTPWarning is logged line by line when a LAN console runs over
// plain HTTP (-allow-lan -insecure-http).
var insecureHTTPWarning = []string{
	"************************************************************************",
	"console is reachable from the LAN over PLAIN HTTP (-insecure-http).",
	"This is for development only: the admin password and the session cookie",
	"cross the network unencrypted, and anyone on the LAN who sees them can",
	"take over this LazyWolf. Do not use it on a network you do not trust.",
	"************************************************************************",
}

// checkConsoleAddr refuses a non-loopback console address unless allowLAN
// is set: the console must not reach the LAN by accident. With allowLAN
// the console serves HTTPS (or, with insecureHTTP, plain HTTP).
func checkConsoleAddr(addr string, allowLAN bool) error {
	if claimuri.LooksLikeClaim(addr) {
		return errors.New("bad -console: " + claimuri.NotA("a host:port address"))
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("bad -console %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	if !allowLAN {
		return fmt.Errorf("-console %q is not loopback; pass -allow-lan to opt in (the console then serves HTTPS)", addr)
	}
	return nil
}
