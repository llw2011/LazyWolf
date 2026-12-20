//go:build windows

// desktop-acceptance owns an isolated, bounded desktop acceptance fixture.
// It never reads production data or changes routes, DNS, adapters or services.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"lazywolf/internal/claimuri"
	"lazywolf/internal/client"
	"lazywolf/internal/console"
	"lazywolf/internal/desktop"
	"lazywolf/internal/engine"
	"lazywolf/internal/lock"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
	"lazywolf/internal/tlscert"
	"lazywolf/internal/tlspin"
)

const (
	httpsAddress = "127.0.0.1:17861"
	wgPort       = 17862
	markerName   = "fixture-marker.json"
	controlName  = "control-private.json"
	claimName    = "claim-uri-private.txt"
	guardName    = "fixture.lock"
)

type marker struct {
	Format string `json:"format"`
	Root   string `json:"root"`
	RunID  string `json:"run_id"`
	Closed bool   `json:"closed,omitempty"`
}

type control struct {
	PID   int    `json:"pid"`
	Token string `json:"token"`
	Pin   string `json:"pin"`
}

type targets struct {
	Web, SSH, RDP netip.AddrPort
}

type report struct {
	State          string    `json:"state"`
	Deadline       time.Time `json:"deadline,omitempty"`
	DeviceStatus   string    `json:"device_status,omitempty"`
	ClaimUsed      bool      `json:"claim_used"`
	Handshake      bool      `json:"handshake"`
	Flows          int       `json:"flows"`
	Revoked        bool      `json:"revoked"`
	CleanupPending bool      `json:"cleanup_pending"`
}

func main() { os.Exit(execute(os.Args[1:], os.Stdout)) }

func execute(args []string, out io.Writer) int {
	if len(args) == 0 {
		return failed(out, "invalid_arguments")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", "", "new isolated session directory")
	ttl := fs.Duration("ttl", 30*time.Minute, "maximum lifetime, at most 30m")
	web := fs.String("web-target", "", "existing HTTP target, IPv4:port")
	ssh := fs.String("ssh-target", "", "existing SSH target, IPv4:port")
	rdp := fs.String("rdp-target", "", "existing RDP target, IPv4:port")
	desktop := fs.String("desktop", "", "absolute desktop executable for gui")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || validateRoot(*root) != nil || *ttl < time.Minute || *ttl > 30*time.Minute {
		return failed(out, "invalid_arguments")
	}
	var err error
	switch args[0] {
	case "serve":
		var destination targets
		destination, err = parseTargets(*web, *ssh, *rdp)
		if err == nil {
			err = serve(*root, *ttl, destination, out)
		}
	case "status", "stop":
		err = requestControl(*root, args[0], out)
	case "gui":
		err = launchGUI(*root, *desktop)
	case "claim-client":
		err = claimClient(*root)
		if err == nil {
			_ = json.NewEncoder(out).Encode(report{State: "claimed", ClaimUsed: true})
		}
	case "cleanup":
		err = cleanup(*root)
		if err == nil {
			_ = json.NewEncoder(out).Encode(report{State: "cleaned"})
		}
	default:
		return failed(out, "invalid_arguments")
	}
	if err != nil {
		return failed(out, "operation_failed")
	}
	return 0
}

func parseTargets(web, ssh, rdp string) (targets, error) {
	var result targets
	for i, raw := range []string{web, ssh, rdp} {
		address, err := netip.ParseAddrPort(raw)
		if err != nil || !address.Addr().Is4() || address.Port() == 0 || address.String() != raw ||
			(!address.Addr().IsPrivate() && !address.Addr().IsLoopback()) || address.Addr().IsUnspecified() {
			return targets{}, errors.New("invalid target")
		}
		switch i {
		case 0:
			result.Web = address
		case 1:
			result.SSH = address
		case 2:
			result.RDP = address
		}
	}
	return result, nil
}

func failed(out io.Writer, code string) int {
	_ = json.NewEncoder(out).Encode(map[string]string{"error": code})
	return 1
}

// The private run marker and a fresh directory prevent accidental use of an
// existing production store. Only these two explicit scratch naming forms fit.
func validateRoot(root string) error {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return errors.New("invalid root")
	}
	base, parent := filepath.Base(root), filepath.Base(filepath.Dir(root))
	if !(strings.HasPrefix(base, "desktop-acceptance-") && len(base) > len("desktop-acceptance-")) &&
		!(base == "session" && strings.HasPrefix(parent, "desktop-live-") && len(parent) > len("desktop-live-")) {
		return errors.New("invalid root")
	}
	return nil
}

func randomText() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	defer clear(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func writePrivate(path string, b []byte) error {
	defer clear(b)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	return ownerOnly(path)
}

func writePrivateJSON(path string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writePrivate(path, b)
}

func prepareRoot(root string) error {
	if validateRoot(root) != nil {
		return errors.New("invalid root")
	}
	// The parent must already exist and must not be a junction or symlink.
	if err := noReparseAncestors(filepath.Dir(root)); err != nil {
		return err
	}
	lifecycle, err := acquireLifecycle(root)
	if err != nil {
		return err
	}
	defer lifecycle.Release()
	if err := os.Mkdir(root, 0o700); err != nil {
		return err
	}
	if err := ownerOnly(root); err != nil {
		return err
	}
	id, err := randomText()
	if err != nil {
		return err
	}
	return writePrivateJSON(filepath.Join(root, markerName), marker{Format: "lazywolf-desktop-acceptance/1", Root: root, RunID: id})
}

// This empty lock lives beside the session, not inside the recursively removed
// tree. Keep it stable: GUI launch, root creation and cleanup share this exact
// object, so releasing the internal fixture lock never opens a deletion gap.
type lifecycleGuard struct{ handle windows.Handle }

func (g *lifecycleGuard) Release() error {
	if g.handle == 0 {
		return nil
	}
	handle := g.handle
	g.handle = 0
	return windows.CloseHandle(handle)
}

func acquireLifecycle(root string) (*lifecycleGuard, error) {
	if err := validateRoot(root); err != nil {
		return nil, err
	}
	if err := noReparseAncestors(filepath.Dir(root)); err != nil {
		return nil, err
	}
	path := filepath.Join(filepath.Dir(root), "."+filepath.Base(root)+".desktop-gui.lock")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_ = f.Close()
		if err := ownerOnly(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := noReparse(path); err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// The GUI receives this same kernel handle explicitly. If the wrapper
	// exits unexpectedly, Windows retains the exclusive lock until GUI exit.
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &security, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return &lifecycleGuard{handle: handle}, nil
}

func desktopDataPath(root, desktop string) (string, error) {
	if desktop == "" || !filepath.IsAbs(desktop) || filepath.Clean(desktop) != desktop || !strings.EqualFold(filepath.Ext(desktop), ".exe") {
		return "", errors.New("invalid desktop executable")
	}
	if err := noReparseAncestors(desktop); err != nil {
		return "", err
	}
	info, err := os.Stat(desktop)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("invalid desktop executable")
	}
	data := filepath.Join(root, "client-data")
	rel, err := filepath.Rel(filepath.Dir(desktop), data)
	if err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return "", errors.New("client data must be outside executable directory")
	}
	return data, nil
}

func launchGUI(root, desktop string) error {
	data, err := desktopDataPath(root, desktop)
	if err != nil {
		return err
	}
	return withGUIGuard(root, func() error { return activeFixture(root) }, func(guard *lifecycleGuard) error {
		// No CommandContext: expiration or a stop request must not terminate
		// the GUI or an external SSH/RDP session. The guard spans Start+Wait.
		cmd := exec.Command(desktop, "-data", data)
		cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(guard.handle)}}
		return cmd.Run()
	})
}

func activeFixture(root string) error {
	var output strings.Builder
	if err := requestControl(root, "status", &output); err != nil {
		return err
	}
	var status report
	if json.Unmarshal([]byte(output.String()), &status) != nil || status.State != "running" || !time.Now().Before(status.Deadline) {
		return errors.New("fixture is not active")
	}
	return nil
}

func claimClient(root string) error {
	return withGUIGuard(root, func() error { return activeFixture(root) }, func(*lifecycleGuard) error {
		return claimPreparedClient(root, "https://"+httpsAddress)
	})
}

// claimPreparedClient is called only under the lifecycle guard after the
// pinned active check. It reads the code in memory and invokes the production
// controller's claim path, but never connects or starts a client tunnel.
func claimPreparedClient(root, origin string) error {
	f, err := os.Open(filepath.Join(root, claimName))
	if err != nil {
		return err
	}
	defer f.Close()
	code, err := io.ReadAll(io.LimitReader(f, claimuri.MaxLen+1))
	defer clear(code)
	if err != nil || len(code) == 0 || len(code) > claimuri.MaxLen {
		return errors.New("invalid fixture claim")
	}
	parsed, err := claimuri.Parse(string(code))
	if err != nil || !strings.HasPrefix(parsed.URL, origin+claimuri.ClaimPath) {
		return errors.New("claim belongs to another fixture")
	}
	var meta control
	if err := readJSON(filepath.Join(root, controlName), &meta); err != nil {
		return err
	}
	if parsed.SPKI != meta.Pin {
		return errors.New("claim pin differs from active fixture")
	}
	controller, err := desktop.New(filepath.Join(root, "client-data"), nil)
	if err != nil {
		return err
	}
	defer controller.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return controller.Claim(ctx, string(code))
}

func withGUIGuard(root string, active func() error, run func(*lifecycleGuard) error) error {
	guard, err := acquireLifecycle(root)
	if err != nil {
		return err
	}
	defer guard.Release()
	// Check only after the stable guard is held: cleanup may have completed
	// between the caller's initial path validation and this acquisition.
	if err := checkMarker(root); err != nil {
		return err
	}
	var m marker
	if err := readJSON(filepath.Join(root, markerName), &m); err != nil || m.Closed {
		return errors.New("fixture closed")
	}
	if err := active(); err != nil {
		return err
	}
	return run(guard)
}

// acquireFixtureGuard hands off from the stable lifecycle lock to the server
// lock atomically with respect to cleanup. A removed/closed root can never be
// revived between prepareRoot and the first server initialization.
func acquireFixtureGuard(root string) (*lock.Lock, error) {
	lifecycle, err := acquireLifecycle(root)
	if err != nil {
		return nil, err
	}
	defer lifecycle.Release()
	if err := checkMarker(root); err != nil {
		return nil, err
	}
	var m marker
	if err := readJSON(filepath.Join(root, markerName), &m); err != nil || m.Closed {
		return nil, errors.New("fixture closed")
	}
	return lock.Acquire(filepath.Join(root, guardName))
}

func openFixtureStore(root string, destination targets) (*store.Store, store.Device, error) {
	serverDir := filepath.Join(root, "server")
	if err := paths.Ensure(serverDir); err != nil {
		return nil, store.Device{}, err
	}
	st, err := store.Open(serverDir)
	if err != nil {
		return nil, store.Device{}, err
	}
	fail := func(err error) (*store.Store, store.Device, error) { st.Close(); return nil, store.Device{}, err }
	set := st.Settings()
	set.ListenPort, set.Endpoint, set.ClaimTTLMinutes = wgPort, fmt.Sprintf("127.0.0.1:%d", wgPort), 30
	// This fixture starts a single loopback endpoint and no relay listener.
	set.RelayMode, set.RelayListen = "off", ""
	// These addresses exist only in independent userspace network stacks.
	// The catalog protocol intentionally accepts only 10.66.67.0/24.
	if err := st.UpdateSettings(set); err != nil {
		return fail(err)
	}
	d, err := st.AddDevice("Windows GUI acceptance")
	if err != nil {
		return fail(err)
	}
	for _, service := range fixtureServices(destination) {
		s, err := st.AddService(service)
		if err != nil {
			return fail(err)
		}
		if err := st.AddGrant(d.ID, s.ID); err != nil {
			return fail(err)
		}
	}
	return st, d, nil
}

func fixtureServices(destination targets) []store.Service {
	return []store.Service{
		{Name: "Web", Port: 80, Proto: store.TCP, TargetHost: destination.Web.Addr().String(), TargetPort: destination.Web.Port(), HTTPCompat: true},
		{Name: "SSH", Port: 22, Proto: store.TCP, TargetHost: destination.SSH.Addr().String(), TargetPort: destination.SSH.Port()},
		{Name: "Remote Desktop", Port: 3389, Proto: store.TCP, TargetHost: destination.RDP.Addr().String(), TargetPort: destination.RDP.Port()},
	}
}

func fixtureConfig(st *store.Store) engine.Config {
	cfg := engine.DefaultConfig(st.Settings())
	cfg.ListenAddr = netip.MustParseAddr("127.0.0.1")
	cfg.DNSUpstream = netip.MustParseAddrPort("127.0.0.1:9")
	cfg.PrivateKey = st.ServerPrivateKey()
	return cfg
}

func issueClaim(st *store.Store, deviceID, origin string, pin tlspin.Pin) (string, error) {
	token, err := randomText()
	if err != nil {
		return "", err
	}
	if _, err := st.CreateClaim(deviceID, store.ClaimLink, store.HashClaimToken(token), "127.0.0.1"); err != nil {
		return "", err
	}
	return claimuri.Build(origin+"/claim/"+token, pin.String())
}

func serve(root string, ttl time.Duration, destination targets, out io.Writer) (retErr error) {
	if err := prepareRoot(root); err != nil {
		return err
	}
	guard, err := acquireFixtureGuard(root)
	if err != nil {
		return err
	}
	defer guard.Release()
	st, d, err := openFixtureStore(root, destination)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	cfg := fixtureConfig(st)
	eng, err := engine.Start(cfg, st)
	cfg.PrivateKey.Zero()
	if err != nil {
		return err
	}
	defer eng.Close()
	st.OnChange(func() {
		if err := eng.Sync(); err != nil {
			cancel()
		}
	})
	ln, err := net.Listen("tcp4", httpsAddress)
	if err != nil {
		return err
	}
	defer ln.Close()
	cert, err := tlscert.Ensure(filepath.Join(root, "server"), []string{httpsAddress}, time.Now())
	if err != nil {
		return err
	}
	csrv, err := console.New(console.Config{
		Store: st, Hosts: []string{httpsAddress}, TLS: true,
		TLSInfo: &console.TLSInfo{CertSHA256: cert.Fingerprint, SPKISHA256: cert.Pin.String(), NotAfter: cert.NotAfter},
		Logf:    func(string, ...any) {},
	})
	if err != nil {
		return err
	}
	defer csrv.Close()
	controlToken, err := randomText()
	if err != nil {
		return err
	}
	code, err := issueClaim(st, d.ID, "https://"+httpsAddress, cert.Pin)
	if err != nil {
		return err
	}
	if err := writePrivate(filepath.Join(root, claimName), []byte(code)); err != nil {
		return err
	}
	code = ""
	if err := writePrivateJSON(filepath.Join(root, controlName), control{PID: os.Getpid(), Token: controlToken, Pin: cert.Pin.String()}); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	current := func() report {
		r := report{State: "running", Deadline: deadline}
		device, err := st.Device(d.ID)
		if err == nil {
			r.DeviceStatus = string(device.Status)
			r.ClaimUsed = device.Status == store.StatusActive
		}
		for _, p := range eng.Status().Peers {
			if p.DeviceID == d.ID {
				r.Handshake = !p.LastHandshake.IsZero()
				r.Flows = p.Flows
			}
		}
		return r
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_acceptance/status" && r.URL.Path != "/_acceptance/stop" {
			csrv.Handler().ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.Host != httpsAddress || r.TLS == nil || r.Header.Get("Origin") != "" ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+controlToken)) != 1 {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/_acceptance/status" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(current())
			return
		}
		if r.URL.Path == "/_acceptance/stop" && r.Method == http.MethodPost {
			_ = json.NewEncoder(w).Encode(report{State: "stopping"})
			cancel()
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	httpServer := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 15 * time.Second}
	tlsListener := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert.Cert}, MinVersion: tls.VersionTLS12})
	serveDone := make(chan error, 1)
	go func() { serveDone <- httpServer.Serve(tlsListener) }()
	_ = json.NewEncoder(out).Encode(report{State: "ready", Deadline: deadline})
	select {
	case <-ctx.Done():
	case err := <-serveDone:
		if !errors.Is(err, http.ErrServerClosed) {
			retErr = errors.New("listener failed")
		}
	}
	csrv.Close()
	shutdown, endShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	if err := httpServer.Shutdown(shutdown); err != nil {
		_ = httpServer.Close()
	}
	endShutdown()
	final := current()
	if err := st.RevokeDevice(d.ID); err != nil {
		retErr = errors.New("revocation failed")
	} else {
		final.Revoked = true
		final.DeviceStatus = string(store.StatusRevoked)
	}
	_ = eng.Close()
	st.Close()
	final.State, final.Flows, final.CleanupPending = "stopped", 0, true
	_ = os.Remove(filepath.Join(root, claimName))
	_ = writePrivateJSON(filepath.Join(root, "summary.json"), final)
	_ = guard.Release()
	if retErr == nil && cleanup(root) == nil {
		final.CleanupPending = false
	}
	_ = json.NewEncoder(out).Encode(final)
	return retErr
}

func readJSON(path string, dest any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	defer clear(b)
	if err != nil || len(b) > 8192 {
		return errors.New("invalid metadata")
	}
	return json.Unmarshal(b, dest)
}

func checkMarker(root string) error {
	if err := validateRoot(root); err != nil {
		return err
	}
	if err := noReparseAncestors(root); err != nil {
		return err
	}
	var m marker
	if err := readJSON(filepath.Join(root, markerName), &m); err != nil {
		return err
	}
	if m.Format != "lazywolf-desktop-acceptance/1" || m.Root != root || len(m.RunID) != 43 {
		return errors.New("invalid marker")
	}
	return nil
}

func requestControl(root, action string, out io.Writer) error {
	if err := checkMarker(root); err != nil {
		return err
	}
	var meta control
	if err := readJSON(filepath.Join(root, controlName), &meta); err != nil {
		return err
	}
	if len(meta.Token) != 43 || meta.PID < 1 {
		return errors.New("invalid control")
	}
	pin, err := tlspin.Parse(meta.Pin)
	if err != nil {
		return err
	}
	hc, err := tlspin.HTTPClient(pin, tlspin.HTTPOptions{Timeout: 10 * time.Second})
	if err != nil {
		return err
	}
	defer hc.CloseIdleConnections()
	method := http.MethodGet
	if action == "stop" {
		method = http.MethodPost
	}
	var process windows.Handle
	if action == "stop" {
		process, err = windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(meta.PID))
		if err != nil {
			return err
		}
		defer windows.CloseHandle(process)
	}
	req, err := http.NewRequest(method, "https://"+httpsAddress+"/_acceptance/"+action, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+meta.Token)
	res, err := hc.Do(req)
	req.Header.Del("Authorization")
	meta.Token = ""
	if err != nil {
		return errors.New("control request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("control refused")
	}
	if action == "status" {
		var r report
		if err := json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&r); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(r)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 8192))
	if result, err := windows.WaitForSingleObject(process, 20000); err != nil || result != windows.WAIT_OBJECT_0 {
		return errors.New("stop not complete")
	}
	_, statErr := os.Lstat(root)
	return json.NewEncoder(out).Encode(report{State: "stopped", CleanupPending: !errors.Is(statErr, os.ErrNotExist)})
}

func cleanup(root string) error {
	lifecycle, err := acquireLifecycle(root)
	if err != nil {
		return err
	}
	defer lifecycle.Release()
	if err := checkMarker(root); err != nil {
		return err
	}
	guard, err := lock.Acquire(filepath.Join(root, guardName))
	if err != nil {
		return err
	}
	defer guard.Release()
	names, err := client.List(filepath.Join(root, "client-data"))
	if err != nil {
		return err
	}
	for _, name := range names {
		dir, _ := client.Dir(filepath.Join(root, "client-data"), name)
		if running, err := client.Running(dir); err != nil || running {
			return errors.New("client still running")
		}
	}
	// Verify every absolute descendant before recursive deletion. No links or
	// reparse points are traversed, and only the marked fresh root is eligible.
	if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := noReparse(path); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return err
	}
	var m marker
	if err := readJSON(filepath.Join(root, markerName), &m); err != nil {
		return err
	}
	m.Closed = true
	if err := writePrivateJSON(filepath.Join(root, markerName), m); err != nil {
		return err
	}
	// The sibling lifecycle guard remains held through RemoveAll. A new GUI
	// cannot start in this gap and rechecks the closed/missing marker later.
	_ = guard.Release()
	return os.RemoveAll(root)
}

func ownerOnly(path string) error {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func noReparse(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("reparse point refused")
	}
	return nil
}

func noReparseAncestors(path string) error {
	for {
		if err := noReparse(path); err != nil {
			return err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}
