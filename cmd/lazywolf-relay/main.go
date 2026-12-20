// Command lazywolf-relay serves one household on two dedicated TCP ports.
// Management is strictly local. There is no administrative network endpoint.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	legal "lazywolf"
	"lazywolf/internal/relaypair"
)

type options struct {
	data, controlListen, publicListen string
	control, public, inviteOut        string
	interactive                       bool
}

func main() {
	if code, handled := platformCommand(os.Args[1:]); handled {
		os.Exit(code)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout)
	stop()
	if err != nil {
		// Only fixed messages leave run. Never echo arguments or input.
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func parse(args []string, out io.Writer) (options, error) {
	var o options
	f := flag.NewFlagSet("lazywolf-relay", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.data, "data", "", "existing private relay directory (absolute path)")
	f.StringVar(&o.controlListen, "control-listen", "0.0.0.0:39743", "home connection listener")
	f.StringVar(&o.publicListen, "public-listen", "0.0.0.0:39744", "device connection listener")
	f.StringVar(&o.control, "control-address", "", "advertised home connection address (host:port)")
	f.StringVar(&o.public, "public-address", "", "advertised device address (host:port)")
	f.StringVar(&o.inviteOut, "invite-out", "", "initial 10-minute invitation filename inside the data directory")
	f.BoolVar(&o.interactive, "interactive", false, "accept local INVITE, ROTATE, REVOKE, STATUS and STOP commands (EOF stops)")
	f.Usage = func() {}
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			f.SetOutput(out)
			fmt.Fprintln(out, "  --licenses    print the project and third-party licenses offline")
			f.PrintDefaults()
		}
		return o, err
	}
	control, err := relaypair.Address(o.control)
	public, err2 := relaypair.Address(o.public)
	if err != nil || err2 != nil || public == control || o.data == "" || f.NArg() != 0 ||
		(o.inviteOut != "" && !validName(o.inviteOut)) {
		return o, relaypair.ErrRejected
	}
	o.control, o.public = control, public
	for _, addr := range []string{o.controlListen, o.publicListen} {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || !ap.Addr().Is4() || ap.Addr().IsMulticast() || ap.Port() == 0 {
			return o, relaypair.ErrRejected
		}
	}
	return o, nil
}

func run(parent context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 1 && args[0] == "--licenses" {
		return legal.WriteLicenses(out)
	}
	o, err := parse(args, out)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return errors.New("invalid relay settings (use -help)")
	}
	return serve(parent, o, in, out, nil, nil)
}

// The Windows service and foreground CLI run the same gateway. The
// service submits local management requests to the single goroutine
// that owns the invitation timer. Neither mode exposes an admin port.
func serve(parent context.Context, o options, in io.Reader, out io.Writer, requests <-chan func(*manager), ready func()) error {
	if parent.Err() != nil {
		return nil
	}
	store, err := openStore(o.data, o.inviteOut)
	if err != nil {
		return errors.New("relay data directory must be private, dedicated and not in use")
	}
	defer store.close()
	r, err := relaypair.NewRegistry(o.data, nil)
	if err != nil {
		return errors.New("cannot load relay registrations")
	}
	// A port conflict must not consume first-launch provisioning.
	control, err := net.Listen("tcp4", o.controlListen)
	if err != nil {
		return errors.New("cannot bind home connection listener")
	}
	defer control.Close()
	public, err := net.Listen("tcp4", o.publicListen)
	if err != nil {
		return errors.New("cannot bind device listener")
	}
	defer public.Close()
	cert, err := store.certificate(o.control)
	if err != nil {
		return errors.New("cannot load relay identity")
	}
	s, err := relaypair.NewService(o.control, cert, r)
	if err != nil {
		return errors.New("cannot initialize relay")
	}
	g, err := relaypair.NewGateway(s, o.public)
	if err != nil {
		return errors.New("expected one household and two different addresses")
	}
	admin := &manager{store: store, registry: r, service: s}
	defer admin.cancel()
	// Restarting a relay must not undo cancellation or revocation, even
	// when the same flags are configured in a service manager.
	if o.inviteOut != "" && store.fresh && !admin.issue(false) {
		return errors.New("cannot create invitation file")
	}
	if _, err := fmt.Fprintln(out, "READY"); err != nil {
		return errors.New("cannot report readiness")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, control, public) }()
	var commands <-chan string
	if o.interactive {
		commands = readCommands(ctx, in)
	}
	if ready != nil {
		ready()
	}
	for {
		select {
		case dispatch := <-requests:
			dispatch(admin)
		case err := <-done:
			if err != nil {
				return errors.New("relay listener stopped unexpectedly")
			}
			return nil
		case <-admin.expires:
			admin.cancel()
		case cmd, ok := <-commands:
			if !ok || cmd == "STOP" || ctx.Err() != nil {
				cancel()
				commands = nil
				continue
			}
			if _, err := fmt.Fprintln(out, admin.command(cmd)); err != nil {
				cancel()
				commands = nil
			}
		}
	}
}

func readCommands(ctx context.Context, in io.Reader) <-chan string {
	ch := make(chan string)
	go func() {
		defer close(ch)
		if closer, ok := in.(io.Closer); ok {
			stop := context.AfterFunc(ctx, func() { _ = closer.Close() })
			defer stop()
		}
		scan := bufio.NewScanner(in)
		scan.Buffer(make([]byte, 256), 256)
		for scan.Scan() {
			cmd := strings.ToUpper(strings.TrimSpace(scan.Text()))
			select {
			case ch <- cmd:
				if cmd == "STOP" {
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch
}

// Only the command loop owns pending. Registry operations serialize with
// pairing, so a rotation can never remove a host before its successor joins.
type manager struct {
	store    *relayStore
	registry *relaypair.Registry
	service  *relaypair.Service
	pending  relaypair.Invitation
	expires  <-chan time.Time
}

const inviteTTL = 10 * time.Minute

func (m *manager) cancel() {
	m.expires = nil
	if m.pending != (relaypair.Invitation{}) {
		_ = m.service.Cancel(m.pending)
		m.store.removeInvitation(m.pending)
		m.pending = relaypair.Invitation{}
	}
}

func (m *manager) issue(rotate bool) bool {
	return m.newInvitation(rotate, true)
}

func (m *manager) newInvitation(rotate, persist bool) bool {
	hosts := m.registry.Hosts()
	if rotate != (len(hosts) == 1) {
		return false
	}
	var replace relaypair.HostKey
	if rotate {
		replace = hosts[0]
	}
	m.cancel()
	invite, err := m.service.Invite(replace, inviteTTL)
	if err != nil {
		return false
	}
	if persist && !m.store.saveInvitation(invite) {
		_ = m.service.Cancel(invite)
		return false
	}
	m.pending = invite
	m.expires = time.After(inviteTTL)
	return true
}

func (m *manager) command(cmd string) string {
	switch cmd {
	case "STATUS":
		return fmt.Sprintf("STATUS hosts=%d online=%t", len(m.registry.Hosts()), m.registry.Online())
	case "INVITE", "ROTATE":
		if m.issue(cmd == "ROTATE") {
			return cmd + " OK"
		}
	case "REVOKE":
		m.cancel()
		hosts := m.registry.Hosts()
		if len(hosts) == 0 || m.registry.Revoke(hosts[0]) == nil {
			return "REVOKE OK"
		}
	}
	return "REJECTED"
}
