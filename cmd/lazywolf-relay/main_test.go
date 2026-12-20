package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/paths"
	"lazywolf/internal/relaypair"
)

func privateTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := paths.Restrict(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSettingsRejectUnsafeNamesAndEchoNothing(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../a", "a/b", "a\\b", "alt:stream", "invite.txt.",
		"hosts-v1.json", "RELAY.KEY", "relay.lock", "console-tls.crt", "console-tls.key.dpapi"} {
		if validName(name) {
			t.Errorf("unexpectedly allowed %q", name)
		}
	}
	if !validName("new-invite.txt") {
		t.Fatal("safe basename rejected")
	}
	var out bytes.Buffer
	err := run(t.Context(), []string{"-bad-sensitive-value"}, nil, &out)
	if err == nil || strings.Contains(err.Error(), "sensitive") || out.Len() != 0 {
		t.Fatal("unsafe flag handling")
	}
}

func TestStoreLocksAndRejectsCorruptedIdentity(t *testing.T) {
	dir := privateTestDir(t)
	store, err := openStore(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	if _, err := store.certificate("relay.example:39743"); err != nil {
		t.Fatal(err)
	}
	if another, err := openStore(dir, ""); err == nil {
		another.close()
		t.Fatal("two owners")
	}
	store.close()
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !identityFile(f.Name()) || !strings.Contains(f.Name(), "key") {
			continue
		}
		path := filepath.Join(dir, f.Name())
		extra := filepath.Join(t.TempDir(), "external")
		if err := os.Link(path, extra); err == nil {
			if s, err := openStore(dir, ""); err == nil {
				s.close()
				t.Fatal("accepted hard-linked identity")
			}
			if err := os.Remove(extra); err != nil {
				t.Fatal(err)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			t.Fatal("missing identity")
		}
		data[len(data)/2] ^= 1
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		s, err := openStore(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		if _, err := s.certificate("relay.example:39743"); err == nil {
			t.Fatal("accepted corrupt identity")
		}
		if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, data) {
			t.Fatal("overwrote corrupt identity")
		}
		return
	}
	t.Fatal("missing relay key")
}

type output chan string

func (o output) Write(data []byte) (int, error) {
	o <- string(data)
	return len(data), nil
}

func loopback(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestInvitationIsFirstLaunchOnly(t *testing.T) {
	dir := privateTestDir(t)
	c, p := loopback(t), loopback(t)
	control, public := c.Addr().String(), p.Addr().String()
	c.Close()
	args := []string{"-data", dir, "-control-listen", control, "-public-listen", public,
		"-control-address", control, "-public-address", public, "-invite-out", "first.txt", "-interactive"}
	var out bytes.Buffer
	if err := run(t.Context(), args, strings.NewReader("STOP\n"), &out); err == nil || out.Len() != 0 {
		t.Fatal("reported readiness on occupied device port")
	}
	p.Close()
	for launch := 0; launch < 2; launch++ {
		commands, writer := io.Pipe()
		ready := make(output, 2)
		done := make(chan error, 1)
		go func() { done <- run(t.Context(), args, commands, ready) }()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("relay startup failed: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("startup timed out")
		}
		_, err := os.Lstat(filepath.Join(dir, "first.txt"))
		writer.Close()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		commands.Close()
		if (launch == 0 && err != nil) || (launch == 1 && !os.IsNotExist(err)) {
			t.Fatal("incorrect first-launch invitation lifetime")
		}
	}
}

func TestRelayManageAndRestart(t *testing.T) {
	dir := privateTestDir(t)
	c, p := loopback(t), loopback(t)
	control, public := c.Addr().String(), p.Addr().String()
	c.Close()
	p.Close()
	args := []string{"-data", dir, "-control-listen", control, "-public-listen", public,
		"-control-address", control, "-public-address", public, "-invite-out", "join.txt"}
	file := filepath.Join(dir, "join.txt")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	readInvite := func() relaypair.Invitation {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal("missing invitation")
		}
		defer clear(data)
		i, err := relaypair.Parse(string(data), control)
		if err != nil {
			t.Fatal("invalid invitation")
		}
		return i
	}
	first, err := relaypair.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	next, err := relaypair.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	in, commands := io.Pipe()
	defer in.Close()
	defer commands.Close()
	out := make(output, 16)
	done := make(chan error, 1)
	go func() { done <- run(ctx, append(args, "-interactive"), in, out) }()
	step := func(cmd, want string) {
		t.Helper()
		if cmd != "" {
			if _, err := io.WriteString(commands, cmd+"\n"); err != nil {
				t.Fatal("stdin closed")
			}
		}
		select {
		case v := <-out:
			if v != want+"\n" {
				t.Fatal("unexpected command response")
			}
		case err := <-done:
			t.Fatalf("relay stopped unexpectedly: %v", err)
		case <-ctx.Done():
			t.Fatal("relay timed out")
		}
	}
	step("", "READY")
	i := readInvite()
	if i.Pair(ctx, first) != nil || i.Pair(ctx, next) == nil {
		t.Fatal("single-use pairing failed")
	}
	step("STATUS", "STATUS hosts=1 online=false")
	step("INVITE", "REJECTED")
	step("ROTATE", "ROTATE OK")
	replacement := readInvite()
	if i.Target().Check(ctx, first) != nil || replacement.Pair(ctx, next) != nil || i.Target().Check(ctx, first) == nil {
		t.Fatal("rotation was not atomic")
	}
	commands.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatal("left invitation behind")
	}

	daemon, stop := context.WithCancel(ctx)
	defer stop()
	go func() { done <- run(daemon, args, strings.NewReader("REVOKE\n"), out) }()
	step("", "READY")
	if _, err := os.Lstat(file); !os.IsNotExist(err) || i.Target().Check(ctx, next) != nil {
		t.Fatal("daemon changed the existing pairing")
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	go func() {
		done <- run(ctx, append(args, "-interactive"), strings.NewReader("REVOKE\nSTATUS\nSTOP\n"), out)
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 || <-out != "READY\n" || <-out != "REVOKE OK\n" || <-out != "STATUS hosts=0 online=false\n" {
		t.Fatal("failed to revoke")
	}
}
