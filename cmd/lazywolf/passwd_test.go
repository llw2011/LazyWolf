package main

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazywolf/internal/auth"
	"lazywolf/internal/engine"
	"lazywolf/internal/store"
)

var cheap = auth.Params{Memory: 64, Time: 1, Threads: 1}

func lines(interactive bool, in ...string) readFunc {
	return func(string) ([]byte, bool, error) {
		if len(in) == 0 {
			return nil, interactive, errors.New("no input")
		}
		l := []byte(in[0])
		in = in[1:]
		return l, interactive, nil
	}
}

func TestSetPassword(t *testing.T) {
	const pw = "a long enough passphrase"
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var out bytes.Buffer
	for name, c := range map[string]readFunc{
		"short":    lines(true, "short"),
		"mismatch": lines(true, pw, pw+"x"),
		"blank":    lines(true, strings.Repeat(" ", 20)),
		"eof":      lines(true),
	} {
		if setPassword(st, c, &out, cheap) == 0 || st.HasAdminPassword() {
			t.Fatalf("%s: accepted", name)
		}
	}
	if setPassword(st, lines(true, pw, pw), &out, cheap) != 0 {
		t.Fatalf("set: %s", out.String())
	}
	h := st.AdminPasswordHash()
	if ok, _ := auth.Verify(h, []byte(pw)); !ok {
		t.Fatal("hash does not verify")
	}
	if setPassword(st, lines(false, "piped password 123"), &out, cheap) != 0 || st.AdminPasswordHash() == h {
		t.Fatal("non-interactive replace failed")
	}
	if !strings.Contains(out.String(), "already set") {
		t.Fatal("no replace notice")
	}
	all := out.String()
	for _, f := range []string{store.FileName, store.SecretsFile} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		all += string(b)
	}
	if strings.Contains(all, pw) || strings.Contains(all, "piped password") {
		t.Fatal("password printed or stored in clear")
	}
}

type committedPasswordStore struct{ hash string }

func (s *committedPasswordStore) HasAdminPassword() bool { return false }
func (s *committedPasswordStore) SetAdminPasswordHash(hash string) error {
	s.hash = hash
	return &store.CommittedError{Err: errors.New("private disk detail")}
}

func TestSetPasswordReportsCommittedError(t *testing.T) {
	st := &committedPasswordStore{}
	var out bytes.Buffer
	const password = "a sufficiently long password"
	result, committed, uncertain := setPasswordWithStatus(st, lines(false, password), &out, cheap)
	if result == 0 || !committed || uncertain || !strings.Contains(out.String(), "password was changed") {
		t.Fatalf("wrong committed outcome: %d %v %q", result, committed, out.String())
	}
	if ok, err := auth.Verify(st.hash, []byte(password)); err != nil || !ok {
		t.Fatal("password hash was not committed")
	}
	if strings.Contains(out.String(), password) || strings.Contains(out.String(), "private disk detail") {
		t.Fatal("sensitive failure details appeared in output")
	}
}

type uncertainPasswordStore struct {
	hash string
	err  error
}

func (s *uncertainPasswordStore) HasAdminPassword() bool { return true }
func (s *uncertainPasswordStore) SetAdminPasswordHash(hash string) error {
	s.hash = hash
	if s.err != nil {
		return s.err
	}
	return &store.SecretsWriteUncertainError{Err: errors.New("private disk detail")}
}

func TestSetPasswordReportsUncertainStateReplacement(t *testing.T) {
	st := &uncertainPasswordStore{err: &store.SecretsWriteUncertainError{Err: &store.StateWriteUncertainError{Err: errors.New("private disk detail")}}}
	var out bytes.Buffer
	result, committed, uncertain := setPasswordWithStatus(st, lines(false, "a sufficiently long password"), &out, cheap)
	if result == 0 || committed || !uncertain || !strings.Contains(out.String(), "back up the data directory") || strings.Contains(out.String(), "private disk detail") {
		t.Fatalf("wrong uncertain state outcome: %d %v %v %q", result, committed, uncertain, out.String())
	}
}

func TestSetPasswordReportsUncertainSecretWrite(t *testing.T) {
	st := &uncertainPasswordStore{}
	var out bytes.Buffer
	const password = "a sufficiently long password"
	result, committed, uncertain := setPasswordWithStatus(st, lines(false, password), &out, cheap)
	if result == 0 || committed || !uncertain || !strings.Contains(out.String(), "password may have changed on disk") {
		t.Fatalf("wrong uncertain outcome: %d %v %v %q", result, committed, uncertain, out.String())
	}
	if strings.Contains(out.String(), password) || strings.Contains(out.String(), "private disk detail") {
		t.Fatal("sensitive failure details appeared in output")
	}
}

func TestReadLine(t *testing.T) {
	r := strings.NewReader("first\r\nsecond\nlast")
	for _, want := range []string{"first", "second", "last"} {
		got, err := readLine(r)
		if err != nil || string(got) != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
	if _, err := readLine(r); err == nil {
		t.Fatal("no error at EOF")
	}
	if _, err := readLine(strings.NewReader(strings.Repeat("x", 300) + "\n")); err == nil {
		t.Fatal("overlong line accepted")
	}
}

func TestDoctorConsole(t *testing.T) {
	var b bytes.Buffer
	ok := doctorConsole(&b, "127.0.0.1:7660", false, false, store.Report{}, "")
	if !ok || !strings.Contains(b.String(), "console: http://127.0.0.1:7660 (loopback only)") || !strings.Contains(b.String(), "admin password: NOT set") {
		t.Fatalf("%v %q", ok, b.String())
	}
	b.Reset()
	ok = doctorConsole(&b, "0.0.0.0:7660", false, false, store.Report{SecretsPresent: true, AdminPasswordSet: true}, "")
	if ok || !strings.Contains(b.String(), "[fail] console") || !strings.Contains(b.String(), "admin password: set") {
		t.Fatalf("%v %q", ok, b.String())
	}
	b.Reset()
	ok = doctorConsole(&b, "0.0.0.0:7660", true, false, store.Report{}, "")
	if !ok || !strings.Contains(b.String(), "console: https://0.0.0.0:7660") || !strings.Contains(b.String(), "TLS certificate: absent") || strings.Contains(b.String(), "[warn] console") {
		t.Fatalf("LAN over HTTPS: %v %q", ok, b.String())
	}
	b.Reset()
	ok = doctorConsole(&b, "0.0.0.0:7660", true, true, store.Report{SecretsPresent: true, SecretsErr: errors.New("x")}, "")
	if !ok || !strings.Contains(b.String(), "[warn] console: http://0.0.0.0:7660 (LAN over plain HTTP") || !strings.Contains(b.String(), "DEVELOPMENT ONLY") || !strings.Contains(b.String(), "admin password: unknown") {
		t.Fatalf("%v %q", ok, b.String())
	}
}

func TestToConsoleStatus(t *testing.T) {
	hs := time.Unix(1_800_000_000, 0)
	s := toConsoleStatus(engine.Status{ListenPort: 51888, Flows: 2, Peers: []engine.PeerStatus{
		{DeviceID: "a", TunnelIP: netip.MustParseAddr("10.66.66.2"), LastHandshake: hs, Flows: 2, Endpoint: netip.MustParseAddrPort("192.168.210.190:40000")},
		{DeviceID: "b", TunnelIP: netip.MustParseAddr("10.66.66.3")},
	}})
	if s.DNSUpstream != "" || len(s.Peers) != 2 || s.Peers[0].LastHandshake == nil || !s.Peers[0].LastHandshake.Equal(hs) || s.Peers[1].LastHandshake != nil || s.Peers[0].TunnelIP != "10.66.66.2" {
		t.Fatalf("%+v", s)
	}
	if s.Peers[0].Endpoint != "192.168.210.190:40000" || s.Peers[1].Endpoint != "" {
		t.Fatalf("endpoints %+v", s.Peers)
	}
	if got := splitList(" a, ,b,"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("splitList %q", got)
	}
}
