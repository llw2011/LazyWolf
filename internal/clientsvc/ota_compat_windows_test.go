//go:build windows

package clientsvc

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"lazywolf/internal/client"
	"lazywolf/internal/version"
)

// The elevated helper is still the installed 0.1.35 executable when the
// candidate publishes its first connected state. Freeze its wire format
// independently of connection and the current readStatus.
type otaState035 struct {
	PID         int
	Version     string
	Since       time.Time
	Phase       string
	Forwards    int
	AppsVersion int
	Launch      *[]client.LaunchService
}

func readOTAState035(t *testing.T, dir string) otaState035 {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "connection.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c otaState035
	if len(data) > 64<<10 || json.Unmarshal(data, &c) != nil || c.PID <= 0 ||
		c.Since.IsZero() || c.Phase == "" || c.Forwards < 0 || c.Forwards > 64 {
		t.Fatalf("0.1.35 rejected the service snapshot (%d bytes)", len(data))
	}
	if c.Launch == nil {
		return c
	}
	if c.Phase != "connected" || len(*c.Launch) == 0 || len(*c.Launch) > c.Forwards {
		t.Fatalf("0.1.35 rejected %d launch rows with %d listeners", len(*c.Launch), c.Forwards)
	}
	// The fixtures check exact IDs, names and addresses below. Even with
	// spare listeners, the old decoder rejects every non-loopback row.
	for _, row := range *c.Launch {
		addr, err := netip.ParseAddrPort(row.LocalAddress)
		if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") ||
			addr.Port() == 0 || addr.String() != row.LocalAddress {
			t.Fatal("0.1.35 rejected a launch address")
		}
		switch row.Kind {
		case "rdp", "ssh", "http", "https", "tcp":
			if row.Protocol != "tcp" {
				t.Fatal("0.1.35 expected TCP")
			}
		case "udp":
			if row.Protocol != "udp" {
				t.Fatal("0.1.35 expected UDP")
			}
		default:
			t.Fatal("0.1.35 rejected an unknown launch kind")
		}
	}
	return c
}

func TestOTA035ServiceStatusCompatibility(t *testing.T) {
	window := func(i int) client.LaunchService {
		return client.LaunchService{ID: fmt.Sprintf("%032x", i), Name: strings.Repeat("&", 64), Kind: "browser", Protocol: "window"}
	}
	check := func(t *testing.T, dir string, s client.LiveStatus, phase string, legacy ...client.LaunchService) {
		t.Helper()
		old := readOTAState035(t, dir)
		// These are the status-file inputs to desktopView and healthy for
		// a previously connected profile with the same SCM activation.
		if old.PID != os.Getpid() || !currentProcessAt(uint32(old.PID), old.Since) ||
			old.Version != version.Version || old.Phase != phase || old.AppsVersion != 1 || old.Forwards != len(s.Forwards) {
			t.Fatal("0.1.35 could not identify the active service and its connection state")
		}
		if (old.Launch == nil) != (len(legacy) == 0) || old.Launch != nil && !slices.Equal(*old.Launch, legacy) {
			t.Fatal("0.1.35 should see exactly the ordinary launch rows")
		}
		now, ok := readStatus(dir)
		if !ok || now.PID != old.PID || !now.Since.Equal(old.Since) || now.Version != old.Version ||
			now.Phase != phase || now.Forwards != old.Forwards {
			t.Fatal("current and 0.1.35 readers disagree on the service activation")
		}
		if (now.Launch == nil) != (len(s.Launch) == 0) || now.Launch != nil && !slices.EqualFunc(*now.Launch, s.Launch,
			func(row launchRow, want client.LaunchService) bool { return client.LaunchService(row) == want }) {
			t.Fatal("current reader lost, reordered or retained a revoked launch row")
		}
	}

	for _, n := range []int{1, 256} {
		t.Run(fmt.Sprintf("windows-only-%d", n), func(t *testing.T) {
			dir := t.TempDir()
			s := client.LiveStatus{Connected: true, LastHandshake: time.Now()}
			for i := range n {
				s.Launch = append(s.Launch, window(i+1))
			}
			newJournal(dir).observe(s)
			check(t, dir, s, "connected")
		})
	}
	t.Run("mixed-revoke-reconnect", func(t *testing.T) {
		dir := t.TempDir()
		j := newJournal(dir)
		s := sampleDesktopStatus()
		rdp := s.Launch[0]
		udp := client.LaunchService{ID: strings.Repeat("b", 32), Name: "DNS", Kind: "udp", Protocol: "udp", LocalAddress: "127.0.0.1:12346"}
		s.Forwards = append(s.Forwards, client.ForwardStatus{Proto: udp.Protocol, Listen: udp.LocalAddress})
		s.Launch = []client.LaunchService{window(1), rdp, window(2), udp}
		j.observe(s)
		check(t, dir, s, "connected", rdp, udp)

		// Revocation while connected must be visible without a phase change.
		s.Launch = []client.LaunchService{rdp, udp}
		j.observe(s)
		check(t, dir, s, "connected", rdp, udp)
		s.NoNetwork, s.Launch = true, nil
		j.observe(s)
		check(t, dir, s, "offline")
		s.NoNetwork, s.Launch = false, []client.LaunchService{rdp, window(3), udp}
		j.observe(s)
		check(t, dir, s, "connected", rdp, udp)
	})
}

func TestDashboardOTACompatibility(t *testing.T) {
	dir := t.TempDir()
	j := newJournal(dir)
	s := client.LiveStatus{Connected: true, LastHandshake: time.Now()}
	for i := range 256 {
		s.Launch = append(s.Launch, client.LaunchService{ID: fmt.Sprintf("%032x", i+1), Name: strings.Repeat("&", 64), Kind: "dashboard", Protocol: "window"})
	}
	j.observe(s)
	if old := readOTAState035(t, dir); old.Launch != nil || old.Forwards != 0 {
		t.Fatal("dashboards escaped into legacy listener list")
	}
	// The previous OTA helpers parse all rows but understand only browser.
	b, err := os.ReadFile(filepath.Join(dir, appFiles[j.appSlot]))
	var old launchList
	if err != nil || json.Unmarshal(b, &old) != nil || !old.validFor(0) || len(old) != 256 ||
		slices.ContainsFunc(old, func(r launchRow) bool { return r.Kind != "browser" || r.Protocol != "window" }) {
		t.Fatal("prior OTA helper would reject dashboard list")
	}
	c, ok := readStatus(dir)
	if !ok || c.Launch == nil || len(*c.Launch) != 256 || !ownedListeners(1, c.Launch.services()) ||
		slices.ContainsFunc(*c.Launch, func(r launchRow) bool { return r.Kind != "dashboard" || r.LocalAddress != "" }) {
		t.Fatal("desktop did not restore read-only presentation")
	}
}

func TestWindowSnapshotCommitAndRevoke(t *testing.T) {
	dir := t.TempDir()
	j := newJournal(dir)
	s := sampleDesktopStatus()
	s.Launch = append(s.Launch, client.LaunchService{ID: strings.Repeat("b", 32), Name: "书架", Kind: "browser", Protocol: "window"})
	j.observe(s)
	state := filepath.Join(dir, stateName)
	slot := j.appSlot
	if slot == 0 {
		t.Fatal("missing extended launch list")
	}
	// With an exclusive lock even the previous slot number is unknown.
	path, err := windows.UTF16PtrFromString(state)
	if err != nil {
		t.Fatal(err)
	}
	exclusive, err := windows.CreateFile(path, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	blocked := newJournal(dir)
	s.Launch[1].Name = "暂不可写"
	blocked.observe(s)
	_ = windows.CloseHandle(exclusive)
	if c, ok := readStatus(dir); !ok || c.Launch == nil || (*c.Launch)[1].Name != "书架" || blocked.current.Launch != nil {
		t.Fatal("unreadable primary let a restart overwrite the active slot")
	}
	// Simulate a crash while slot one is still referenced. Deny the primary
	// rename during restart but allow staging the new list.
	locked, err := os.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	j = newJournal(dir)
	if j.appSlot != slot || j.current.Launch != nil || j.current.Phase != "" {
		_ = locked.Close()
		t.Fatal("restart must preserve slot reservation only")
	}
	j.publish("connecting", 0)
	s.Launch[1].Name = "书架二"
	j.observe(s)
	_ = locked.Close()
	if j.appSlot == slot {
		if c, ok := readStatus(dir); !ok || c.Launch == nil || (*c.Launch)[1].Name != "书架" {
			t.Fatal("failed replacement changed the committed pair")
		}
		j.observe(s)
	}
	if c, ok := readStatus(dir); !ok || c.Launch == nil || (*c.Launch)[1].Name != "书架二" || j.appSlot == slot {
		t.Fatal("retry did not publish the updated snapshot")
	}
	full, err := json.Marshal(j.current)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, appFiles[j.appSlot]), []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readStatus(dir); ok {
		t.Fatal("corrupted app list accepted")
	}
	// Old updaters read only the listener projection, never this side file.
	readOTAState035(t, dir)
	s.Launch = s.Launch[:1]
	j.observe(s)
	for _, name := range appFiles[1:] {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatal("browser data remained after revocation")
		}
	}
	if c, ok := readStatus(dir); !ok || c.Launch == nil || len(*c.Launch) != 1 {
		t.Fatal("revocation lost the ordinary service")
	}
	// 0.1.36 wrote inline rows. The new reader must still accept them.
	if err := os.WriteFile(state, full, 0600); err != nil {
		t.Fatal(err)
	}
	if c, ok := readStatus(dir); !ok || c.Launch == nil || len(*c.Launch) != 2 || (*c.Launch)[1].Kind != "browser" {
		t.Fatal("0.1.36 inline launch list unreadable")
	}
}
