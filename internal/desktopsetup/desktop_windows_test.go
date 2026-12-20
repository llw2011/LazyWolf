//go:build windows

package desktopsetup

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"lazywolf/internal/ota"
	"lazywolf/internal/winlocal"
)

func TestDesktopVersionAndElevation(t *testing.T) {
	for _, tc := range []struct{ v, service, want string }{
		{"0.1.44", "managed", "older"},
		{"0.1.45", "managed", "both"},
		{"0.1.45", "absent", "installed"},
		{"0.1.46", "managed", "newer"},
		{"0.1.100", "absent", "newer"},
		{"0.1.044", "absent", "review"},
		{"", "managed", "review"},
	} {
		if got := classify(tc.v, "0.1.45", tc.service); got != tc.want {
			t.Errorf("version=%q service=%s got %s", tc.v, tc.service, got)
		}
	}
	calls := 0
	check := func(start func(string) error) (string, error) {
		if start == nil {
			t.Fatal("not a launch request")
		}
		calls++ // never invoke start
		return "installed", nil
	}
	for _, err := range []error{
		openAsUser(1, 4, nil, check),
		openAsUser(0, 0, nil, check),
		openAsUser(0, 4, windows.ERROR_ACCESS_DENIED, check),
	} {
		if !errors.Is(err, ErrElevated) || calls != 0 {
			t.Fatal("elevated or unknown token reached the launch path")
		}
	}
	if err := openAsUser(0, 4, nil, check); err != nil || calls != 1 {
		t.Fatal("standard user didn't reach the verification gate")
	}
}

func TestDesktopReadOnlyPaths(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, desktopName)
	if !noImage(exe) || !idle(exe) {
		t.Fatal("empty directory reported as occupied")
	}
	if _, ok := committed(exe); !ok {
		t.Fatal("fresh install requires no OTA record")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("read-only inspection changed the directory")
	}
	if err := os.WriteFile(exe+".ota.lock", []byte("not a lock"), 0600); err != nil || idle(exe) {
		t.Fatal("unexpected lock accepted")
	}
	if err := os.WriteFile(exe, bytes.Repeat([]byte("untrusted"), 100), 0600); err != nil || noImage(exe) {
		t.Fatal("unregistered executable treated as absent")
	}
	f, err := winlocal.OpenLocked(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// A matching hash supplied by the same user is not proof of identity.
	b := imageBytes(f)
	if identify(f, fmt.Sprintf("%x", sha256.Sum256(b)), ota.Signed{}, func() []byte { return nil }) != "" {
		t.Fatal("registry hash alone authorized a program")
	}
}

func TestDesktopJournal(t *testing.T) {
	s := ota.Signed{Signature: "still needs verification"}
	s.Manifest.SHA256 = strings.Repeat("1", 64)
	b, _ := json.Marshal(struct {
		Current, Previous   ota.Signed
		OldHash, OldVersion string
		Pending             bool
		Running, Connected  bool
		Profile             string
	}{Current: s, OldHash: strings.Repeat("0", 64)})
	if got, ok := journal(b); !ok || got != s {
		t.Fatal("valid journal shape rejected")
	}
	for _, raw := range [][]byte{
		[]byte("{}"),
		bytes.Replace(b, []byte(`"Pending":false`), []byte(`"Pending":true`), 1),
		bytes.Replace(b, []byte(`"Pending":false`), []byte(`"Pending":true,"Pending":false`), 1),
		bytes.Replace(b, []byte(`"Running":false`), []byte(`"Undo":true,"Running":false`), 1),
		bytes.Replace(b, []byte(`"Running":false`), []byte(`"Before":{},"Running":false`), 1),
	} {
		if _, ok := journal(raw); ok {
			t.Fatal("accepted a pending or ambiguous record")
		}
	}
}

// Optional read-only fixture. Never execute an installed image or mutate an
// executable on disk. The build can also run before any release is present.
func TestSignedDesktopFixture(t *testing.T) {
	bundles, err := filepath.Glob(filepath.Join("..", "..", "artifacts", "releases", "desktop", "*", ota.Windows+".lwupdate"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bundles) == 0 {
		t.Skip("no signed desktop release")
	}
	bundle, err := os.Open(bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	s, _, err := ota.Inspect(bundle, ota.Windows)
	if err != nil {
		t.Fatal("invalid fixture")
	}
	path := filepath.Join(filepath.Dir(bundles[0]), "lazywolf-desktop-"+s.Manifest.Version+"-"+ota.Windows+".exe")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if v := identify(f, strings.Repeat("0", 64), s, nil); v != s.Manifest.Version {
		t.Fatal("committed signed OTA didn't supersede the old registry digest")
	}
	image := imageBytes(f)
	if v := identify(f, s.Manifest.SHA256, ota.Signed{}, func() []byte { return image }); v != s.Manifest.Version {
		t.Fatal("identical bundled image not recognized")
	}
	s.Signature += "x"
	if v := identify(f, s.Manifest.SHA256, s, nil); v != "" {
		t.Fatal("forged OTA accepted")
	}
	// Public timestamped and unsigned developer images are not subject to
	// the local single-signer policy.
	info, err := os.ReadFile(filepath.Join(filepath.Dir(path), "build-info.json"))
	var meta struct {
		Publisher struct{ Mode string } `json:"windows_publisher"`
	}
	if err != nil || json.Unmarshal(info, &meta) != nil || meta.Publisher.Mode != "local-self-signed" {
		t.Skip("no local publisher fixture")
	}
	if len(publisher(image)) == 0 {
		t.Fatal("rejected the signed local desktop")
	}
	opt := int(binary.LittleEndian.Uint32(image[60:])) + 24
	check := opt + 64
	table := int(binary.LittleEndian.Uint32(image[opt+144:]))
	image[table-1] ^= 1
	// Recompute the non-cryptographic checksum. The Authenticode digest
	// must independently reject changed content.
	binary.LittleEndian.PutUint32(image[check:], 0)
	var n uint64
	for i := 0; i < len(image); i += 2 {
		n += uint64(binary.LittleEndian.Uint16(image[i:]))
	}
	for n > 65535 {
		n = n>>16 + (n & 65535)
	}
	binary.LittleEndian.PutUint32(image[check:], uint32(n)+uint32(len(image)))
	if publisher(image) != nil {
		t.Fatal("accepted changed bytes with a corrected checksum")
	}
}
