package phoneprivacy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Synthetic unsigned APK-like ZIP used only to exercise metadata parsing. Its
// test certificate is generated in memory; it is never installed on a device.
func testAPK(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LazyWolf synthetic parser test"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(2000000000, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	for name, value := range entries {
		w, e := zw.Create(name)
		if e != nil {
			t.Fatal(e)
		}
		_, _ = w.Write([]byte(value))
	}
	if e := zw.Close(); e != nil {
		t.Fatal(e)
	}
	raw := z.Bytes()
	eocd := len(raw) - 22
	central := int(binary.LittleEndian.Uint32(raw[eocd+16 : eocd+20]))
	lp := func(b []byte) []byte {
		out := make([]byte, len(b)+4)
		binary.LittleEndian.PutUint32(out, uint32(len(b)))
		copy(out[4:], b)
		return out
	}
	signed := append(lp(nil), lp(lp(cert))...)
	signed = append(signed, lp(nil)...)
	signer := append(lp(signed), lp(nil)...)
	signer = append(signer, lp(nil)...)
	value := lp(lp(signer))
	pair := make([]byte, 12)
	binary.LittleEndian.PutUint64(pair, uint64(4+len(value)))
	binary.LittleEndian.PutUint32(pair[8:], 0x7109871a)
	pair = append(pair, value...)
	size := uint64(len(pair) + 24)
	block := make([]byte, 8)
	binary.LittleEndian.PutUint64(block, size)
	block = append(block, pair...)
	footer := make([]byte, 8)
	binary.LittleEndian.PutUint64(footer, size)
	block = append(block, footer...)
	block = append(block, []byte("APK Sig Block 42")...)
	out := append([]byte(nil), raw[:central]...)
	out = append(out, block...)
	out = append(out, raw[central:]...)
	newEOCD := len(out) - 22
	binary.LittleEndian.PutUint32(out[newEOCD+16:newEOCD+20], uint32(central+len(block)))
	return out
}

type fakeADB struct {
	name                                                           string
	user                                                           int
	version                                                        string
	uid                                                            int
	enabled                                                        int
	installed, system                                              bool
	deviceList, devpath, roleError                                 string
	shared, critical, missingState, failMutation, changeOnMutation bool
	apk                                                            []byte
	calls                                                          [][]string
	mutations                                                      int
	failBefore                                                     string
	installEnabled                                                 *int
	pulls                                                          int
	pullHook                                                       func(int)
	usbSelector                                                    string
	roleCommandMissing                                             bool
	rolesDump                                                      string
	packageDump                                                    func(string) string
}

func newFake(t *testing.T) *fakeADB {
	return &fakeADB{version: "1", uid: 10042, enabled: 0, installed: true, system: true, deviceList: "List of devices attached\nUSBONE device model:Model_One transport_id:1\nUSBTWO device model:Model_Two transport_id:2\n127.0.0.1:5555 device model:Wireless\nemulator-5554 device\n", devpath: "usb:1-1", apk: testAPK(t, map[string]string{"classes.dex": "https://telemetry.example.com:8443/upload?token=secret\x00https://example.com/login\x00", "classes16.dex": "http://split.example.org/events\x00"})}
}
func (f *fakeADB) packageName() string {
	if f.name != "" {
		return f.name
	}
	if f.critical {
		return "com.android.systemui"
	}
	return "com.example.telemetry"
}

func TestPublicEvidencePreservesSharedUIDProtection(t *testing.T) {
	m, f, _ := fixture(t)
	f.name = "com.mobiletools.systemhelper"
	f.shared = true
	// The other shared-UID package is installed as well, so both rows
	// participate in the scan even though only one holds a public record.
	f.packageDump = func(out string) string {
		return out + "    codePath=/system/app/Shared\n    User 0: installed=true enabled=0\n"
	}
	s, err := m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	p, found := findPackage(s, f.name)
	if !found || len(p.Evidence) < 2 || p.CanDisable || p.CanUninstall || p.ProtectedReason == "" || f.mutations != 0 {
		t.Fatal("public evidence failed to match or affected shared-UID protection")
	}
	other, found := findPackage(s, "com.example.shared")
	if !found || len(other.Evidence) != 0 {
		t.Fatal("package inherited evidence based only on a shared UID")
	}
}
func (f *fakeADB) path() string {
	if f.system {
		return "/system/app/Example"
	}
	return "/data/app/Example"
}
func (f *fakeADB) Run(_ context.Context, args ...string) (string, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	if reflect.DeepEqual(args, []string{"-d", "get-serialno"}) {
		if f.usbSelector == "" {
			return "", errors.New("more than one USB device")
		}
		return f.usbSelector, nil
	}
	if reflect.DeepEqual(args, []string{"devices", "-l"}) {
		return f.deviceList, nil
	}
	if len(args) < 3 || args[0] != "-s" {
		return "", fmt.Errorf("unexpected args %v", args)
	}
	if args[2] == "get-devpath" {
		return f.devpath, nil
	}
	if args[2] == "pull" {
		if len(args) != 5 {
			return "", errors.New("pull args")
		}
		err := os.WriteFile(args[4], f.apk, 0600)
		f.pulls++
		if f.pullHook != nil {
			f.pullHook(f.pulls)
		}
		return "", err
	}
	if args[2] != "shell" {
		return "", fmt.Errorf("unexpected args %v", args)
	}
	a := args[3:]
	cmd := strings.Join(a, " ")
	if f.failBefore != "" && strings.HasPrefix(cmd, f.failBefore) {
		return "", errors.New("synthetic pre-command interruption")
	}
	switch {
	case cmd == "am get-current-user":
		return strconv.Itoa(f.user), nil
	case cmd == "getprop ro.build.fingerprint":
		return "vendor/model/build:user/release-keys", nil
	case strings.HasPrefix(cmd, "pm list packages"):
		out := fmt.Sprintf("package:%s uid:%d\n", f.packageName(), f.user*100000+f.uid)
		if f.shared {
			out += fmt.Sprintf("package:com.example.shared uid:%d\n", f.user*100000+f.uid)
		}
		return out, nil
	case cmd == "dumpsys package":
		flags := "HAS_CODE"
		if f.system {
			flags += " SYSTEM"
		}
		userState := fmt.Sprintf("    User %d: installed=%t hidden=false enabled=%d\n", f.user, f.installed, f.enabled)
		if f.missingState {
			userState = ""
		}
		out := fmt.Sprintf("Packages:\n  Package [%s] (a):\n    appId=%d\n    codePath=%s\n    versionCode=%s minSdk=23\n    versionName=1.0\n    pkgFlags=[ %s ]\n    firstInstallTime=2026-01-01 00:00:00\n    lastUpdateTime=2026-01-01 00:00:00\n    requested permissions:\n      android.permission.INTERNET\n      android.permission.READ_CONTACTS\n%s", f.packageName(), f.uid, f.path(), f.version, flags, userState)
		if f.shared {
			out += "  Package [com.example.shared] (b):\n    appId=" + strconv.Itoa(f.uid) + "\n"
		}
		if f.packageDump != nil {
			out = f.packageDump(out)
		}
		return out, nil
	case strings.HasPrefix(cmd, "cmd package resolve-activity"):
		return "com.example.launcher/.Home", nil
	case strings.HasPrefix(cmd, "settings "):
		return "com.example.keyboard/.Input", nil
	case cmd == "dumpsys device_policy":
		if f.roleError != "" {
			return "", errors.New(f.roleError)
		}
		return "Current Device Policy Manager state:\n", nil
	case strings.HasPrefix(cmd, "cmd role get-role-holders"):
		if f.roleCommandMissing {
			return "", errors.New("Unknown command")
		}
		return "", nil
	case cmd == "dumpsys role":
		return f.rolesDump, nil
	case cmd == "cmd package help":
		return "install-existing [--user USER_ID] PACKAGE", nil
	case cmd == "cmd package install-existing --user "+strconv.Itoa(f.user):
		return "Error: package name not specified", adbExitStatus(1)
	case strings.HasPrefix(cmd, "pm path "):
		return "package:" + f.path() + "/base.apk\n", nil
	case strings.HasPrefix(cmd, "stat -c %s "):
		return strconv.Itoa(len(f.apk)), nil
	case strings.HasPrefix(cmd, "pm disable-user "):
		f.enabled = 3
	case strings.HasPrefix(cmd, "pm default-state "):
		f.enabled = 0
	case strings.HasPrefix(cmd, "pm enable "):
		f.enabled = 1
	case strings.HasPrefix(cmd, "pm uninstall "):
		f.installed = false
	case strings.HasPrefix(cmd, "cmd package install-existing "):
		f.installed = true
		if f.installEnabled != nil {
			f.enabled = *f.installEnabled
		}
	default:
		return "", fmt.Errorf("unhandled command %q", cmd)
	}
	f.mutations++
	if f.changeOnMutation {
		f.version = "2"
	}
	if f.failMutation {
		return "", errors.New("synthetic interrupted mutation")
	}
	return "Success", nil
}
func fixture(t *testing.T) (*Manager, *fakeADB, Snapshot) {
	t.Helper()
	f := newFake(t)
	m, err := newManager(f, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	return m, f, s
}

func TestUSBSelectionAndActualUserUID(t *testing.T) {
	m, f, _ := fixture(t)
	d, err := m.Devices(context.Background())
	if err != nil || len(d) != 2 {
		t.Fatalf("devices=%v err=%v", d, err)
	}
	if _, err = m.Scan(context.Background(), ""); err == nil {
		t.Fatal("empty selection accepted")
	}
	f.user = 10
	s, err := m.Scan(context.Background(), "USBTWO")
	if err != nil {
		t.Fatal(err)
	}
	if s.User != 10 || s.Packages[0].UID != 1010042 {
		t.Fatalf("wrong user/UID: %+v", s)
	}
	f.devpath = "local"
	if _, err = m.Scan(context.Background(), "USBONE"); err == nil {
		t.Fatal("non USB accepted")
	}
}

func TestDisableRestorePreservesOriginalEnabledState(t *testing.T) {
	for _, enabled := range []int{0, 1} {
		t.Run(strconv.Itoa(enabled), func(t *testing.T) {
			m, f, _ := fixture(t)
			f.enabled = enabled
			s, err := m.Scan(context.Background(), "USBONE")
			if err != nil {
				t.Fatal(err)
			}
			plan, err := m.Plan(context.Background(), s, f.packageName(), Disable)
			if err != nil {
				t.Fatal(err)
			}
			if f.mutations != 0 {
				t.Fatal("planning mutated phone")
			}
			r, err := m.Apply(context.Background(), plan)
			if err != nil {
				t.Fatal(err)
			}
			if f.enabled != 3 || r.Status != "succeeded" {
				t.Fatalf("disable result %+v", r)
			}
			r, err = m.Restore(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			if f.enabled != enabled || r.Status != "succeeded" {
				t.Fatalf("restore enabled=%d %+v", f.enabled, r)
			}
			if _, err := m.Apply(context.Background(), plan); err == nil {
				t.Fatal("consumed plan replayed")
			}
		})
	}
}

func TestUninstallIsCurrentUserAndHasSystemRecovery(t *testing.T) {
	m, f, _ := fixture(t)
	f.user = 10
	s, err := m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	p, err := m.Plan(context.Background(), s, f.packageName(), Uninstall)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.Apply(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if f.installed {
		t.Fatal("still installed")
	}
	if _, err = m.Restore(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if !f.installed {
		t.Fatal("not restored")
	}
	want := []string{"-s", "USBONE", "shell", "pm", "uninstall", "-k", "--user", "10", f.packageName()}
	found := false
	for _, call := range f.calls {
		if reflect.DeepEqual(call, want) {
			found = true
		}
	}
	if !found {
		t.Fatal("not current-user keep-data uninstall")
	}
	f.system = false
	s, err = m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Plan(context.Background(), s, f.packageName(), Uninstall); err == nil {
		t.Fatal("unbacked user APK uninstall allowed")
	}
}

func TestMutationGuards(t *testing.T) {
	for _, scenario := range []string{"shared", "system-uid", "critical", "unknown-policy", "missing-state", "new-user", "new-version", "new-apk", "tampered-plan", "invalid-name"} {
		t.Run(scenario, func(t *testing.T) {
			m, f, s := fixture(t)
			if scenario == "invalid-name" {
				if _, err := m.Plan(context.Background(), s, "com.example;id", Disable); err == nil {
					t.Fatal("injection accepted")
				}
				return
			}
			switch scenario {
			case "shared":
				f.shared = true
			case "system-uid":
				f.uid = 1000
			case "critical":
				f.critical = true
			case "unknown-policy":
				f.roleError = "denied"
			case "missing-state":
				f.missingState = true
			}
			if scenario == "shared" || scenario == "system-uid" || scenario == "critical" || scenario == "unknown-policy" || scenario == "missing-state" {
				s2, err := m.Scan(context.Background(), "USBONE")
				if err != nil {
					t.Fatal(err)
				}
				if _, err = m.Plan(context.Background(), s2, f.packageName(), Disable); err == nil {
					t.Fatal("unsafe plan allowed")
				}
				return
			}
			p, err := m.Plan(context.Background(), s, f.packageName(), Disable)
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "new-user":
				f.user = 10
			case "new-version":
				f.version = "2"
			case "new-apk":
				f.apk = testAPK(t, map[string]string{"classes.dex": "changed"})
			case "tampered-plan":
				p.Package = "com.example.other"
			}
			if _, err = m.Apply(context.Background(), p); err == nil {
				t.Fatal("changed target allowed")
			}
			if f.mutations != 0 {
				t.Fatal("mutation escaped guard")
			}
		})
	}
}

func TestUncertainMutationRecoveryAndConflict(t *testing.T) {
	m, f, s := fixture(t)
	p, err := m.Plan(context.Background(), s, f.packageName(), Disable)
	if err != nil {
		t.Fatal(err)
	}
	f.failMutation = true
	r, err := m.Apply(context.Background(), p)
	if err == nil || r.Status != "uncertain" || f.enabled != 3 {
		t.Fatalf("uncertain result: %+v %v", r, err)
	}
	f.failMutation = false
	if _, err = m.Restore(context.Background(), r); err != nil {
		t.Fatal("could not recover verified uncertain disable", err)
	}
	s, err = m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	p, err = m.Plan(context.Background(), s, f.packageName(), Disable)
	if err != nil {
		t.Fatal(err)
	}
	r, err = m.Apply(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	f.enabled = 1
	before := f.mutations
	if _, err = m.Restore(context.Background(), r); err == nil {
		t.Fatal("overwrote subsequent user choice")
	}
	if f.mutations != before {
		t.Fatal("conflicting restore mutated")
	}
}

func TestAPKMetadataAndStaticAudit(t *testing.T) {
	m, f, s := fixture(t)
	a, err := m.Audit(context.Background(), s, f.packageName())
	if err != nil {
		t.Fatal(err)
	}
	if len(a.SignerSHA256) != 1 || len(a.Endpoints) != 3 || a.Partial {
		t.Fatalf("audit %+v", a)
	}
	for _, e := range a.Endpoints {
		if strings.Contains(e, "secret") || strings.Contains(e, "upload") || strings.Contains(e, "token") {
			t.Fatal("endpoint leaked path/query")
		}
	}
	if f.mutations != 0 {
		t.Fatal("audit modified phone")
	}
	entries, err := os.ReadDir(m.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".apk-") {
			t.Fatal("APK cache left behind")
		}
	}
	file := filepath.Join(t.TempDir(), "bad.apk")
	if err = os.WriteFile(file, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = apkSigners(file); err == nil {
		t.Fatal("invalid signature accepted")
	}
	urls, partial := dexEndpoints([]byte("https://alice:secret@example.com/a?token=x\x00https://two.example/a\x00"), 1)
	if !partial || len(urls) != 1 || urls[0] != "https://example.com" {
		t.Fatalf("urls=%v partial=%v", urls, partial)
	}
}

func TestBoundedOutputAndNoBlanketPermissionFilter(t *testing.T) {
	var out limitedOutput
	if _, err := out.Write(make([]byte, outputLimit+1)); err != nil {
		t.Fatal(err)
	}
	if !out.exceeded || out.data.Len() != outputLimit {
		t.Fatal("output bound failed")
	}
	list := "package:com.example.onlyinternet uid:10001\n"
	dump := "Packages:\n  Package [com.example.onlyinternet] (x):\n    appId=10001\n    codePath=/data/app/Example\n    versionCode=1\n    lastUpdateTime=now\n    requested permissions:\n      android.permission.INTERNET\n    User 0: installed=true enabled=0\n"
	p, err := parsePackages(list, dump, 0)
	if err != nil || len(p) != 1 || !p[0].Network || !p[0].IdentityComplete {
		t.Fatalf("internet-only package lost: %+v %v", p, err)
	}
}
