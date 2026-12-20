package phoneprivacy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnknownWindowsUSBTransportUsesUSBSelector(t *testing.T) {
	m, f, _ := fixture(t)
	f.devpath = "unknown"
	f.usbSelector = "USBONE"
	devices, err := m.Devices(context.Background())
	if err != nil || len(devices) != 1 || devices[0].Serial != "USBONE" {
		t.Fatalf("USB selector not used: %+v %v", devices, err)
	}
	f.usbSelector = "NOTLISTED"
	if _, err = m.Devices(context.Background()); err == nil {
		t.Fatal("mismatched USB serial accepted")
	}
	f.usbSelector = ""
	if _, err = m.Devices(context.Background()); err == nil {
		t.Fatal("unverifiable multiple USB devices accepted")
	}
}

func modelPerUserInstallTime(f *fakeADB) {
	f.packageDump = func(dump string) string {
		stamp := "2026-01-01 00:00:00"
		if !f.installed {
			stamp = "1970-01-01 08:00:00"
		} else if f.mutations > 0 {
			stamp = "2026-02-01 12:00:00"
		}
		return strings.Replace(dump, "firstInstallTime=2026-01-01 00:00:00", "firstInstallTime="+stamp, 1)
	}
}

func TestFactoryAppRestoreAfterPerUserInstallTimeReset(t *testing.T) {
	for _, mode := range []string{"normal", "unconfirmed-uninstall", "unconfirmed-reinstall"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			m, f, s := fixture(t)
			modelPerUserInstallTime(f)
			plan, err := m.Plan(ctx, s, f.packageName(), Uninstall)
			if err != nil {
				t.Fatal(err)
			}
			f.failMutation = mode == "unconfirmed-uninstall"
			original, err := m.Apply(ctx, plan)
			if f.installed || (err != nil) != f.failMutation {
				t.Fatalf("uninstall status %s: %v", original.Status, err)
			}
			s, err = m.Scan(ctx, s.Serial)
			if err != nil {
				t.Fatal(err)
			}
			pkg, ok := findPackage(s, f.packageName())
			if !ok || !pkg.CanRestore || pkg.Installed || pkg.FirstInstallTime != "1970-01-01 08:00:00" {
				t.Fatalf("factory app missing from recovery after timestamp reset: %+v", pkg)
			}
			f.failMutation = mode == "unconfirmed-reinstall"
			restored, err := m.Restore(ctx, original)
			if f.failMutation {
				if err == nil || restored.Status != "uncertain" || !f.installed {
					t.Fatalf("reinstall interruption not exercised: %+v, %v", restored, err)
				}
				f.failMutation = false
				restored, err = m.Restore(ctx, restored)
			}
			if err != nil || restored.Status != "succeeded" || restored.Restores != original.ID || restored.After == nil || !restored.After.Installed || restored.After.FirstInstallTime != "2026-02-01 12:00:00" || f.mutations != 2 {
				t.Fatalf("recovery did not complete exactly once: %+v, %v", restored, err)
			}
		})
	}
}

func TestFactoryAppRestoreKeepsIdentityAndSameStateGuards(t *testing.T) {
	ctx := context.Background()
	m, f, s := fixture(t)
	modelPerUserInstallTime(f)
	plan, err := m.Plan(ctx, s, f.packageName(), Uninstall)
	if err != nil {
		t.Fatal(err)
	}
	original, err := m.Apply(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	s, err = m.Scan(ctx, s.Serial)
	if err != nil {
		t.Fatal(err)
	}
	plan, err = m.Plan(ctx, s, f.packageName(), RestoreAction)
	if err != nil {
		t.Fatal(err)
	}
	priorDump := f.packageDump
	f.packageDump = func(dump string) string {
		return strings.Replace(priorDump(dump), "firstInstallTime=1970-01-01 08:00:00", "firstInstallTime=2026-03-01 00:00:00", 1)
	}
	if _, err = m.Apply(ctx, plan); err == nil || f.installed || f.mutations != 1 {
		t.Fatal("same-state install time changed after confirmation, but a restore was allowed")
	}
	f.packageDump = priorDump
	f.apk = testAPK(t, map[string]string{"classes.dex": "different APK and signer"})
	if _, err = m.Restore(ctx, original); err == nil || f.installed || f.mutations != 1 {
		t.Fatal("factory APK identity changed but installation was allowed")
	}
}

func disableRecord(t *testing.T, m *Manager, f *fakeADB) Record {
	t.Helper()
	s, err := m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := m.Plan(context.Background(), s, f.packageName(), Disable)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.Apply(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRestoreIntentAndUncertainRestoreCanResume(t *testing.T) {
	for _, stage := range []string{"intent-only", "command-not-started", "command-did-complete"} {
		t.Run(stage, func(t *testing.T) {
			m, f, _ := fixture(t)
			original := disableRecord(t, m, f)
			var attempt Record
			if stage == "intent-only" {
				id, err := nonce()
				if err != nil {
					t.Fatal(err)
				}
				attempt = Record{ID: id, Serial: original.Serial, Fingerprint: original.Fingerprint, Package: original.Package, User: original.User, Time: time.Now().UTC().Format(time.RFC3339Nano), Status: "pending", Action: RestoreAction, Before: *original.After, Identity: original.Identity, Restores: original.ID}
				if err = m.writeRecord(attempt, ".intent.json"); err != nil {
					t.Fatal(err)
				}
			} else {
				if stage == "command-not-started" {
					f.failBefore = "pm default-state"
				} else {
					f.failMutation = true
				}
				var err error
				attempt, err = m.Restore(context.Background(), original)
				if err == nil || attempt.Status != "uncertain" {
					t.Fatalf("expected uncertain restore %+v %v", attempt, err)
				}
			}
			f.failBefore = ""
			f.failMutation = false
			before := f.mutations
			r, err := m.Restore(context.Background(), attempt)
			if err != nil {
				t.Fatal(err)
			}
			if f.enabled != 0 || r.Status != "succeeded" {
				t.Fatalf("restore not completed %+v", r)
			}
			if stage == "command-did-complete" && f.mutations != before {
				t.Fatal("already completed restore repeated a mutation")
			}
		})
	}
}

func TestUninstallRestoreCheckpointCanResumeAndRechecksUser(t *testing.T) {
	for _, stage := range []string{"enable-fails", "user-switch", "policy-switch"} {
		t.Run(stage, func(t *testing.T) {
			m, f, _ := fixture(t)
			modelPerUserInstallTime(f)
			f.enabled = 1
			s, err := m.Scan(context.Background(), "USBONE")
			if err != nil {
				t.Fatal(err)
			}
			p, err := m.Plan(context.Background(), s, f.packageName(), Uninstall)
			if err != nil {
				t.Fatal(err)
			}
			original, err := m.Apply(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			zero := 0
			f.installEnabled = &zero
			s, err = m.Scan(context.Background(), "USBONE")
			if err != nil {
				t.Fatal(err)
			}
			p, err = m.Plan(context.Background(), s, f.packageName(), RestoreAction)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "enable-fails" {
				f.failBefore = "pm enable"
			} else {
				trigger := f.pulls + 2
				f.pullHook = func(n int) {
					if n == trigger {
						if stage == "user-switch" {
							f.user = 10
						} else {
							f.roleError = "new policy cannot be verified"
						}
					}
				}
			}
			before := f.mutations
			attempt, err := m.Apply(context.Background(), p)
			if err == nil || attempt.Status != "uncertain" {
				t.Fatalf("expected interrupted restore %+v %v", attempt, err)
			}
			if f.mutations != before+1 || !f.installed || f.enabled != 0 {
				t.Fatal("second mutation escaped safety guard")
			}
			f.user = 0
			f.roleError = ""
			f.pullHook = nil
			f.failBefore = ""
			r, err := m.Restore(context.Background(), attempt)
			if err != nil {
				t.Fatal("partial restore cannot resume", err)
			}
			if f.enabled != original.Before.EnabledState || r.Status != "succeeded" {
				t.Fatalf("wrong resumed state %+v", r)
			}
		})
	}
}

func TestRestorePlanRejectsABAHistory(t *testing.T) {
	m, f, _ := fixture(t)
	first := disableRecord(t, m, f)
	s, err := m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	stale, err := m.Plan(context.Background(), s, f.packageName(), RestoreAction)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Restore(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	_ = disableRecord(t, m, f)
	before := f.mutations
	if _, err = m.Apply(context.Background(), stale); err == nil {
		t.Fatal("stale restore plan accepted after new disable")
	}
	if f.mutations != before {
		t.Fatal("stale plan mutated phone")
	}
}

func TestAtomicRecordFailureLeavesNoPartialPublishedRecord(t *testing.T) {
	m, f, s := fixture(t)
	p, err := m.Plan(context.Background(), s, f.packageName(), Disable)
	if err != nil {
		t.Fatal(err)
	}
	m.publishRecord = func(string, string) error { return errors.New("synthetic publish failure") }
	if _, err = m.Apply(context.Background(), p); err == nil {
		t.Fatal("record failure ignored")
	}
	if f.mutations != 0 {
		t.Fatal("mutation without durable intent")
	}
	entries, err := os.ReadDir(m.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") || strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatal("partial record published or temporary retained")
		}
	}
	m.publishRecord = os.Link
	r := Record{ID: "synthetic", Time: time.Now().UTC().Format(time.RFC3339Nano), Package: f.packageName()}
	if err = m.writeRecord(r, ".intent.json"); err != nil {
		t.Fatal(err)
	}
	if err = m.writeRecord(r, ".intent.json"); err == nil {
		t.Fatal("existing intent overwritten")
	}
}

func TestAPKCleanupFailureStopsPlan(t *testing.T) {
	m, f, s := fixture(t)
	m.removeFile = func(path string) error {
		if strings.HasSuffix(path, ".apk") {
			return os.ErrPermission
		}
		return os.Remove(path)
	}
	if _, err := m.Plan(context.Background(), s, f.packageName(), Disable); err == nil || !strings.Contains(err.Error(), "清理") {
		t.Fatalf("APK residue ignored: %v", err)
	}
	if f.mutations != 0 {
		t.Fatal("cleanup failure mutated phone")
	}
	entries, err := os.ReadDir(m.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".apk-") {
			found = true
			if _, err := os.Stat(filepath.Join(m.stateDir, entry.Name(), "0.apk")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !found {
		t.Fatal("cleanup failure fixture not exercised")
	}
}

func TestHistoryOrderUsesParsedNanoseconds(t *testing.T) {
	m, _, _ := fixture(t)
	for _, r := range []Record{{ID: "a", Serial: "USBONE", User: 0, Package: "com.example.telemetry", Time: "2026-11-06T00:00:00.1Z", Status: "succeeded"}, {ID: "b", Serial: "USBONE", User: 0, Package: "com.example.telemetry", Time: "2026-11-06T00:00:00.11Z", Status: "succeeded"}} {
		if err := m.writeRecord(r, ".result.json"); err != nil {
			t.Fatal(err)
		}
	}
	records, err := m.Records("USBONE", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[1].ID != "b" {
		t.Fatalf("wrong timestamp order %+v", records)
	}
}

func TestSingleSegmentSystemPackageDoesNotDiscardInventory(t *testing.T) {
	list := "package:vendorframework uid:1000\npackage:com.example.onlyinternet uid:10001\n"
	dump := "Packages:\n  Package [vendorframework] (a):\n    appId=1000\n    codePath=/system/framework/vendor.apk\n    versionCode=1\n    lastUpdateTime=now\n    pkgFlags=[ SYSTEM ]\n    requested permissions:\n      android.permission.INTERNET\n    User 0: installed=true enabled=0\n  Package [com.example.onlyinternet] (b):\n    appId=10001\n    codePath=/data/app/Example\n    versionCode=1\n    lastUpdateTime=now\n    requested permissions:\n      android.permission.INTERNET\n    User 0: installed=true enabled=0\n"
	packages, err := parsePackages(list, dump, 0)
	if err != nil || len(packages) != 2 {
		t.Fatalf("single-segment system package rejected: %+v %v", packages, err)
	}
	for _, bad := range []string{"vendor;id", "vendor framework", "vendor|id", "$(id)", "-s", "vendor/../x"} {
		if packageName.MatchString(bad) {
			t.Fatalf("unsafe identifier accepted: %s", bad)
		}
	}
	if !safeAPKPath("/data/app/~~SyntheticToken/com.example.app-Ab_Cd==/base.apk") {
		t.Fatal("modern randomized APK path rejected")
	}
	for _, bad := range []string{"/data/app/a;id/base.apk", "/data/app/$(id)/base.apk", "/data/app/a/../b/base.apk", "/data/app/a b/base.apk"} {
		if safeAPKPath(bad) {
			t.Fatalf("unsafe APK path accepted: %s", bad)
		}
	}
}

func TestInstallBeforeCheckpointNeedsExplicitReviewRestore(t *testing.T) {
	m, f, _ := fixture(t)
	modelPerUserInstallTime(f)
	f.enabled = 1
	s, err := m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	p, err := m.Plan(context.Background(), s, f.packageName(), Uninstall)
	if err != nil {
		t.Fatal(err)
	}
	original, err := m.Apply(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	id, err := nonce()
	if err != nil {
		t.Fatal(err)
	}
	interrupted := Record{ID: id, Serial: original.Serial, User: original.User, Package: original.Package, Fingerprint: original.Fingerprint, Time: time.Now().UTC().Format(time.RFC3339Nano), Action: RestoreAction, Status: "pending", Before: *original.After, Restores: original.ID, Identity: original.Identity}
	if err = m.writeRecord(interrupted, ".intent.json"); err != nil {
		t.Fatal(err)
	}
	// install-existing completed, but the process ended before observing/persisting
	// its enabled=0 result. This is also indistinguishable from a later manual edit.
	f.installed = true
	f.enabled = 0
	s, err = m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	pkg, ok := findPackage(s, f.packageName())
	if !ok || pkg.CanRestore || !pkg.NeedsRecoveryReview || pkg.RecoveryWarning == "" {
		t.Fatalf("uncertain state not explicitly reviewable %+v", pkg)
	}
	before := f.mutations
	if _, err = m.Plan(context.Background(), s, f.packageName(), RestoreAction); err == nil {
		t.Fatal("ordinary restore overwrites unknown state")
	}
	if f.mutations != before {
		t.Fatal("review detection mutated phone")
	}
	review, err := m.Plan(context.Background(), s, f.packageName(), ReviewRestoreAction)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"enabled=0", "enabled=1", "UID 10042", "可能覆盖之后"} {
		if !strings.Contains(review.Summary, want) {
			t.Fatalf("review omitted %s: %s", want, review.Summary)
		}
	}
	f.enabled = 2
	if _, err = m.Apply(context.Background(), review); err == nil {
		t.Fatal("review consent reused after manual change")
	}
	if f.mutations != before {
		t.Fatal("stale review mutated phone")
	}
	s, err = m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	review, err = m.Plan(context.Background(), s, f.packageName(), ReviewRestoreAction)
	if err != nil {
		t.Fatal(err)
	}
	completed, err := m.Apply(context.Background(), review)
	if err != nil {
		t.Fatal(err)
	}
	if f.enabled != 1 || completed.Status != "succeeded" {
		t.Fatalf("explicit review failed %+v", completed)
	}
	if completed.Restores != original.ID {
		t.Fatal("recovery provenance lost")
	}
}

func TestReviewRestoreOfInterruptedDisableCanReinstallSystemAPK(t *testing.T) {
	m, f, _ := fixture(t)
	original := disableRecord(t, m, f)
	id, err := nonce()
	if err != nil {
		t.Fatal(err)
	}
	before := *original.After
	before.APKPaths = append([]string(nil), original.Before.APKPaths...)
	attempt := Record{ID: id, Serial: original.Serial, User: original.User, Package: original.Package, Fingerprint: original.Fingerprint, Time: time.Now().UTC().Format(time.RFC3339Nano), Action: RestoreAction, Status: "pending", Before: before, Restores: original.ID, Identity: original.Identity}
	if err = m.writeRecord(attempt, ".intent.json"); err != nil {
		t.Fatal(err)
	}
	f.installed = false
	s, err := m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	pkg, ok := findPackage(s, f.packageName())
	if !ok || !pkg.NeedsRecoveryReview {
		t.Fatalf("missing explicit recovery %+v", pkg)
	}
	p, err := m.Plan(context.Background(), s, f.packageName(), ReviewRestoreAction)
	if err != nil {
		t.Fatal(err)
	}
	beforeCount := f.mutations
	r, err := m.Apply(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if !f.installed || f.enabled != 0 || r.Status != "succeeded" || f.mutations != beforeCount+2 {
		t.Fatalf("did not restore both installation and enabled state %+v", r)
	}
}
