package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazywolf/internal/phoneprivacy"
)

// All fixture data is synthetic. These tests never discover or execute adb.
type fakeBackend struct {
	snapshot                 phoneprivacy.Snapshot
	hash                     string
	initial                  phoneprivacy.Package
	records                  []phoneprivacy.Record
	plans, applies, restores int
	scans, failScan          int
	applyError               error
	wrongPlan                bool
	cancelAfterApply         context.CancelFunc
}

func newFake(t *testing.T) (*fakeBackend, options) {
	t.Helper()
	p := phoneprivacy.Package{Name: fixturePackage, UID: 1010101, Version: "7", VersionName: "fixture", CodePath: "/data/app/example/base", IdentityComplete: true, Installed: true, EnabledState: 1, SharedPackages: []string{fixturePackage}, CanDisable: true, FirstInstallTime: "first", LastUpdateTime: "updated"}
	o := options{serial: "synthetic-usb", user: 10, apkHash: strings.Repeat("A", 64), out: t.TempDir()}
	return &fakeBackend{snapshot: phoneprivacy.Snapshot{Serial: o.serial, User: 10, Fingerprint: "synthetic-fingerprint", ProtectionComplete: true, Packages: []phoneprivacy.Package{p}}, initial: p, hash: o.apkHash}, o
}
func (f *fakeBackend) Scan(ctx context.Context, _ string) (phoneprivacy.Snapshot, error) {
	f.scans++
	if ctx.Err() != nil {
		return phoneprivacy.Snapshot{}, ctx.Err()
	}
	if f.scans == f.failScan {
		return phoneprivacy.Snapshot{}, errors.New("synthetic readback error")
	}
	s := f.snapshot
	s.Packages = append([]phoneprivacy.Package(nil), s.Packages...)
	return s, nil
}
func (f *fakeBackend) Audit(ctx context.Context, _ phoneprivacy.Snapshot, p string) (phoneprivacy.Audit, error) {
	if ctx.Err() != nil {
		return phoneprivacy.Audit{}, ctx.Err()
	}
	return phoneprivacy.Audit{Package: p, APKHashes: map[string]string{"/data/app/example/base.apk": f.hash}, SignerSHA256: []string{strings.Repeat("B", 64)}}, nil
}
func (f *fakeBackend) Plan(_ context.Context, s phoneprivacy.Snapshot, p string, a phoneprivacy.Action) (phoneprivacy.Plan, error) {
	f.plans++
	if f.wrongPlan {
		p = "com.example.not-the-fixture"
	}
	return phoneprivacy.Plan{ID: "plan-1", Serial: s.Serial, User: s.User, Package: p, Action: a}, nil
}
func (f *fakeBackend) Apply(_ context.Context, p phoneprivacy.Plan) (phoneprivacy.Record, error) {
	f.applies++
	r := phoneprivacy.Record{ID: "record-1", Serial: p.Serial, User: p.User, Package: p.Package, Action: p.Action, Before: f.initial}
	f.snapshot.Packages[0].EnabledState = 3
	f.records = append(f.records, r)
	if f.cancelAfterApply != nil {
		f.cancelAfterApply()
	}
	return r, f.applyError
}
func (f *fakeBackend) Restore(ctx context.Context, _ phoneprivacy.Record) (phoneprivacy.Record, error) {
	if err := ctx.Err(); err != nil {
		return phoneprivacy.Record{}, err
	}
	f.restores++
	f.snapshot.Packages[0] = f.initial
	return phoneprivacy.Record{ID: "restore-1"}, nil
}
func (f *fakeBackend) Records(string, int) ([]phoneprivacy.Record, error) { return f.records, nil }

func TestAcceptanceOnlyApprovedFixture(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fakeBackend, *options)
	}{
		{"wrong APK", func(f *fakeBackend, _ *options) { f.hash = strings.Repeat("C", 64) }},
		{"wrong user", func(f *fakeBackend, _ *options) { f.snapshot.User = 0 }},
		{"wrong serial", func(f *fakeBackend, _ *options) { f.snapshot.Serial = "another-synthetic-usb" }},
		{"system", func(f *fakeBackend, _ *options) { f.snapshot.Packages[0].System = true }},
		{"shared", func(f *fakeBackend, _ *options) {
			f.snapshot.Packages[0].SharedPackages = []string{fixturePackage, "other"}
		}},
		{"mismatched shared identity", func(f *fakeBackend, _ *options) { f.snapshot.Packages[0].SharedPackages = []string{"other"} }},
		{"missing protection", func(f *fakeBackend, _ *options) { f.snapshot.ProtectionComplete = false }},
		{"another package", func(f *fakeBackend, _ *options) { f.snapshot.Packages[0].Name = "com.example.real-app" }},
		{"disabled baseline", func(f *fakeBackend, _ *options) { f.snapshot.Packages[0].EnabledState = 3 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, o := newFake(t)
			tc.change(f, &o)
			if _, err := acceptanceRun(context.Background(), f, o); err == nil {
				t.Fatal("unsafe fixture accepted")
			}
			if f.plans != 0 || f.applies != 0 || f.restores != 0 {
				t.Fatal("preflight failure reached mutation")
			}
		})
	}
}

func TestAcceptanceAndInterruptedReadbackRestoreBaseline(t *testing.T) {
	for _, failure := range []string{"none", "apply-error", "readback-error", "cancelled"} {
		t.Run(failure, func(t *testing.T) {
			f, o := newFake(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch failure {
			case "apply-error":
				f.applyError = errors.New("synthetic uncertain mutation")
			case "readback-error":
				f.failScan = 2
			case "cancelled":
				f.cancelAfterApply = cancel
			}
			r, err := acceptanceRun(ctx, f, o)
			if (err == nil) != (failure == "none") {
				t.Fatalf("unexpected error: %v", err)
			}
			if !r.ReadbackBefore || !r.RestoreAttempted || !r.RestoreConfirmed || !same(f.snapshot.Packages[0], f.initial) {
				t.Fatalf("baseline not restored: %+v", r)
			}
			if f.applies != 1 || f.restores != 1 {
				t.Fatalf("unexpected operations %d/%d", f.applies, f.restores)
			}
			if r.Success != (failure == "none") {
				t.Fatal("failed test incorrectly reported success")
			}
			data, err := os.ReadFile(filepath.Join(o.out, "baseline.json"))
			if err != nil || strings.Contains(string(data), o.serial) || strings.Contains(string(data), f.snapshot.Fingerprint) {
				t.Fatal("baseline missing or contains unredacted device identifier")
			}
		})
	}
}

func TestAcceptanceRejectsUnexpectedPlan(t *testing.T) {
	f, o := newFake(t)
	f.wrongPlan = true
	if _, err := acceptanceRun(context.Background(), f, o); err == nil {
		t.Fatal("wrong plan accepted")
	}
	if f.applies != 0 || f.restores != 0 {
		t.Fatal("wrong plan executed")
	}
}

func TestRecoveryRequiresExactBaselineAndRecord(t *testing.T) {
	for _, change := range []string{"none", "wrong-baseline-user", "wrong-record-before", "APK-changed"} {
		t.Run(change, func(t *testing.T) {
			f, o := newFake(t)
			b := baseline{SerialSHA256: digest(o.serial), FingerprintSHA256: digest(f.snapshot.Fingerprint), APKSHA256: o.apkHash, User: o.user, Package: f.initial}
			f.records = []phoneprivacy.Record{{ID: "record-1", Serial: o.serial, User: o.user, Package: fixturePackage, Action: phoneprivacy.Disable, Before: f.initial}}
			f.snapshot.Packages[0].EnabledState = 3
			switch change {
			case "wrong-baseline-user":
				b.User++
			case "wrong-record-before":
				f.records[0].Before.EnabledState = 0
			case "APK-changed":
				f.hash = strings.Repeat("C", 64)
			}
			if err := saveNew(filepath.Join(o.out, "baseline.json"), b); err != nil {
				t.Fatal(err)
			}
			r, err := recoverRun(context.Background(), f, o)
			if change == "none" {
				if err != nil || !r.RestoreConfirmed || f.restores != 1 {
					t.Fatalf("recovery failed: %v %+v", err, r)
				}
			} else if err == nil || f.restores != 0 {
				t.Fatal("mismatched recovery performed mutation")
			}
			if f.plans != 0 || f.applies != 0 {
				t.Fatal("recovery initiated a new disable")
			}
		})
	}
}

func TestRequiredExplicitSelection(t *testing.T) {
	_, o := newFake(t)
	if err := validateOptions(o); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*options){func(v *options) { v.serial = "" }, func(v *options) { v.user = -1 }, func(v *options) { v.apkHash = "unknown" }, func(v *options) { v.out = "relative" }} {
		got := o
		mutate(&got)
		if err := validateOptions(got); err == nil {
			t.Fatal("missing explicit selection accepted")
		}
	}
}
