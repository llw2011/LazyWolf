// This acceptance driver may only disable and restore LazyWolf's synthetic
// traffic probe. It provides no arbitrary package, uninstall, APK installation,
// network or VPN actions. A known APK hash and explicit USB/user are required.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"lazywolf/internal/paths"
	"lazywolf/internal/phoneprivacy"
)

const fixturePackage = "local.lazywolf.trafficprobe"

var hashPattern = regexp.MustCompile(`^[A-Fa-f0-9]{64}$`)

type options struct {
	adb, serial, out, apkHash string
	user                      int
	recoverOnly               bool
}
type baseline struct {
	SerialSHA256, FingerprintSHA256, APKSHA256 string
	User                                       int
	Package                                    phoneprivacy.Package
}
type evidence struct {
	Timestamp, Package                                                            string
	User                                                                          int
	ReadbackBefore, DisableConfirmed, RestoreAttempted, RestoreConfirmed, Success bool
	DisableRecord, RestoreRecord, Failure                                         string
}
type backend interface {
	Scan(context.Context, string) (phoneprivacy.Snapshot, error)
	Audit(context.Context, phoneprivacy.Snapshot, string) (phoneprivacy.Audit, error)
	Plan(context.Context, phoneprivacy.Snapshot, string, phoneprivacy.Action) (phoneprivacy.Plan, error)
	Apply(context.Context, phoneprivacy.Plan) (phoneprivacy.Record, error)
	Restore(context.Context, phoneprivacy.Record) (phoneprivacy.Record, error)
	Records(string, int) ([]phoneprivacy.Record, error)
}

func main() {
	var o options
	flag.StringVar(&o.adb, "adb", "", "absolute installed adb executable")
	flag.StringVar(&o.serial, "serial", "", "explicit USB serial (required)")
	flag.IntVar(&o.user, "expected-user", -1, "expected current Android user (required)")
	flag.StringVar(&o.apkHash, "expected-apk-sha256", "", "known synthetic APK SHA-256 (required)")
	flag.StringVar(&o.out, "out", "", "absolute private evidence directory (required; new for normal run)")
	flag.BoolVar(&o.recoverOnly, "recover-only", false, "restore only from this driver's existing baseline and product records")
	flag.Parse()
	if err := validateOptions(o); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if _, err := os.Stat(o.out); !o.recoverOnly && !os.IsNotExist(err) {
		fmt.Fprintln(os.Stderr, "normal acceptance requires a new output directory")
		os.Exit(2)
	}
	if err := paths.Ensure(o.out); err != nil {
		fmt.Fprintln(os.Stderr, "could not protect evidence directory")
		os.Exit(1)
	}
	if o.adb == "" {
		p, err := phoneprivacy.DiscoverADB()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		o.adb = p
	}
	m, err := phoneprivacy.New(o.adb, filepath.Join(o.out, "state"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var result evidence
	if o.recoverOnly {
		result, err = recoverRun(ctx, m, o)
	} else {
		result, err = acceptanceRun(ctx, m, o)
	}
	if err != nil && result.Failure == "" {
		result.Failure = "fixture preflight or readback failed; no additional operation authorized"
	}
	resultPath := filepath.Join(o.out, "result-"+time.Now().UTC().Format("20060102T150405.000000000")+".json")
	if saveErr := saveNew(resultPath, result); saveErr != nil {
		fmt.Fprintln(os.Stderr, "could not save final evidence; inspect product records")
		os.Exit(1)
	}
	fmt.Printf("Synthetic acceptance: success=%t; disabled=%t; restored=%t\n", result.Success, result.DisableConfirmed, result.RestoreConfirmed)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Acceptance incomplete; inspect private evidence and use recover-only with the same baseline if needed.")
		os.Exit(1)
	}
}

func validateOptions(o options) error {
	if o.serial == "" || o.user < 0 || o.user > 21474 || !filepath.IsAbs(o.out) || !hashPattern.MatchString(o.apkHash) {
		return errors.New("explicit USB, expected user, known fixture APK SHA-256 and absolute output are required")
	}
	return nil
}
func digest(value string) string {
	s := sha256.Sum256([]byte(value))
	return strings.ToUpper(hex.EncodeToString(s[:]))
}
func target(s phoneprivacy.Snapshot) (phoneprivacy.Package, error) {
	for _, p := range s.Packages {
		if p.Name == fixturePackage {
			if p.System || !p.IdentityComplete || p.ProtectedReason != "" || len(p.SharedPackages) != 1 || p.SharedPackages[0] != fixturePackage {
				return p, errors.New("fixture is not an independent, fully identified user application")
			}
			return p, nil
		}
	}
	return phoneprivacy.Package{}, errors.New("synthetic fixture not found")
}
func same(a, b phoneprivacy.Package) bool {
	return a.Name == b.Name && a.UID == b.UID && a.Version == b.Version && a.VersionName == b.VersionName && a.CodePath == b.CodePath && a.System == b.System && a.Installed == b.Installed && a.EnabledState == b.EnabledState && a.LastUpdateTime == b.LastUpdateTime && a.FirstInstallTime == b.FirstInstallTime
}
func verifyAPK(ctx context.Context, m backend, s phoneprivacy.Snapshot, expected string) error {
	a, err := m.Audit(ctx, s, fixturePackage)
	if err != nil {
		return err
	}
	if a.Package != fixturePackage || len(a.APKHashes) != 1 || len(a.SignerSHA256) == 0 {
		return errors.New("fixture APK proof is incomplete")
	}
	for _, hash := range a.APKHashes {
		if !strings.EqualFold(hash, expected) {
			return errors.New("installed fixture APK differs from the approved artifact")
		}
	}
	return nil
}

func acceptanceRun(ctx context.Context, m backend, o options) (result evidence, runErr error) {
	result = evidence{Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Package: fixturePackage, User: o.user}
	s, err := m.Scan(ctx, o.serial)
	if err != nil {
		return result, err
	}
	if s.Serial != o.serial || s.User != o.user || !s.ProtectionComplete {
		return result, errors.New("current Android selection or protection differs from explicit target")
	}
	p, err := target(s)
	if err != nil {
		return result, err
	}
	if !p.Installed || !p.CanDisable || (p.EnabledState != 0 && p.EnabledState != 1) {
		return result, errors.New("fixture is not initially enabled and eligible")
	}
	if err = verifyAPK(ctx, m, s, o.apkHash); err != nil {
		return result, err
	}
	b := baseline{SerialSHA256: digest(o.serial), FingerprintSHA256: digest(s.Fingerprint), APKSHA256: strings.ToUpper(o.apkHash), User: o.user, Package: p}
	if err = saveNew(filepath.Join(o.out, "baseline.json"), b); err != nil {
		return result, err
	}
	result.ReadbackBefore = true
	var original phoneprivacy.Record
	defer func() {
		if original.ID == "" {
			if runErr != nil {
				result.Failure = "before mutation or no confirmed operation record"
			}
			return
		}
		result.RestoreAttempted = true
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		r, e := restoreBaseline(cleanupCtx, m, o, b, original)
		result.RestoreRecord = r.ID
		result.RestoreConfirmed = e == nil
		if e != nil {
			runErr = errors.Join(runErr, e)
			result.Failure = "restore or final identity readback needs review"
		}
		result.Success = runErr == nil && result.DisableConfirmed && result.RestoreConfirmed
	}()
	plan, err := m.Plan(ctx, s, fixturePackage, phoneprivacy.Disable)
	if err != nil {
		return result, err
	}
	if plan.Package != fixturePackage || plan.Serial != o.serial || plan.User != o.user || plan.Action != phoneprivacy.Disable {
		return result, errors.New("product returned a plan for another target")
	}
	original, runErr = m.Apply(ctx, plan)
	result.DisableRecord = original.ID
	if original.ID != "" && (original.Package != fixturePackage || original.Serial != o.serial || original.User != o.user || original.Action != phoneprivacy.Disable || !same(original.Before, p)) {
		original = phoneprivacy.Record{}
		return result, errors.New("unexpected action record; refusing recovery for any other target")
	}
	if runErr != nil {
		return result, runErr
	}
	after, err := m.Scan(ctx, o.serial)
	if err != nil {
		return result, err
	}
	got, err := target(after)
	if err != nil {
		return result, err
	}
	expected := p
	expected.EnabledState = 3
	if after.Serial != o.serial || after.User != o.user || digest(after.Fingerprint) != b.FingerprintSHA256 || !same(got, expected) {
		return result, errors.New("disable readback did not match fixture identity and state")
	}
	result.DisableConfirmed = true
	return result, nil
}

func restoreBaseline(ctx context.Context, m backend, o options, b baseline, original phoneprivacy.Record) (phoneprivacy.Record, error) {
	if original.ID == "" || original.Package != fixturePackage || original.Serial != o.serial || original.User != b.User || original.Action != phoneprivacy.Disable || !same(original.Before, b.Package) {
		return phoneprivacy.Record{}, errors.New("original product record differs from fixture baseline")
	}
	s, err := m.Scan(ctx, o.serial)
	if err != nil {
		return phoneprivacy.Record{}, err
	}
	p, err := target(s)
	if err != nil {
		return phoneprivacy.Record{}, err
	}
	if s.Serial != o.serial || s.User != b.User || digest(o.serial) != b.SerialSHA256 || digest(s.Fingerprint) != b.FingerprintSHA256 {
		return phoneprivacy.Record{}, errors.New("recovery device identity changed")
	}
	if err = verifyAPK(ctx, m, s, b.APKSHA256); err != nil {
		return phoneprivacy.Record{}, err
	}
	if same(p, b.Package) {
		return phoneprivacy.Record{}, nil
	}
	r, err := m.Restore(ctx, original)
	if err != nil {
		return r, err
	}
	after, err := m.Scan(ctx, o.serial)
	if err != nil {
		return r, err
	}
	got, err := target(after)
	if err != nil {
		return r, err
	}
	if after.Serial != o.serial || after.User != b.User || digest(after.Fingerprint) != b.FingerprintSHA256 || !same(got, b.Package) {
		return r, errors.New("original fixture state was not restored")
	}
	if err = verifyAPK(ctx, m, after, b.APKSHA256); err != nil {
		return r, err
	}
	return r, nil
}

func recoverRun(ctx context.Context, m backend, o options) (evidence, error) {
	r := evidence{Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Package: fixturePackage, User: o.user, RestoreAttempted: true}
	path := filepath.Join(o.out, "baseline.json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return r, errors.New("recovery baseline is unavailable")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	var b baseline
	if err = json.Unmarshal(data, &b); err != nil {
		return r, err
	}
	if b.Package.Name != fixturePackage || b.User != o.user || b.SerialSHA256 != digest(o.serial) || !strings.EqualFold(b.APKSHA256, o.apkHash) {
		return r, errors.New("recovery baseline does not match explicit fixture selection")
	}
	records, err := m.Records(o.serial, o.user)
	if err != nil {
		return r, err
	}
	var original phoneprivacy.Record
	for _, record := range records {
		if record.Package == fixturePackage && record.Action == phoneprivacy.Disable {
			original = record
		}
	}
	if original.ID == "" {
		return r, errors.New("no matching product disable record")
	}
	got, err := restoreBaseline(ctx, m, o, b, original)
	r.RestoreRecord = got.ID
	r.RestoreConfirmed = err == nil
	r.Success = err == nil
	if err != nil {
		r.Failure = "recovery requires manual review"
	}
	return r, err
}

func saveNew(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, w := file.Write(data)
	s := file.Sync()
	c := file.Close()
	if w != nil {
		return w
	}
	if s != nil {
		return s
	}
	return c
}
