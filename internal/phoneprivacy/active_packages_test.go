package phoneprivacy

import (
	"context"
	"strings"
	"testing"
)

const factoryBody = `  Package [com.example.telemetry] (factory):
    appId=10042
    versionCode=42
    versionName=0.5
    codePath=/system/priv-app/Factory
    pkgFlags=[ SYSTEM ]
    lastUpdateTime=factory
    requested permissions:
      android.permission.CAMERA
    User 0: installed=false enabled=3
`

func TestAuditUsesActiveSystemUpdateInsteadOfFactoryCopy(t *testing.T) {
	for _, heading := range []string{"Hidden system packages:", "Disabled system packages:"} {
		t.Run(heading, func(t *testing.T) {
			m, f, _ := fixture(t)
			f.system = false // Android serves pm path from /data/app for the update.
			f.packageDump = func(active string) string {
				active = strings.Replace(active, "pkgFlags=[ HAS_CODE ]", "pkgFlags=[ SYSTEM HAS_CODE UPDATED_SYSTEM_APP ]", 1)
				return active + heading + "\n" + factoryBody
			}
			ctx := context.Background()
			s, err := m.Scan(ctx, "USBONE")
			if err != nil {
				t.Fatal(err)
			}
			p := s.Packages[0]
			if !p.System || !p.UpdatedSystem || !p.IdentityComplete || p.Version != f.version || p.CodePath != f.path() || !p.Installed || !p.CanDisable || p.CanUninstall || containsString(p.DeclaredPermissions, "android.permission.CAMERA") {
				t.Fatalf("factory metadata affected the active package: %+v", p)
			}
			a, err := m.Audit(ctx, s, p.Name)
			if err != nil || len(a.APKHashes) == 0 {
				t.Fatalf("audit of the active APK failed: %v", err)
			}
			if _, err := m.Plan(ctx, s, p.Name, Uninstall); err == nil {
				t.Fatal("uninstall was offered for an updated system package")
			}
		})
	}
}

func TestPackageSectionsFailClosedWhenActiveIdentityIsAmbiguous(t *testing.T) {
	list := "package:com.example.telemetry uid:10042"
	for _, dump := range []string{
		factoryBody,
		"Hidden system packages:\n" + factoryBody,
		"Packages:\nOther section:\n" + factoryBody,
		"Packages:\n" + factoryBody + factoryBody,
		"Packages:\n" + factoryBody + "Other section:\nPackages:\n" + factoryBody,
	} {
		if _, err := parsePackages(list, dump, 0); err == nil {
			t.Fatal("accepted ambiguous or missing active package section")
		}
	}
}

func TestFactoryFallbackDiscoveredAfterConfirmationBlocksUninstall(t *testing.T) {
	m, f, s := fixture(t)
	ctx := context.Background()
	plan, err := m.Plan(ctx, s, f.packageName(), Uninstall)
	if err != nil {
		t.Fatal(err)
	}
	// Even when pm path, version and signer stay the same, new evidence of a
	// factory fallback invalidates recovery eligibility before the mutation.
	f.packageDump = func(active string) string { return active + "Hidden system packages:\n" + factoryBody }
	if _, err := m.Apply(ctx, plan); err == nil || f.mutations != 0 {
		t.Fatal("applied a plan with stale recovery evidence")
	}
}

func TestUSBScanFindsOnlyDeclaredCarrierSMSFactoryApps(t *testing.T) {
	const huawei = "com.huawei.android.AutoRegSms"
	const honor = "com.hihonor.android.AutoRegSms"
	const sms = "android.permission.SEND_SMS"
	cases := []struct {
		name, pkg, permission string
		factory, visible      bool
	}{
		{"Huawei SMS without internet", huawei, sms, true, true},
		{"Honor SMS without internet", honor, sms, true, true},
		{"third party", honor, sms, false, false},
		{"unrelated system SMS app", huawei + ".other", sms, true, false},
		{"non-carrier catalog entry", "com.miui.analytics", sms, true, false},
		{"similar permission", huawei, sms + "_NO_CONFIRMATION", true, false},
		{"runtime grant only", huawei, "android.permission.CAMERA\n    runtime permissions:\n      " + sms + ": granted=true", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, f, _ := fixture(t)
			f.name, f.system = tc.pkg, tc.factory
			f.packageDump = func(dump string) string {
				return strings.Replace(dump, "android.permission.INTERNET", tc.permission, 1)
			}
			s, err := m.Scan(context.Background(), "USBONE")
			if err != nil {
				t.Fatal(err)
			}
			p, found := findPackage(s, tc.pkg)
			if found != tc.visible || p.Network || f.mutations != 0 {
				t.Fatalf("unexpected scan result: found=%v network=%v mutations=%d", found, p.Network, f.mutations)
			}
			if found && (!p.CanUninstall || !containsString(p.DeclaredPermissions, sms) || len(p.Evidence) != 1) {
				t.Fatalf("eligible factory registration package missing permission, lead or action: %+v", p)
			}
		})
	}
}

func TestSMSRegistrationCandidatesRetainSharedUIDAndSMSRoleGuards(t *testing.T) {
	for _, role := range []bool{false, true} {
		m, f, _ := fixture(t)
		f.name = "com.huawei.android.AutoRegSms"
		f.shared = !role
		f.roleCommandMissing = role
		f.rolesDump = "{\n" + strings.Replace(roleUser(0, "com.example"), "holders=com.example.sms", "holders="+f.name, 1) + "}\n"
		f.packageDump = func(dump string) string {
			return strings.Replace(dump, "android.permission.INTERNET", "android.permission.SEND_SMS", 1)
		}
		s, err := m.Scan(context.Background(), "USBONE")
		if err != nil {
			t.Fatal(err)
		}
		p, found := findPackage(s, f.name)
		if !found || !s.ProtectionComplete || p.ProtectedReason == "" || p.CanDisable || p.CanUninstall || f.mutations != 0 {
			t.Fatalf("protected SMS registration app: visible=%v, reason=%q", found, p.ProtectedReason)
		}
		if _, found := findPackage(s, "com.example.shared"); found {
			t.Fatal("unmatched package inherited registration discovery via shared UID")
		}
	}
}

func TestUpdatedCarrierSMSAppVisibleWithoutUninstall(t *testing.T) {
	m, f, _ := fixture(t)
	f.name = "com.hihonor.android.AutoRegSms"
	f.system = false // The active APK is in /data/app after a normal system app update.
	f.packageDump = func(dump string) string {
		dump = strings.Replace(dump, "pkgFlags=[ HAS_CODE ]", "pkgFlags=[ SYSTEM UPDATED_SYSTEM_APP HAS_CODE ]", 1)
		return strings.Replace(dump, "android.permission.INTERNET", "android.permission.SEND_SMS", 1)
	}
	ctx := context.Background()
	s, err := m.Scan(ctx, "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	p, found := findPackage(s, f.name)
	if !found || !p.System || !p.UpdatedSystem || p.Network || p.CanUninstall {
		t.Fatalf("unexpected updated SMS package: %+v", p)
	}
	if _, err := m.Plan(ctx, s, p.Name, Uninstall); err == nil || f.mutations != 0 {
		t.Fatal("scan eligibility incorrectly allowed uninstall of an updated system app")
	}
}
