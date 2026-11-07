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
