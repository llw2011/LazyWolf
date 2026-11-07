package phoneprivacy

import (
	"context"
	"strings"
	"testing"
)

func TestComponentOverridesBelongToActivePackageAndCurrentUser(t *testing.T) {
	const otherUser = "    User 10: installed=true enabled=0\n"
	const enabled = "      enabledComponents:\n        com.example.telemetry.Service\n"
	const disabled = "      disabledComponents:\n        com.example.telemetry.Receiver\n"
	for _, tc := range []struct {
		name, suffix string
		want         bool
	}{
		{"active enabled", enabled, true},
		{"active disabled", disabled, true},
		{"other user", otherUser + enabled, false},
		{"sibling section", "    unrelated:\n" + disabled, false},
		{"factory only", "Hidden system packages:\n" + factoryBody + enabled, false},
		{"explicit empty", "      enabledComponents: []\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, f, _ := fixture(t)
			f.packageDump = func(s string) string { return s + tc.suffix }
			ctx := context.Background()
			s, err := m.Scan(ctx, "USBONE")
			if err != nil {
				t.Fatal(err)
			}
			p := s.Packages[0]
			if p.HasComponentOverrides != tc.want || !p.CanDisable || p.CanUninstall != (!p.UpdatedSystem && !tc.want) {
				t.Fatalf("unexpected eligibility: %+v", p)
			}
			if tc.want {
				if _, err := m.Plan(ctx, s, p.Name, Uninstall); err == nil {
					t.Fatal("uninstall preview ignored original components")
				}
				if _, err := m.Plan(ctx, s, p.Name, Disable); err != nil {
					t.Fatalf("disable should still be available: %v", err)
				}
			}
		})
	}
}

func TestNewComponentOverrideAfterUninstallPreview(t *testing.T) {
	m, f, s := fixture(t)
	ctx := context.Background()
	plan, err := m.Plan(ctx, s, f.packageName(), Uninstall)
	if err != nil {
		t.Fatal(err)
	}
	for _, risk := range []string{"恢复原启用状态", "清除应用数据", "重置权限和启动状态", "取消并选择停用"} {
		if !strings.Contains(plan.Summary, risk) {
			t.Fatalf("missing uninstall consequence: %s", risk)
		}
	}
	f.pullHook = func(int) {
		f.packageDump = func(s string) string { return s + "      disabledComponents:\n        example.Receiver\n" }
	}
	if _, err := m.Apply(ctx, plan); err == nil || f.mutations != 0 {
		t.Fatal("component override added during identity verification did not stop uninstall")
	}
}
