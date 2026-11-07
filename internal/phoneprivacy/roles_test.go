package phoneprivacy

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func roleUser(user int, prefix string) string {
	return fmt.Sprintf(`  user_states={
    user_id=%d
    version=-1
    roles=[
      {
        name=android.app.role.DIALER
        holders=%s.dialer
      }
      {
        name=android.app.role.SMS
        holders=%s.sms
      }
      {
        name=android.app.role.EMERGENCY
      }
      {
        name=android.app.role.SYSTEM_WIFI_COEX_MANAGER
        holders=[%s.wifi, %s.stack]
      }
    ]
  }
`, user, prefix, prefix, prefix, prefix)
}

func TestStructuredRoleFallbackIsUserBoundAndFailClosed(t *testing.T) {
	dump := "{\n" + roleUser(0, "com.personal") + roleUser(10, "com.work") + "}\n"
	for _, user := range []int{0, 10} {
		holders, err := parseRoleDump(dump, user)
		if err != nil {
			t.Fatal(err)
		}
		want := "com.personal"
		other := "com.work"
		if user == 10 {
			want, other = other, want
		}
		if !holders[want+".dialer"] || !holders[want+".wifi"] || holders[other+".dialer"] {
			t.Fatalf("wrong user protected %+v", holders)
		}
	}
	for _, bad := range []string{"Unknown command", "{\n" + roleUser(10, "com.work") + "}\n", strings.ReplaceAll(dump, "android.app.role.SMS", "unknown.role.SMS"), strings.TrimSuffix(dump, "}\n"), strings.ReplaceAll(dump, "holders=com.personal.sms", "holders=com.bad;id"), strings.ReplaceAll(dump, "name=android.app.role.SMS", "name=android.app.role.SOMETHING_ELSE")} {
		if _, err := parseRoleDump(bad, 0); err == nil {
			t.Fatal("incomplete/unknown role dump accepted")
		}
	}
	m, f, _ := fixture(t)
	f.roleCommandMissing = true
	f.rolesDump = dump
	s, err := m.Scan(context.Background(), "USBONE")
	if err != nil || !s.ProtectionComplete {
		t.Fatalf("fallback did not complete: %+v %v", s.Warnings, err)
	}
	f.rolesDump = "Unknown command"
	s, err = m.Scan(context.Background(), "USBONE")
	if err != nil {
		t.Fatal(err)
	}
	if s.ProtectionComplete || s.Packages[0].CanDisable {
		t.Fatal("unknown roles treated as empty holders")
	}
}

func TestPermissionDenialIsNotAnEmptyPolicy(t *testing.T) {
	for _, out := range []string{"Permission Denial: cannot dump Device Policy Manager state:", "java.lang.SecurityException: install-existing unavailable", "Unknown command"} {
		if !rejectedOutput(out) {
			t.Fatalf("denial accepted %q", out)
		}
	}
	if rejectedOutput("Current Device Policy Manager state:\n") {
		t.Fatal("valid policy header rejected")
	}
}

func TestAOSPCompleteEmptyRoleAndRepeatedHolders(t *testing.T) {
	// The platform emits zero fields for an empty holder set and may emit
	// repeated fields for multiple members. Preserve all protected members.
	dump := "{\n" + roleUser(0, "com.example") + "}\n"
	dump = strings.Replace(dump, "holders=com.example.dialer", "holders=com.example.dialer\n        holders=com.example.second", 1)
	got, err := parseRoleDump(dump, 0)
	if err != nil || !got["com.example.dialer"] || !got["com.example.second"] {
		t.Fatalf("platform repeated holders lost: %v %v", got, err)
	}
	for _, value := range []string{"holders=", "holders=[]"} {
		explicitEmpty := strings.Replace(dump, "name=android.app.role.EMERGENCY\n", "name=android.app.role.EMERGENCY\n        "+value+"\n", 1)
		if _, err = parseRoleDump(explicitEmpty, 0); err != nil {
			t.Fatalf("explicit empty role rejected: %v", err)
		}
	}
}
