//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The real policy reader is optional. There is no listener, firewall
// modification or installation. Only inspect a made-up path in the test dir.
func TestSetupFirewallReaderLive(t *testing.T) {
	if os.Getenv("LAZYWOLF_TEST_SETUP_FIREWALL") != "1" {
		t.Skip("opt in to checking Windows policy")
	}
	raw := readSetupFirewall(t.Context(), filepath.Join(t.TempDir(), "安装检查", "lw-preflight.exe"))
	if len(raw) != 5 || setupFirewallResult(raw) == "allow" || setupFirewallResult(raw) == "block" {
		t.Fatal("unexpected read-only firewall response")
	}
	t.Log("system policy query returned the five profile masks")
}

func TestSetupFirewallProfileEvidence(t *testing.T) {
	for _, tc := range []struct{ name, masks, want string }{
		{"all active profiles off", "60000", "off"},
		{"public allowed", "44400", "allow"},
		{"only enabled profile allowed", "62200", "allow"},
		{"unresolved second profile", "66200", "unknown"},
		{"scoped or global deny", "66604", "unknown"},
		{"public blocked", "44044", "block"},
		{"block overrides allow", "66666", "block"},
		{"one active profile off", "64044", "unknown"},
		{"only one profile blocked", "66022", "unknown"},
		{"no prompt decision", "22000", "unknown"},
		{"no active profile", "00000", "unknown"},
		{"stale profile", "24200", "unknown"},
		{"stale rule", "60400", "unknown"},
		{"missing output", "", "unknown"},
		{"partial output", "4000", "unknown"},
		{"unexpected field", "44900", "unknown"},
		{"unexpected extra line", "44400\n", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := setupFirewallResult([]byte(tc.masks)); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestSetupFirewallQueryIsReadOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if setupFirewallStatus(ctx) != "unknown" {
		t.Fatal("cancelled query must not classify a profile")
	}
	for _, s := range []string{"[Console]::In.ReadToEnd()", "HNetCfg.FwPolicy2",
		"OrdinalIgnoreCase", "$r.Direction -ne 1", "$r.Protocol -notin 6,256",
		"$r.LocalAddresses -ne '*'", "$r.RemotePorts -ne '*'", "$r.LocalPorts -ne '*'"} {
		if !strings.Contains(setupFirewallQuery, s) {
			t.Errorf("missing check: %s", s)
		}
	}
	for _, s := range []string{".Add(", ".Remove(", "Set-", "New-NetFirewallRule", "Remove-NetFirewallRule",
		"Invoke-Expression", "Get-Process", "$r.Name", "Write-Host", "Out-File", "$env:"} {
		if strings.Contains(setupFirewallQuery, s) {
			t.Errorf("unexpected query operation: %s", s)
		}
	}
}
