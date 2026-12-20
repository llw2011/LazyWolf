//go:build windows

package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// Only a hint for the firewall prompt. A matching allow rule is never
// evidence of reachability. The website still has to verify both callbacks.
func setupFirewallStatus(ctx context.Context) string {
	if ctx.Err() != nil {
		return "unknown"
	}
	app, err := os.Executable()
	if err != nil || !filepath.IsAbs(app) || !strings.EqualFold(filepath.Base(app), "lw-preflight.exe") {
		return "unknown"
	}
	return setupFirewallResult(readSetupFirewall(ctx, app))
}

func readSetupFirewall(ctx context.Context, app string) []byte {
	system, err := windows.GetSystemDirectory()
	if err != nil || !filepath.IsAbs(system) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ps := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NoLogo", "-NonInteractive", "-Command", setupFirewallQuery)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Dir = system
	cmd.Stdin = strings.NewReader(app)
	cmd.Stderr = io.Discard
	out, err := cmd.Output()
	if err != nil || ctx.Err() != nil {
		return nil
	}
	return out
}

// Each digit is a profile mask (domain=1, private=2, public=4).
// Unrelated rules, file paths and rule names stay out of the response.
func setupFirewallResult(out []byte) string {
	if len(out) != 5 {
		return "unknown"
	}
	var masks [5]byte
	for i, c := range out {
		if c < '0' || c > '7' {
			return "unknown"
		}
		masks[i] = c - '0'
	}
	active, enabled, allow, block, uncertain := masks[0], masks[1], masks[2], masks[3], masks[4]
	switch {
	case active == 0 || enabled&^active != 0 || (allow|block|uncertain)&^enabled != 0:
		return "unknown"
	case enabled == 0:
		return "off"
	case block == active:
		return "block"
	case allow == enabled && block|uncertain == 0:
		return "allow"
	default:
		return "unknown"
	}
}

// Pass the executable path as UTF-8 input, never as PowerShell source.
// Consider only unrestricted app-specific inbound TCP rules. A narrower
// or global denial can suppress the shortcut, but cannot diagnose a block.
const setupFirewallQuery = `$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.Encoding]::UTF8
$app = [Console]::In.ReadToEnd()
if (!$app) { exit 1 }
$policy = [Activator]::CreateInstance([Type]::GetTypeFromProgID('HNetCfg.FwPolicy2'))
$active = [int]$policy.CurrentProfileTypes
if ($active -lt 1 -or $active -gt 7) { exit 1 }
$enabled = $allow = $block = $uncertain = 0
foreach ($bit in 1,2,4) {
    if (!($active -band $bit)) { continue }
    $on = $policy.FirewallEnabled($bit)
    if ($on -isnot [bool]) { exit 1 }
    if (!$on) { continue }
    $enabled = $enabled -bor $bit
    if ($policy.BlockAllInboundTraffic($bit) -ne $false) { $uncertain = $uncertain -bor $bit }
}
if ($enabled) {
    if ($policy.LocalPolicyModifyState -ne 0) { exit 1 }
    foreach ($r in $policy.Rules) {
        if (!$r.Enabled -or $r.Direction -ne 1 -or $r.Protocol -notin 6,256) { continue }
        $mask = $enabled -band $r.Profiles
        if (!$mask) { continue }
        $target = $r.ApplicationName
        if ($target -and ![string]::Equals($app,$target,[StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($r.Action -eq 0) { $uncertain = $uncertain -bor $mask }
        if (!$target -or $r.ServiceName -or $r.Interfaces -or $r.InterfaceTypes -ne 'All' -or
            $r.LocalAddresses -ne '*' -or $r.RemoteAddresses -ne '*' -or $r.LocalAppPackageId -or
            $r.LocalUserOwner -or $r.LocalUserAuthorizedList -or $r.RemoteUserAuthorizedList -or
            $r.RemoteMachineAuthorizedList -or $r.SecureFlags) { continue }
        if ($r.Protocol -eq 6 -and ($r.LocalPorts -ne '*' -or $r.RemotePorts -ne '*')) { continue }
        if ($r.Action -eq 0) { $block = $block -bor $mask }
        if ($r.Action -eq 1) { $allow = $allow -bor $mask }
    }
}
if ($active -ne $policy.CurrentProfileTypes) { exit 1 }
[Console]::Write(('{0}{1}{2}{3}{4}' -f $active,$enabled,$allow,$block,$uncertain))
`
