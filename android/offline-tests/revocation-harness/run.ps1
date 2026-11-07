[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ClassesDir,
    [string]$JavaPath = 'C:\Program Files\Android\Android Studio\jbr',
    [string]$KotlinStdlib = '',
    [string]$PendingCase = '',
    [string]$CleanupCase = '',
    [string]$ServiceCase = '',
    [string]$RecoveryCase = '',
    [string]$EditRecoveryCase = '',
    [switch]$Identity,
    [switch]$BaselineOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($PendingCase -and $BaselineOnly) { throw 'PendingCase and BaselineOnly are mutually exclusive' }
if ($Identity -and ($CleanupCase -or $PendingCase -or $BaselineOnly -or $RecoveryCase)) { throw 'Identity cannot be combined with other modes' }
if ($ServiceCase -and ($Identity -or $CleanupCase -or $PendingCase -or $BaselineOnly -or $RecoveryCase)) { throw 'ServiceCase cannot be combined with other modes' }
if ($RecoveryCase -and ($Identity -or $CleanupCase -or $PendingCase -or $BaselineOnly -or $ServiceCase)) { throw 'RecoveryCase cannot be combined with other modes' }
if ($EditRecoveryCase -and ($Identity -or $CleanupCase -or $PendingCase -or $BaselineOnly -or $ServiceCase -or $RecoveryCase)) { throw 'EditRecoveryCase cannot be combined with other modes' }
# Every case of every target is part of the default run, so none can silently rot.
$EditRecoveryCases = @('unmarked', 'old_process', 'stop', 'revoke', 'duplicate', 'delete', 'owned_revoke', 'destroy',
    'stale_revoke', 'prebind_revoke', 'prebind_stop', 'prebind_delete', 'late_edit_revoke', 'late_edit_stop',
    'late_edit_delete', 'late_edit_stale', 'edit_foreground_first', 'edit_foreground_duplicate', 'edit_foreground_stop',
    'edit_foreground_delete', 'edit_foreground_other', 'edit_foreground_revoke', 'edit_foreground_revoke_overlap')
$RecoveryCases = @('before', 'after', 'other_vpn_before_revoke', 'other_vpn_unsafe_model', 'event_after_fd_closed',
    'underlying_error', 'stale_sink', 'stop', 'revoke', 'cleanup_failure', 'terminal', 'status_linkage', 'budget',
    'revoke_before_handoff', 'revoke_after_handoff', 'fd_close_retry', 'cancel_during_start', 'system_while_waiting')
$ServiceCases = @('old_failure', 'explicit_stop', 'running_duplicate', 'cleanup_failure', 'revoked', 'multi_delivery',
    'stale_revoke', 'destroyed')
$CleanupCases = @('retry_failure', 'retry_success', 'replacement', 'watcher', 'sink', 'deletion_race',
    'stale_completion', 'stale_deletion')
$PendingCases = @('all', 'before', 'during', 'uncancelled', 'handoff_all', 'observer_reconnect', 'callback_reconnect',
    'multi_cancel', 'cancel_reconnect', 'nested_callback', 'stale_permission', 'stale_foreground')
if ($EditRecoveryCase -and $EditRecoveryCase -notin $EditRecoveryCases) { throw "Unknown edit recovery case: $EditRecoveryCase" }
if ($RecoveryCase -and $RecoveryCase -notin $RecoveryCases) { throw "Unknown recovery target case: $RecoveryCase" }
if ($ServiceCase -and $ServiceCase -notin $ServiceCases) { throw "Unknown synthetic service case: $ServiceCase" }
if ($CleanupCase -and ($PendingCase -or $BaselineOnly)) { throw 'CleanupCase cannot be combined with other modes' }
if ($CleanupCase -and $CleanupCase -notin $CleanupCases) { throw "Unknown cleanup target case: $CleanupCase" }
if ($PendingCase -and $PendingCase -notin $PendingCases) { throw "Unknown pending-launch case: $PendingCase" }
$fullRun = -not ($PendingCase -or $CleanupCase -or $ServiceCase -or $RecoveryCase -or $EditRecoveryCase -or $Identity -or $BaselineOnly)
$classes = (Resolve-Path -LiteralPath $ClassesDir).Path
$javac = Join-Path $JavaPath 'bin\javac.exe'
$java = Join-Path $JavaPath 'bin\java.exe'
if (-not $KotlinStdlib) {
    $gradleUser = if ($env:GRADLE_USER_HOME) { $env:GRADLE_USER_HOME } else { Join-Path $env:USERPROFILE '.gradle' }
    $cache = Join-Path $gradleUser 'caches\modules-2\files-2.1\org.jetbrains.kotlin\kotlin-stdlib\1.9.24'
    $matches = @(Get-ChildItem -LiteralPath $cache -Recurse -File -Filter 'kotlin-stdlib-1.9.24.jar')
    if ($matches.Count -ne 1) { throw "Expected one cached Kotlin 1.9.24 stdlib, found $($matches.Count)" }
    $KotlinStdlib = $matches[0].FullName
}
foreach ($path in @($javac, $java, $KotlinStdlib, (Join-Path $classes 'local\lazywolf\client\vpn\VpnController.class'))) {
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing required input: $path" }
}
$out = Join-Path $PSScriptRoot ('build\run-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out | Out-Null
# Every mode compiles every check so a stale source cannot hide behind a
# mode that skips it.
$sources = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Recurse -File -Filter '*.java' |
    ForEach-Object { $_.FullName })
& $javac -encoding UTF-8 -cp "$classes;$KotlinStdlib" -d $out @sources
if ($LASTEXITCODE -ne 0) { throw "javac failed: $LASTEXITCODE" }
$cp = "$out;$classes;$KotlinStdlib"
function Invoke-Check([string]$MainClass, [string]$Case, [string]$Failure, [string]$Passed) {
    if ($Case) { & $java -ea -cp $cp "local.lazywolf.client.vpn.$MainClass" $Case }
    else { & $java -ea -cp $cp "local.lazywolf.client.vpn.$MainClass" }
    if ($LASTEXITCODE -ne 0) { throw "${Failure}: $LASTEXITCODE" }
    if ($Passed) { Write-Output $Passed }
}
if ($EditRecoveryCase) {
    Invoke-Check EditStartRecoveryCheck $EditRecoveryCase 'Edit recovery target check failed' "Edit recovery target check passed: $EditRecoveryCase"
    return
}
if ($Identity) {
    Invoke-Check StartCommandIdentityCheck '' 'Start command identity check failed' ''
    Write-Output "Harness output: $out"
    return
}
if ($ServiceCase) {
    Invoke-Check SameHostDeliveryCheck $ServiceCase 'Synthetic service target check failed' "Synthetic service target check passed: $ServiceCase"
    return
}
if ($RecoveryCase) {
    Invoke-Check NetworkRecoveryCheck $RecoveryCase 'Network recovery target check failed' "Network recovery target check passed: $RecoveryCase"
    return
}
if ($CleanupCase) {
    Invoke-Check CleanupRetryCheck $CleanupCase 'Cleanup target check failed' "Cleanup target check passed: $CleanupCase"
    return
}
if ($PendingCase) {
    Invoke-Check PendingLaunchReentrantCheck $PendingCase 'Pending launch target check failed' "Pending launch target check passed: $PendingCase"
    return
}
Invoke-Check RevocationOrderCheck '' 'Controller check failed' ''
if ($BaselineOnly) {
    Write-Output 'Baseline-only mode: owned-revocation contract and target cases were not run.'
    Write-Output "Harness output: $out"
    return
}
Invoke-Check LeaseContractCheck '' 'Lease contract check failed' ''
$count = 2
foreach ($case in $PendingCases) { Invoke-Check PendingLaunchReentrantCheck $case 'Pending launch target check failed' "Pending launch target check passed: $case"; $count++ }
foreach ($case in $CleanupCases) { Invoke-Check CleanupRetryCheck $case 'Cleanup target check failed' "Cleanup target check passed: $case"; $count++ }
foreach ($case in $ServiceCases) { Invoke-Check SameHostDeliveryCheck $case 'Synthetic service target check failed' "Synthetic service target check passed: $case"; $count++ }
foreach ($case in $RecoveryCases) { Invoke-Check NetworkRecoveryCheck $case 'Network recovery target check failed' "Network recovery target check passed: $case"; $count++ }
foreach ($case in $EditRecoveryCases) { Invoke-Check EditStartRecoveryCheck $case 'Edit recovery target check failed' "Edit recovery target check passed: $case"; $count++ }
Invoke-Check StartCommandIdentityCheck '' 'Start command identity check failed' 'Start command identity check passed'
$count++
Write-Output "Revocation harness: all $count checks passed"
Write-Output "Harness output: $out"
