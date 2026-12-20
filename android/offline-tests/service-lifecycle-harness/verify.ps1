[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ClassesDir,
    [string]$JavaPath = 'C:\Program Files\Android\Android Studio\jbr',
    [string]$KotlinStdlib = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$classes = (Resolve-Path -LiteralPath $ClassesDir).Path
if (-not (Test-Path -LiteralPath (Join-Path $classes 'local\lazywolf\client\vpn\LwVpnService.class'))) { throw 'Compiled LwVpnService not found.' }
if (-not $KotlinStdlib) {
    $gradleUser = if ($env:GRADLE_USER_HOME) { $env:GRADLE_USER_HOME } else { Join-Path $env:USERPROFILE '.gradle' }
    $cache = Join-Path $gradleUser 'caches\modules-2\files-2.1\org.jetbrains.kotlin\kotlin-stdlib\1.9.24'
    $matches = @(Get-ChildItem -LiteralPath $cache -Recurse -File -Filter 'kotlin-stdlib-1.9.24.jar')
    if ($matches.Count -ne 1) { throw "Expected one cached Kotlin 1.9.24 stdlib, found $($matches.Count)." }
    $KotlinStdlib = $matches[0].FullName
}
$java = Join-Path $JavaPath 'bin\java.exe'
$javac = Join-Path $JavaPath 'bin\javac.exe'
if (-not (Test-Path -LiteralPath $java) -or -not (Test-Path -LiteralPath $javac)) { throw 'JDK is unavailable.' }
$out = Join-Path ([IO.Path]::GetTempPath()) ('lazywolf-service-harness-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($out) | Out-Null
try {
    $sources = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Recurse -File -Filter '*.java' | ForEach-Object { $_.FullName })
    & $javac -encoding UTF-8 -cp "$classes;$KotlinStdlib" -d $out $sources
    if ($LASTEXITCODE -ne 0) { throw 'Fake-platform harness compilation failed.' }
    $noBackup = Join-Path $out 'no-backup'
    [IO.Directory]::CreateDirectory($noBackup) | Out-Null
    & $java -ea "-Dlazywolf.test.noBackupDir=$noBackup" -cp "$out;$classes;$KotlinStdlib" ServiceLifecycleCheck
    if ($LASTEXITCODE -ne 0) { throw 'Service lifecycle check failed.' }
} finally {
    if ((Split-Path -Parent $out) -eq ([IO.Path]::GetTempPath().TrimEnd('\')) -and (Split-Path -Leaf $out) -match '^lazywolf-service-harness-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $out -Recurse -Force
    }
}
