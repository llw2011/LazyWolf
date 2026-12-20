[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ClassesDir,
    [string]$JavaPath = 'C:\Program Files\Android\Android Studio\jbr',
    [string]$KotlinStdlib = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$classes = (Resolve-Path -LiteralPath $ClassesDir).Path
$javap = Join-Path $JavaPath 'bin\javap.exe'
$appDir = Join-Path $classes 'local\lazywolf\client'
if (-not (Test-Path -LiteralPath $javap) -or -not (Test-Path -LiteralPath $appDir)) {
    throw 'Expected javap and compiled Android application classes.'
}
$names = @(Get-ChildItem -LiteralPath $appDir -Recurse -File -Filter '*.class' |
    Sort-Object FullName | ForEach-Object {
        $relative = [IO.Path]::GetRelativePath($classes, $_.FullName)
        $relative.Substring(0, $relative.Length - '.class'.Length).Replace('\', '.')
    })
if ($names.Count -eq 0 -or $names -notcontains 'local.lazywolf.client.vpn.LwVpnService' -or
    $names -notcontains 'local.lazywolf.client.MainActivity') {
    throw 'Compiled LwVpnService is missing.'
}
# MainActivity itself and the lambda classes Kotlin generates for its methods
# (MainActivity$<method>$<n>, e.g. the consent check in
# deadSessionReconnectAllowed) are Activity code; every other class must not
# reference prepare.
$activityLambda = '^local\.lazywolf\.client\.MainActivity\$[A-Za-z_][A-Za-z0-9_]*\$[0-9]+$'
$activityNames = @($names | Where-Object { $_ -eq 'local.lazywolf.client.MainActivity' -or $_ -match $activityLambda })
$otherNames = @($names | Where-Object { $activityNames -notcontains $_ })
$otherBytecode = (& $javap -c -p -classpath $classes @otherNames 2>&1) -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'Could not disassemble application classes.' }
if ($otherBytecode -match 'android/net/VpnService\.prepare:') {
    throw 'A compiled application class outside MainActivity directly calls VpnService.prepare.'
}
$serviceBytecode = (& $javap -c -p -classpath $classes 'local.lazywolf.client.vpn.LwVpnService' 2>&1) -join "`n"
if ($LASTEXITCODE -ne 0 -or $serviceBytecode -notmatch 'android/net/VpnService\$Builder\.establish:') {
    throw 'Compiled LwVpnService does not contain the expected Builder.establish call.'
}
$activityBytecode = (& $javap -c -p -classpath $classes 'local.lazywolf.client.MainActivity' 2>&1) -join "`n"
if ($LASTEXITCODE -ne 0 -or $activityBytecode -notmatch 'android/net/VpnService\.prepare:') {
    throw 'Expected the explicit Activity connection action to retain VpnService.prepare.'
}
Write-Output 'Bytecode guard passed: only MainActivity (including its Kotlin method lambdas) references prepare; LwVpnService contains Builder.establish.'

# Run the actual compiled Service's recovery check against tiny JVM stubs.
# The substitute prepare() models a side effect; no device or system VPN runs.
if (-not $KotlinStdlib) {
    $gradleUser = if ($env:GRADLE_USER_HOME) { $env:GRADLE_USER_HOME } else { Join-Path $env:USERPROFILE '.gradle' }
    $cache = Join-Path $gradleUser 'caches\modules-2\files-2.1\org.jetbrains.kotlin\kotlin-stdlib\1.9.24'
    $matches = @(Get-ChildItem -LiteralPath $cache -Recurse -File -Filter 'kotlin-stdlib-1.9.24.jar')
    if ($matches.Count -ne 1) { throw "Expected one cached Kotlin 1.9.24 stdlib, found $($matches.Count)" }
    $KotlinStdlib = $matches[0].FullName
}
$javac = Join-Path $JavaPath 'bin\javac.exe'
$java = Join-Path $JavaPath 'bin\java.exe'
$out = Join-Path $PSScriptRoot ('build\run-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out | Out-Null
$fake = Join-Path (Split-Path -Parent $PSScriptRoot) 'revocation-harness\src\android'
# This fixture's VpnService and probe, plus the signature-only stubs
# (Configuration, Notification, ...) that LwVpnService's methods name.
$sources = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Recurse -File -Filter '*.java' | ForEach-Object { $_.FullName }) + @(
    (Join-Path $fake 'content\Context.java'), (Join-Path $fake 'content\Intent.java'),
    (Join-Path $fake 'content\ComponentName.java'), (Join-Path $fake 'os\Handler.java'),
    (Join-Path $fake 'os\Looper.java'), (Join-Path $fake 'os\ParcelFileDescriptor.java'),
    (Join-Path $fake 'net\Network.java')
)
& $javac -encoding UTF-8 -d $out @sources
if ($LASTEXITCODE -ne 0) { throw 'Could not compile fake platform fixture.' }
& $java -ea -cp "$out;$classes;$KotlinStdlib" PrepareProbe
if ($LASTEXITCODE -ne 0) { throw 'Compiled Service recovery check called fake prepare.' }
