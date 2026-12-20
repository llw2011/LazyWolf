#requires -Version 7.0
<#
.SYNOPSIS
    LazyWolf single build and verification entry point.

.DESCRIPTION
    The one command to build or check this repository. It only dispatches to
    the existing scripts under scripts\ and never deploys, installs, pushes,
    changes the firewall or touches a device.

    Targets:
      verify   go vet + go build + go test (default)
      test     go test ./... only
      console  offline console interactions (Node.js)
      console-apps-visual  headless sharing UI check against a loopback fixture
      console-layout  responsive console and dialog checks on loopback
      console-agent  real HTTPS console, headless skill download and separate reader on loopback
      website  check the homepage, download hashes and responsive layout on loopback
      notices  check reviewed licenses and declared dependencies
      distribution  offline privacy and consistency checks for the release files
      official-feed  package both signed updates and verify over loopback HTTPS
      publisher  verify the feed and enforce Windows publisher signatures
      publisher-test  offline tests for the Windows signing policy
      host-bootstrap  signed host-only setup, built before pinning the desktop download
      host-bootstrap-check  link and scan temporary generic and official desktops without signing or installing
      publisher-init  explicitly create or reuse a local signing identity (-LocalPublisher)
      desktop-update-lab  build the isolated Windows update test fixture
      relay    standalone relay server (Windows and Linux x64)
      relay-check  opt-in external acceptance binaries, no listeners started
      windows  server + desktop release binaries (scripts\build-windows.ps1)
      server   server binary only
      desktop  desktop binary only
      installer-check compile the installer script without emitting a package
      installer three-role Inno Setup package (scripts\build-installer.ps1)
      android  Android APK (scripts\build-android.ps1; -Release signs it)
      ota-key  Initialize the publisher on a first build only, never rotate a key
      ota      Sign the current desktop and Android releases for console publication
      mesh-lab Isolated host and Android tools. -TestPattern runs local fixture tests instead.
      all      windows, then android

    Go work: GOTMPDIR defaults to the repo's .gotmp, tests bind
    127.0.0.1 only, and no network proxy is used (GOPROXY=off).

.EXAMPLE
    ./build.ps1

.EXAMPLE
    ./build.ps1 -Target windows

.EXAMPLE
    ./build.ps1 -Target android -Release
#>
[CmdletBinding()]
param(
    [ValidateSet(
        'verify', 'test', 'console', 'console-apps-visual', 'console-layout', 'console-agent', 'website', 'notices', 'distribution', 'relay', 'relay-check', 'windows', 'server', 'desktop', 'installer', 'installer-check', 'host-bootstrap', 'host-bootstrap-check', 'android', 'mesh-lab', 'all', 'ota', 'ota-key', 'ota-lab', 'ota-qr', 'desktop-update-lab', 'official-feed', 'publisher', 'publisher-test', 'publisher-init')]
    [string]$Target = 'verify',

    # Passed to scripts\build-android.ps1: sign a release APK.
    [switch]$Release,
    [switch]$SignWindows,
    [switch]$LocalPublisher,
    # Only the signed website installer opts into the first-party IP lookup.
    [string]$SetupIPOrigin = '',
    # Optional exact installer URL for the signed desktop. Generic builds omit it.
    [string]$HostSetupURL = '',

    # Passed to scripts\build-android.ps1: allow Gradle network access.
    [switch]$Online,

    # Passed to scripts\build-android.ps1: build the emulator variant.
    [switch]$Emulator,
    [switch]$WindowAcceptance,

    [ValidateSet('desktop','android','both')]
    [string]$Component = 'both',
    [string]$LabRoot = '',
    # Isolated source checkouts may share the caller's existing build scratch directory.
    [string]$VerifyTempDir = '',

    # Optional Go test name expression for a focused offline regression.
    [switch]$TestVerbose,
    [string]$TestPattern = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'This build entry point requires Windows.' }
if ($LocalPublisher -and !$SignWindows -and $Target -notin 'publisher-init','publisher') {
    throw '-LocalPublisher requires a signed build, publisher-init or publisher.'
}
if ($SignWindows -and $Target -notin 'windows','desktop','server','relay','installer','host-bootstrap') {
    throw '-SignWindows requires the windows, desktop, server, relay, installer or host-bootstrap target.'
}
if ($Target -eq 'host-bootstrap' -and !$SignWindows) {
    throw 'The home host bootstrap must be signed.'
}
if ($SetupIPOrigin -and ($Target -ne 'installer' -or !$SignWindows)) {
    throw 'SetupIPOrigin is only available for a signed installer.'
}
if ($HostSetupURL -and $Target -ne 'host-bootstrap-check' -and (!$SignWindows -or $Target -notin 'desktop','windows')) {
    throw 'HostSetupURL requires a signed Windows desktop build.'
}

$repo = [IO.Path]::GetFullPath($PSScriptRoot)
$scripts = Join-Path $repo 'scripts'
if ($VerifyTempDir -and ($Target -ne 'verify' -or ![IO.Path]::IsPathFullyQualified($VerifyTempDir) -or
        !(Test-Path -LiteralPath $VerifyTempDir -PathType Container))) {
    throw 'VerifyTempDir requires verify and an existing absolute directory.'
}

function Read-ReleaseVersions([string[]]$Lines) {
    $values = @{}
    foreach ($line in $Lines) {
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        if ($line -cnotmatch '\A(installer|server|desktop|relay|android|androidCode)=([0-9.]+)\z') {
            throw 'Invalid entry in internal/version/release.properties.'
        }
        $key, $value = $Matches[1], $Matches[2]
        if ($values.ContainsKey($key)) { throw "Duplicate release key: $key." }
        if ($key -eq 'androidCode') {
            if ($value -notmatch '^[1-9][0-9]{0,9}$' -or [long]$value -gt 2100000000) { throw 'Invalid Android version code.' }
            $values[$key] = [int]$value
        } else {
            if ($value -notmatch '^(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}$' -or
                ($value.Split('.') | Where-Object { [int]$_ -gt 65535 })) { throw "Invalid $key version." }
            $values[$key] = $value
        }
    }
    if ($values.Count -ne 6) { throw 'Incomplete release versions.' }
    return $values
}

$releaseVersions = Read-ReleaseVersions (Get-Content -LiteralPath (Join-Path $repo 'internal/version/release.properties') -Encoding utf8)

function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program $($Arguments -join ' ') failed with exit code $LASTEXITCODE." }
}

# Runs Go with the repository's pinned, offline, loopback-only settings.
function Invoke-Go([string[]]$Arguments, [string]$Platform = 'windows') {
    $saved = @{}
    $names = @('GOTMPDIR', 'GOTOOLCHAIN', 'GOPROXY', 'GOSUMDB', 'GOWORK', 'GOFLAGS', 'GOOS', 'GOARCH', 'GOAMD64', 'CGO_ENABLED', 'CC')
    if ($Arguments[0] -eq 'test') { $names += @('TMP','TEMP') }
    foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
    Push-Location $repo
    try {
        $scratch = if ($VerifyTempDir) { $VerifyTempDir } else { Join-Path $repo '.gotmp' }
        $dir = [IO.Directory]::CreateDirectory($scratch)
        if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe Go scratch directory.' }
        $env:GOTMPDIR = $dir.FullName
        # Keep test workspaces outside AppData, a protected folder on Windows.
        if ($Arguments[0] -eq 'test') {
            $env:TMP = $env:GOTMPDIR
            $env:TEMP = $env:GOTMPDIR
        }
        $env:GOTOOLCHAIN = 'local'
        $env:GOPROXY = 'off'
        $env:GOSUMDB = 'off'
        $env:GOWORK = 'off'
        $env:GOFLAGS = '-mod=readonly'
        $env:GOOS = $Platform
        $env:GOARCH = 'amd64'
        $env:CGO_ENABLED = '0'
        if ($Target -eq 'mesh-lab' -and $Arguments -contains '-buildmode=pie') {
            $env:GOOS = 'android'
            $env:GOARCH = 'arm64'
            $env:CGO_ENABLED = '1'
            $env:CC = Join-Path $env:LOCALAPPDATA 'Android\Sdk\ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android28-clang.cmd'
            if (!(Test-Path -LiteralPath $env:CC -PathType Leaf)) { throw 'Android NDK compiler not found.' }
        }
        $go = (Get-Command go.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        Invoke-Checked $go $Arguments
    }
    finally {
        Pop-Location
        foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
    }
}

function Invoke-Script([string]$Name, [hashtable]$Arguments = @{}) {
    $path = Join-Path $scripts $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing build script: $path" }
    & $path @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Name failed with exit code $LASTEXITCODE." }
}

function Get-HostSetupPin([string]$URL) {
    if (!$URL) { throw 'The installer URL is required.' }
    $policy = Get-Content -LiteralPath (Join-Path $repo 'internal\hostsetup\source.go') -Raw
    $pin = [regex]::Match($policy, '(?m)^\s*(?:const\s+)?SetupURLSHA256\s*=\s*"([0-9a-f]{64})"\r?$')
    $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($URL))).ToLowerInvariant()
    if (!$pin.Success -or $digest -cne $pin.Groups[1].Value) { throw 'Unrecognized home host installer URL.' }
    return $digest
}

function Get-DesktopSetupPin($Info) {
    if (!$Info.PSObject.Properties['host_setup_url_sha256']) { return '' }
    if (!$Info.PSObject.Properties['windows_publisher'] -or $Info.windows_publisher.mode -cnotin 'local-self-signed','trusted-timestamped' -or
        $Info.git_dirty -ne $false -or $Info.host_setup_url_sha256 -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Invalid signed desktop source metadata.'
    }
    return $Info.host_setup_url_sha256
}

function Assert-ReleaseNotices([string[]]$Files = @()) {
    Invoke-Go (@('run','./tools/noticecheck') + $Files)
}

function Assert-DistributionBytes([string[]]$Files, [string]$DesktopSetupPin = '') {
    $scan = @('run', './tools/distcheck')
    if ($DesktopSetupPin) { $scan += "--desktop-setup-pin=$DesktopSetupPin" }
    try { Invoke-Go ($scan + $Files) }
    catch { throw 'Distribution check failed. See the input number and category above.' }
}

function Invoke-Android([switch]$Release, [switch]$Online, [switch]$Emulator) {
    # Named splat: a bare '-Online' string would bind to SdkPath positionally.
    $path = Join-Path $scripts 'build-android.ps1'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing build script: $path" }
    $arguments = @{}
    if ($Release) { $arguments['Release'] = $true }
    if ($Online) { $arguments['Online'] = $true }
    if ($Emulator) { $arguments['Emulator'] = $true }
    if ($WindowAcceptance) { $arguments['WindowAcceptance'] = $true }
    & $path @arguments
    if ($LASTEXITCODE -ne 0) { throw "build-android.ps1 failed with exit code $LASTEXITCODE." }
}

if ($Target -in 'verify','notices','website','installer','installer-check','host-bootstrap','android','all','windows','relay','desktop','server','distribution','ota','publisher','official-feed') {
    Assert-ReleaseNotices
}

switch ($Target) {
    'notices' { Invoke-Go @('test','./tools/noticecheck') }
    'official-feed' {
        Invoke-Script 'check-distribution.ps1' @{RequireFeed = $true}
    }
    'publisher-init' {
        & (Join-Path $scripts 'init-windows-publisher.ps1') -LocalPublisher:$LocalPublisher
    }
    'publisher' {
        Invoke-Script 'check-distribution.ps1' @{RequireFeed = $true}
        & (Join-Path $scripts 'check-windows-publisher.ps1') -LocalPublisher:$LocalPublisher
    }
    'publisher-test' {
        & (Join-Path $scripts 'test-windows-publisher.ps1')
    }
    { $_ -in 'relay','relay-check','desktop-update-lab' } {
        Invoke-Script 'build-relay.ps1' @{Product = $Target; SignWindows = $SignWindows; LocalPublisher = $LocalPublisher}
    }
    'distribution' {
        Invoke-Script 'check-distribution.ps1'
    }
    'ota-lab' {
        Invoke-Go @('run','./tools/ota-acceptance','-port','17861','-ttl','45m')
    }
    'ota-qr' {
        $labBase = [IO.Path]::GetFullPath((Join-Path $repo '.gotmp'))
        if (!$LabRoot -or (Split-Path -Parent ([IO.Path]::GetFullPath($LabRoot))) -ne $labBase -or
            (Split-Path -Leaf $LabRoot) -notmatch '^desktop-acceptance-ota-[A-Za-z0-9-]+$') { throw 'Invalid test root' }
        Invoke-Go @('run','./tools/claim-qr-viewer','-root',$LabRoot)
    }
    'ota-key' {
        Invoke-Go @('run','./tools/otapack','init')
    }
    'ota' {
        foreach ($part in @('desktop','android')) {
            if ($Component -ne 'both' -and $Component -ne $part) { continue }
            $parent = Join-Path $repo "artifacts\releases\$part"
            $builds = @(Get-ChildItem -LiteralPath $parent -Directory)
            if ($builds.Count -ne 1 -or ($builds[0].Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Expected one local $part release" }
            $dir = $builds[0].FullName
            $v = $builds[0].Name
            if ($v -cne $releaseVersions[$part]) { throw "OTA input differs from release.properties for $part." }
            $info = Get-Content -LiteralPath (Join-Path $dir 'build-info.json') -Raw | ConvertFrom-Json
            if ($part -eq 'desktop') {
                $product = 'windows-amd64'
                $file = "lazywolf-desktop-$v-windows-amd64.exe"
                $artifact = @($info.binaries | Where-Object { $_.component -eq 'desktop' -and $_.file -eq $file -and $_.version -eq $v })
                if ($artifact.Count -ne 1) { throw 'Unexpected Windows build' }
                $digest = $artifact[0].sha256
                $code = '0'
            } else {
                $product = 'android-arm64'
                $file = "lazywolf-$v.apk"
                if ($info.version -ne $v -or $info.version_code -ne $releaseVersions.androidCode) { throw 'Unexpected Android build' }
                $digest = $info.apk_sha256
                $code = [string]$info.version_code
            }
            $inputFile = Get-Item -LiteralPath (Join-Path $dir $file)
            if (($inputFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $inputFile.FullName).Hash -ne $digest) { throw 'Unexpected artifact' }
            $setupPin = if ($part -eq 'desktop') { Get-DesktopSetupPin $info } else { '' }
            Assert-ReleaseNotices @($inputFile.FullName)
            Assert-DistributionBytes @($inputFile.FullName) -DesktopSetupPin $setupPin
            Invoke-Go @('run','./tools/otapack',$product,$v,$code,$inputFile.FullName,$digest)
        }
    }
    'verify' {
        Write-Host '== go vet ==' -ForegroundColor Cyan
        Invoke-Go @('vet', './...')
        Write-Host '== go build ==' -ForegroundColor Cyan
        Invoke-Go @('build', './...')
        Write-Host '== go test ==' -ForegroundColor Cyan
        Invoke-Go @('test', './...')
        Write-Host 'verify: OK' -ForegroundColor Green
    }
    'console' {
        $node = (Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        $tests = @(Get-ChildItem -LiteralPath $scripts -Filter 'console-*-test.mjs' -File | Sort-Object Name | ForEach-Object { $_.FullName })
        if (-not $tests.Count) { throw 'No offline console tests found.' }
        Invoke-Checked $node (@('--test') + $tests)
        Write-Host 'console: OK' -ForegroundColor Green
    }
    'website' {
        $node = (Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        Invoke-Checked $node @((Join-Path $scripts 'website-test.mjs'))
        Write-Host 'website: OK' -ForegroundColor Green
    }
    'console-agent' {
        $previous = $env:LAZYWOLF_AGENT_FIXTURE
        try {
            $env:LAZYWOLF_AGENT_FIXTURE = '1'
            Invoke-Go @('test','-count=1','-v','-run','^TestAgentSkillBrowser$','./internal/console')
        } finally {
            $env:LAZYWOLF_AGENT_FIXTURE = $previous
        }
    }
    'console-layout' {
        $node = (Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        Invoke-Checked $node @((Join-Path $scripts 'console-visual-d1d2.mjs'), '--layout')
        Write-Host 'console-layout: OK' -ForegroundColor Green
    }
    'console-apps-visual' {
        $node = (Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        Invoke-Checked $node @((Join-Path $scripts 'console-visual-d1d2.mjs'), '--apps')
        Write-Host 'console-apps-visual: OK' -ForegroundColor Green
    }
    'test' {
        if ($TestPattern) {
            $testArgs = @('test', '-count=1', '-run', $TestPattern)
            if ($TestVerbose) { $testArgs += '-v' }
            # Real Chromium fixtures share the host. Keep startup contention out of per-window timeouts.
            if ($env:LAZYWOLF_BROWSER_FIXTURES -eq '1') { $testArgs += @('-p', '1') }
            Invoke-Go ($testArgs + './...')
        } else {
            Invoke-Go @('test', './...')
        }
        Write-Host 'test: OK' -ForegroundColor Green
    }
    'mesh-lab' {
        if ($TestPattern) {
            $testArgs = @('test', '-tags=meshlab', '-count=1', '-run', $TestPattern)
            if ($TestVerbose) { $testArgs += '-v' }
            Invoke-Go ($testArgs + './tools/mesh-lab')
            break
        }
        # Isolated diagnostics use a separate output, never replace the user's clients.
        $out = Join-Path $repo 'artifacts\releases\mesh-lab\1'
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        $pc = Join-Path $out 'lazywolf-mesh-lab-1-windows-amd64.exe'
        $phone = Join-Path $out 'lazywolf-mesh-lab-1-android-arm64'
        Invoke-Go @('build', '-trimpath', '-tags=meshlab', '-o', $pc, './tools/mesh-lab')
        Invoke-Go @('build', '-trimpath', '-tags=meshlab', '-buildmode=pie', '-ldflags', '-s -w -extldflags=-Wl,-z,max-page-size=16384', '-o', $phone, './tools/mesh-lab')
        # Run with the explicit TestRefreshMobileUDPLoopback selector on a test device.
        # This builds only. No device is selected and no network switch is touched.
        $udpCheck = Join-Path $out 'lazywolf-udp-test-1-android-arm64'
        Invoke-Go @('test', '-c', '-trimpath', '-buildmode=pie', '-ldflags', '-s -w -extldflags=-Wl,-z,max-page-size=16384', '-o', $udpCheck, './internal/tunnel')
        # Exercise the actual pinned mobile window transport against a loopback TLS fixture.
        $windowCheck = Join-Path $out 'lazywolf-window-test-1-android-arm64'
        Invoke-Go @('test', '-c', '-trimpath', '-buildmode=pie', '-ldflags', '-s -w -extldflags=-Wl,-z,max-page-size=16384', '-o', $windowCheck, './mobile/lwmobile')
        $hashes = Get-FileHash -Algorithm SHA256 -LiteralPath $pc, $phone, $udpCheck, $windowCheck | ForEach-Object {
            $_.Hash.ToLowerInvariant() + '  ' + (Split-Path $_.Path -Leaf)
        }
        $hashes | Set-Content -LiteralPath (Join-Path $out 'SHA256SUMS.txt') -Encoding ascii
        @{component='mesh-lab'; version='1'; commit=(git -C $repo rev-parse HEAD); built_utc=[DateTime]::UtcNow.ToString('o'); files=$hashes} |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $out 'build-info.json') -Encoding utf8
        Write-Host 'mesh-lab: OK'
    }
    'host-bootstrap-check' {
        $pin = Get-HostSetupPin $HostSetupURL
        $base = [IO.Directory]::CreateDirectory((Join-Path $repo '.gotmp'))
        if ($base.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected Go temp directory.' }
        $stage = Join-Path $base.FullName ('host-setup-' + [guid]::NewGuid().ToString('N'))
        $exe = Join-Path $stage 'lazywolf-desktop-0.0.1-windows-amd64.exe'
        New-Item -ItemType Directory -Path $stage | Out-Null
        try {
            Invoke-Go @('build','-trimpath','-ldflags','-H=windowsgui','-o',$exe,'./cmd/lazywolf-desktop')
            Assert-DistributionBytes @($exe)
            $flags = "-H=windowsgui -X lazywolf/internal/hostsetup.officialURL=$HostSetupURL"
            try { Invoke-Go @('build','-trimpath','-ldflags',$flags,'-o',$exe,'./cmd/lazywolf-desktop') }
            catch { throw 'Unable to link the official desktop fixture.' }
            Assert-DistributionBytes @($exe) -DesktopSetupPin $pin
            Write-Host 'host-bootstrap-check: OK'
        } finally {
            if ((Get-Item -LiteralPath $stage -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected staging link.' }
            if (Test-Path -LiteralPath $exe -PathType Leaf) { Remove-Item -LiteralPath $exe }
            [IO.Directory]::Delete($stage, $false)
        }
    }
    'windows' {
        Invoke-Script 'build-windows.ps1' @{SignWindows = $SignWindows; LocalPublisher = $LocalPublisher; HostSetupURL = $HostSetupURL}
    }
    'server' {
        Invoke-Script 'build-windows.ps1' @{ServerOnly = $true; SignWindows = $SignWindows; LocalPublisher = $LocalPublisher}
    }
    'desktop' {
        Invoke-Script 'build-windows.ps1' @{DesktopOnly = $true; SignWindows = $SignWindows; LocalPublisher = $LocalPublisher; HostSetupURL = $HostSetupURL}
    }
    'installer-check' {
        $iscc = 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
        $source = Join-Path $repo 'installer\lazywolf-server.iss'
        # Compile Pascal and check sections with inert inputs. /O- emits no setup.
        $check = @('/O-','/DMyAppVersion=0.0.0','/DDesktopVersion=0.0.0',
            "/DSourceExe=$source","/DSourceDesktopExe=$source","/DSourceRelayExe=$source",
            "/DOutputDir=$repo\.gotmp",$source)
        Invoke-Checked $iscc $check
        # Check the signed installer and uninstaller directives without a signing key or output.
        Invoke-Checked $iscc (@('/DSetupIPOrigin=https://site.example:8443','/DLazyWolfSignWindows','/SLazyWolfPublisher=$qC:\Windows\System32$q $f') + $check)
        Invoke-Checked $iscc @('/O-','/DMyAppVersion=0.0.0','/DHostBootstrap','/DLazyWolfSignWindows',
            '/SLazyWolfPublisher=$qC:\Windows\System32$q $f',"/DSourceExe=$source","/DOutputDir=$repo\.gotmp",$source)
    }
    'host-bootstrap' {
        Invoke-Script 'build-installer.ps1' @{HostBootstrap = $true; SignWindows = $true; LocalPublisher = $LocalPublisher}
    }
    'installer' {
        Invoke-Script 'build-installer.ps1' @{SignWindows = $SignWindows; LocalPublisher = $LocalPublisher; SetupIPOrigin = $SetupIPOrigin}
    }
    'android' {
        Invoke-Android -Release:$Release -Online:$Online -Emulator:$Emulator
    }
    'all' {
        Invoke-Script 'build-windows.ps1'
        Invoke-Android -Release:$Release -Online:$Online -Emulator:$Emulator
    }
}
