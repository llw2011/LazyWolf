#requires -Version 7.0
# Package an isolated payload for each of the three Windows roles.
# Usage: from repo root via ./build.ps1 -Target installer
param(
    [switch]$HostBootstrap,
    [switch]$SignWindows,
    [switch]$LocalPublisher,
    [string]$SetupIPOrigin = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$desktopVersion = $releaseVersions.desktop
$serverVersion = $releaseVersions.server
$relayVersion = $releaseVersions.relay
$Version = if ($HostBootstrap) { $serverVersion } else { $releaseVersions.installer }
if ($HostBootstrap -and (!$SignWindows -or $SetupIPOrigin)) {
    throw 'The host bootstrap requires a signed matching server and no public lookup origin.'
}
$repo = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $repo 'go.mod'))) {
    throw "Not the LazyWolf repo root: $repo"
}

$iscc = 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
$originOptions = @()
$originDigest = ''
if ($SetupIPOrigin) {
    # Validate against the helper's own pin. The origin is not an update,
    # relay, login or invitation endpoint. Generic builds receive no value.
    $policy = Get-Content -LiteralPath (Join-Path $repo 'cmd\lazywolf\setup_source_windows.go') -Raw
    $pin = [regex]::Match($policy, '(?m)^const setupOriginSHA256 = "([0-9a-f]{64})"\r?$')
    $originDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($SetupIPOrigin))).ToLowerInvariant()
    if (!$SignWindows -or !$pin.Success -or $SetupIPOrigin -cnotmatch '\Ahttps://[a-z0-9.-]+:[0-9]{1,5}\z' -or
        $originDigest -cne $pin.Groups[1].Value) { throw 'Unknown official IP lookup origin.' }
    $originOptions = @("/DSetupIPOrigin=$SetupIPOrigin")
}
if (-not (Test-Path -LiteralPath $iscc)) {
    throw "Inno Setup 6 not found: $iscc"
}

function Assert-InstallerPath([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.LinkType) {
        throw "Unexpected file type or linked installer path: $Path"
    }
}

$tmp = Join-Path $repo '.gotmp'
$releasesRoot = Join-Path $repo 'artifacts\releases'
$component = if ($HostBootstrap) { 'host-bootstrap' } else { 'installer' }
$setupStem = if ($HostBootstrap) { 'LazyWolf-Setup-Host' } else { 'LazyWolf-Setup' }
$installerRoot = Join-Path $releasesRoot $component
$outDir = Join-Path $installerRoot $Version
Assert-InstallerPath (Join-Path $repo 'artifacts') $true
Assert-InstallerPath $releasesRoot $true
if (!$HostBootstrap) {
    $desktopRoot = Join-Path $releasesRoot 'desktop'
    $desktopDir = Join-Path $desktopRoot $desktopVersion
    $desktopName = "lazywolf-desktop-$desktopVersion-windows-amd64.exe"
    $desktopExe = Join-Path $desktopDir $desktopName
    $desktopHint = "Expected one clean desktop $desktopVersion release. Run ./build.ps1 -Target desktop first."
    foreach ($dir in @($desktopRoot, $desktopDir)) {
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw $desktopHint }
        Assert-InstallerPath $dir $true
    }
    if (@(Get-ChildItem -LiteralPath $desktopRoot -Force).Count -ne 1) { throw $desktopHint }
    foreach ($file in @($desktopName, 'build-info.json', 'SHA256SUMS.txt')) {
        $path = Join-Path $desktopDir $file
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw $desktopHint }
        Assert-InstallerPath $path $false
    }
    if (@(Get-ChildItem -LiteralPath $desktopDir -Filter '*.exe' -Force).Count -ne 1) { throw $desktopHint }

    $relayRoot = Join-Path $releasesRoot 'relay'
    $relayDir = Join-Path $relayRoot $relayVersion
    $relayName = "lazywolf-relay-$relayVersion-windows-amd64.exe"
    $relayExe = Join-Path $relayDir $relayName
    $relayHint = 'Build the matching relay first with ./build.ps1 -Target relay.'
    foreach ($dir in @($relayRoot, $relayDir)) {
        if (!(Test-Path -LiteralPath $dir -PathType Container)) { throw $relayHint }
        Assert-InstallerPath $dir $true
    }
    foreach ($file in @($relayName, 'build-info.json','SHA256SUMS.txt')) {
        Assert-InstallerPath (Join-Path $relayDir $file) $false
    }
}
function Read-RelayRelease([IO.FileStream]$Stream) {
    $info = Get-Content -LiteralPath (Join-Path $relayDir 'build-info.json') -Raw | ConvertFrom-Json
    $record = @($info.files | Where-Object { $_.file -ceq $relayName })
    $digest = (Get-FileHash -LiteralPath $relayExe -Algorithm SHA256).Hash
    $sums = @(Get-Content -LiteralPath (Join-Path $relayDir 'SHA256SUMS.txt'))
    if ($info.version -ne $relayVersion -or $info.component -ne 'relay' -or $info.files.Count -ne 2 -or
        $info.commit -notmatch '^(?:[0-9a-f]{40}|[0-9a-f]{64})$' -or $info.dirty -ne $false -or $record.Count -ne 1 -or
        $record[0].sha256 -ne $digest -or $sums -notcontains "$digest  $relayName") { throw $relayHint }
    $pe = [System.Reflection.PortableExecutable.PEReader]::new($Stream, [System.Reflection.PortableExecutable.PEStreamOptions]::LeaveOpen)
    try {
        if ($pe.PEHeaders.CoffHeader.Machine -ne 'Amd64' -or $pe.PEHeaders.PEHeader.Subsystem -ne 'WindowsGui') {
            throw 'Relay payload must be an x64 Windows GUI executable.'
        }
    } finally { $pe.Dispose() }
    return [pscustomobject]@{ Hash = $digest; Commit = $info.commit }
}

# Keep all payloads open without write/delete sharing while ISCC reads them.
# A desktop rebuild must not silently substitute a different binary.
function Read-DesktopRelease([IO.FileStream]$Stream) {
    $info = Get-Content -LiteralPath (Join-Path $desktopDir 'build-info.json') -Raw | ConvertFrom-Json
    $sums = @(Get-Content -LiteralPath (Join-Path $desktopDir 'SHA256SUMS.txt') | Where-Object { $_ -notmatch '^#' })
    $hash = (Get-FileHash -LiteralPath $desktopExe -Algorithm SHA256).Hash
    if ($info.schema -ne 1 -or $info.target -ne 'windows/amd64' -or $info.git_dirty -ne $false -or
        $info.git_commit -notmatch '^(?:[0-9a-f]{40}|[0-9a-f]{64})$' -or $info.embedded_commit -ne $info.git_commit -or
        @($info.binaries).Count -ne 1 -or $sums.Count -ne 1 -or $sums[0] -ne "$hash  $desktopName") {
        throw $desktopHint
    }
    $binary = $info.binaries[0]
    if ($binary.component -ne 'desktop' -or $binary.version -ne $desktopVersion -or $binary.file -cne $desktopName -or
        $binary.subsystem -ne 'windows-gui' -or $binary.bytes -ne $Stream.Length -or $binary.sha256 -ne $hash) {
        throw "Desktop binary does not match its build manifest. $desktopHint"
    }
    $pe = [System.Reflection.PortableExecutable.PEReader]::new($Stream, [System.Reflection.PortableExecutable.PEStreamOptions]::LeaveOpen)
    try {
        $resource = [Diagnostics.FileVersionInfo]::GetVersionInfo($desktopExe)
        if ($pe.PEHeaders.CoffHeader.Machine -ne 'Amd64' -or $pe.PEHeaders.PEHeader.Subsystem -ne 'WindowsGui' -or
            $resource.FileVersion -ne $desktopVersion -or $resource.ProductVersion -ne $desktopVersion -or
            $resource.FileVersionRaw.ToString() -ne "$desktopVersion.0" -or $resource.ProductVersionRaw.ToString() -ne "$desktopVersion.0" -or
            $resource.ProductName -ne '懒狼 LazyWolf' -or $resource.OriginalFilename -ne 'lazywolf-desktop.exe') {
            throw "Unexpected desktop executable or version resources. $desktopHint"
        }
    } finally { $pe.Dispose() }
    return [pscustomobject]@{ Hash = $hash; Commit = $info.git_commit; SetupPin = (Get-DesktopSetupPin $info) }
}

# Refuse to remove unknown files, directory links or an incomplete release.
function Get-PreviousInstaller {
    Assert-InstallerPath $installerRoot $true
    foreach ($previous in @(Get-ChildItem -LiteralPath $installerRoot -Force)) {
        Assert-InstallerPath $previous.FullName $true
        if ($previous.Name -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or $previous.Parent.FullName -ne $installerRoot) {
            throw 'Unexpected installer release directory.'
        }
        $files = @(Get-ChildItem -LiteralPath $previous.FullName -Force)
        $allowed = @("$setupStem-$($previous.Name).exe", 'build-info.json', 'SHA256SUMS.txt')
        if ($files.Count -ne $allowed.Count) { throw 'Unexpected installer directory contents.' }
        foreach ($file in $files) {
            Assert-InstallerPath $file.FullName $false
            if ($file.Name -notin $allowed) { throw 'Unexpected file in installer directory.' }
        }
        $previous
    }
}

function Remove-PreviousInstaller([IO.DirectoryInfo]$Previous) {
    Assert-InstallerPath $installerRoot $true
    Assert-InstallerPath $Previous.FullName $true
    foreach ($name in @("$setupStem-$($Previous.Name).exe", 'build-info.json', 'SHA256SUMS.txt')) {
        $path = Join-Path $Previous.FullName $name
        Assert-InstallerPath $path $false
        Remove-Item -LiteralPath $path -Force -Confirm:$false
    }
    [IO.Directory]::Delete($Previous.FullName)
    Write-Host "Previous installer $($Previous.Name) removed."
}

$commit = (git -C $repo rev-parse HEAD).Trim()
if ($LASTEXITCODE -or $commit -notmatch '^(?:[0-9a-f]{40}|[0-9a-f]{64})$') { throw 'Cannot identify the installer revision.' }
$dirty = @(git -C $repo status --porcelain=v1 --untracked-files=normal)
if ($LASTEXITCODE) { throw 'Cannot check repository status.' }
if ($SignWindows) {
    if ($dirty.Count) { throw 'Windows publisher signing requires a clean working tree.' }
    . (Join-Path $PSScriptRoot 'windows-publisher.ps1')
    $publisher = Get-WindowsPublisher -Signing -LocalPublisher:$LocalPublisher
}
if ($dirty.Count) { $commit += '+dirty' }

$iss = Join-Path $repo 'installer\lazywolf-server.iss'
Assert-InstallerPath $iss $false
$inputScript = Get-Content -LiteralPath $iss -Raw
foreach ($macro in @('SourceExe', 'SourceDesktopExe','SourceRelayExe')) {
    if ($inputScript -notmatch ('(?m)^\s*Source:\s*"\{#' + $macro + '\}"')) {
        throw "Installer is missing its $macro payload."
    }
}
foreach ($dir in @($tmp, $installerRoot)) {
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    Assert-InstallerPath $dir $true
}

# Always package the verified images, even for an unsigned local build.
$buildDir = Join-Path $tmp ('installer-' + [guid]::NewGuid().ToString('N'))
$stagingDir = Join-Path $buildDir $Version
$setupName = "$setupStem-$Version.exe"
$setupPath = Join-Path $stagingDir $setupName
$relayStream = $desktopStream = $serverStream = $null
New-Item -ItemType Directory -Path $buildDir | Out-Null
Push-Location -LiteralPath $repo
try {
    New-Item -ItemType Directory -Path $stagingDir | Out-Null
    $roleOptions = @('/DHostBootstrap')
    $setupPin = ''
    if (!$HostBootstrap) {
        $relayStream = [IO.File]::OpenRead($relayExe)
        $relay = Read-RelayRelease $relayStream
        $desktopStream = [IO.File]::OpenRead($desktopExe)
        $desktop = Read-DesktopRelease $desktopStream
        if ($desktop.SetupPin -and !$originDigest) {
            throw 'Generic installers require a desktop built without HostSetupURL.'
        }
        $setupPin = $desktop.SetupPin
        $roleOptions = @("/DSourceDesktopExe=$desktopExe", "/DSourceRelayExe=$relayExe", "/DDesktopVersion=$desktopVersion")
        Write-Host "Using desktop $desktopVersion ($($desktop.Commit)), SHA256 $($desktop.Hash)"
    }
    $signOptions = @()
    $serverRoot = Join-Path $releasesRoot 'server'
    $serverDir = Join-Path $serverRoot $serverVersion
    $serverName = "lazywolf-$serverVersion-windows-amd64.exe"
    foreach ($dir in @($serverRoot,$serverDir)) { Assert-InstallerPath $dir $true }
    foreach ($file in @($serverName,'build-info.json','SHA256SUMS.txt')) {
        Assert-InstallerPath (Join-Path $serverDir $file) $false
    }
    $exeOut = Join-Path $serverDir $serverName
    if ($SignWindows) {
        $signOptions = @('/DLazyWolfSignWindows', (Get-InstallerSignTool $publisher))
    }
    Assert-InstallerPath $exeOut $false
    $serverStream = [IO.File]::OpenRead($exeOut)
    if (!$serverStream.Length) { throw 'Embedded server executable is empty.' }
    $serverHash = (Get-FileHash -LiteralPath $exeOut -Algorithm SHA256).Hash
    $info = Get-Content -LiteralPath (Join-Path $serverDir 'build-info.json') -Raw | ConvertFrom-Json
    $sums = @(Get-Content -LiteralPath (Join-Path $serverDir 'SHA256SUMS.txt'))
    $binary = $info.binaries[0]
    if ($info.git_dirty -ne $false -or $info.git_commit -cnotmatch '^(?:[a-f0-9]{40}|[a-f0-9]{64})$' -or
        $info.embedded_commit -cne $info.git_commit -or ($HostBootstrap -and $info.git_commit -cne $commit) -or
        $info.target -ne 'windows/amd64' -or $info.binaries.Count -ne 1 -or $binary.component -ne 'server' -or
        $binary.version -ne $serverVersion -or $binary.file -cne $serverName -or $binary.bytes -ne $serverStream.Length -or
        $binary.sha256 -ne $serverHash -or $sums -notcontains "$serverHash  $serverName") {
        throw 'Expected a verified Windows server matching its build manifest.'
    }
    $payloads = @($exeOut)
    if (!$HostBootstrap) { $payloads += @($desktopExe, $relayExe) }
    if ($SignWindows -and !$HostBootstrap) {
        . (Join-Path $PSScriptRoot 'installer-provenance.ps1')
        Assert-InstallerProvenance $commit server $serverVersion $info.git_commit $serverHash
        Assert-InstallerProvenance $commit desktop $desktopVersion $desktop.Commit $desktop.Hash
        Assert-InstallerProvenance $commit relay $relayVersion $relay.Commit $relay.Hash
    }
    if ($SignWindows) {
        foreach ($payload in $payloads) { Assert-WindowsPublisher $payload $publisher }
    }

    # Check all locked images before Inno compresses them into the installer.
    Assert-ReleaseNotices $payloads
    Assert-DistributionBytes $payloads -DesktopSetupPin $setupPin
    Write-Host "Compiling $component $Version..."
    & $iscc @signOptions @originOptions @roleOptions @(
        "/DMyAppVersion=$Version",
        "/DSourceExe=$exeOut",
        "/DOutputDir=$stagingDir",
        $iss
    )
    if ($LASTEXITCODE -ne 0) { throw "ISCC failed: $LASTEXITCODE" }

    Assert-InstallerPath $stagingDir $true
    Assert-InstallerPath $setupPath $false
    if (@(Get-ChildItem -LiteralPath $stagingDir -Force).Count -ne 1 -or !(Get-Item -LiteralPath $setupPath).Length) {
        throw 'Unexpected installer output.'
    }
    if ($SignWindows) { Assert-WindowsPublisher $setupPath $publisher }
    Assert-DistributionBytes @($setupPath)
    $hash = (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash
    $manifest = [ordered]@{
        version = $Version
        commit = $commit
        setup = $setupName
        setupIPOriginSHA256 = $originDigest
        sha256 = $hash
        builtAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
        serverVersion = $serverVersion
        serverCommit = $info.git_commit
        serverExeSha256 = $serverHash
    }
    if ($HostBootstrap) {
        $manifest['component'] = $component
    } else {
        $manifest['relayVersion'] = $relayVersion
        $manifest['relayCommit'] = $relay.Commit
        $manifest['relayExeSha256'] = $relay.Hash
        $manifest['desktopVersion'] = $desktopVersion
        $manifest['desktopCommit'] = $desktop.Commit
        $manifest['desktopExeSha256'] = $desktop.Hash
    }
    if ($SignWindows) { $manifest['windows_publisher'] = Get-PublisherRecord $publisher }
    $utf8 = [Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText((Join-Path $stagingDir 'build-info.json'), (($manifest | ConvertTo-Json) + "`n"), $utf8)
    [IO.File]::WriteAllText((Join-Path $stagingDir 'SHA256SUMS.txt'), "$hash  $setupName`n", $utf8)

    # Publish a complete directory. Verify every older release before removing
    # anything. On version changes, publish first so a failed move loses nothing.
    $previous = @(Get-PreviousInstaller)
    foreach ($old in $previous) {
        if ($old.Name -eq $Version) { Remove-PreviousInstaller $old }
    }
    if ((Split-Path -Parent $stagingDir) -ne $buildDir -or (Split-Path -Parent $outDir) -ne $installerRoot -or
        (Test-Path -LiteralPath $outDir)) { throw 'Unexpected installer publication paths.' }
    Move-Item -LiteralPath $stagingDir -Destination $outDir
    foreach ($old in $previous) {
        if ($old.Name -ne $Version) { Remove-PreviousInstaller $old }
    }
    Write-Host "Installer ready: $(Join-Path $outDir $setupName)"
    Write-Host "SHA256: $hash"
} finally {
    if ($relayStream) { $relayStream.Dispose() }
    if ($serverStream) { $serverStream.Dispose() }
    if ($desktopStream) { $desktopStream.Dispose() }
    Pop-Location
    Assert-InstallerPath $tmp $true
    Assert-InstallerPath $buildDir $true
    if (Test-Path -LiteralPath $stagingDir -PathType Container) {
        Assert-InstallerPath $stagingDir $true
        if (@(Get-ChildItem -LiteralPath $stagingDir -Force).Count -eq 0) { [IO.Directory]::Delete($stagingDir) }
    }
    if (@(Get-ChildItem -LiteralPath $buildDir -Force).Count -eq 0) { [IO.Directory]::Delete($buildDir) }
}
