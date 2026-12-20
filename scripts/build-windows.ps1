#requires -Version 7.0
[CmdletBinding(DefaultParameterSetName = 'All')]
param(
    [Parameter(ParameterSetName = 'Desktop')][switch]$DesktopOnly,
    [Parameter(ParameterSetName = 'Server')][switch]$ServerOnly,
    [switch]$SignWindows,
    [switch]$LocalPublisher,
    [string]$HostSetupURL = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'This build script requires Windows.' }

$repo = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$setupPin = ''
if ($HostSetupURL) {
    if (!$SignWindows -or $ServerOnly) { throw 'Only signed desktop builds can include the home host installer URL.' }
    $setupPin = Get-HostSetupPin $HostSetupURL
}
$serverVersion = $releaseVersions.server
$desktopVersion = $releaseVersions.desktop
$go = (Get-Command go.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$git = (Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
# All compiled products go to artifacts\releases.
# Each component and version owns one directory:
#   artifacts\releases\server\<version>\   lazywolf-<version>-windows-amd64.exe
#   artifacts\releases\desktop\<version>\  lazywolf-desktop-<version>-windows-amd64.exe
# each with its own build-info.json and SHA256SUMS.txt.
# The build itself happens in a staging directory under .gotmp and is only
# published after every check passed. Earlier builds of the same component
# are removed; previous builds are not kept (no archive).
$releasesRoot = Join-Path $repo 'artifacts\releases'
$runID = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$stagingDir = Join-Path $repo ('.gotmp\windows-release-' + $runID)
$envNames = @('GOTMPDIR', 'GOTOOLCHAIN', 'GOPROXY', 'GOSUMDB', 'GOWORK', 'GOFLAGS', 'GOOS', 'GOARCH', 'GOAMD64', 'CGO_ENABLED')
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Build command failed with exit code $LASTEXITCODE." }
}

function Read-Checked([string]$Program, [string[]]$Arguments) {
    $result = @(& $Program @Arguments)
    if ($LASTEXITCODE -ne 0) { throw "Build metadata command failed with exit code $LASTEXITCODE." }
    return $result
}

function Assert-NotLink([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Build input or output path is a link; refusing to follow it.'
        }
    }
}

function Remove-PreviousRelease([string]$ComponentRoot) {
    # Only the newest build of each component is kept: every earlier version
    # directory of this component is removed before the new build is published.
    if (-not (Test-Path -LiteralPath $ComponentRoot -PathType Container)) { return }
    Assert-NotLink $ComponentRoot
    $part = Split-Path -Leaf $ComponentRoot
    if ($part -notin 'desktop','server' -or (Split-Path -Parent $ComponentRoot) -ne $releasesRoot) {
        throw 'Unexpected release location.'
    }
    $entries = @(Get-ChildItem -LiteralPath $ComponentRoot -Force)
    $prefix = if ($part -eq 'desktop') { 'lazywolf-desktop' } else { 'lazywolf' }
    $checked = @{}
    foreach ($previous in $entries) {
        Assert-NotLink $previous.FullName
        if (!$previous.PSIsContainer -or $previous.Name -notmatch '^\d+\.\d+\.\d+$') { throw 'Unknown release folder.' }
        $expected = @('build-info.json','SHA256SUMS.txt',"$prefix-$($previous.Name)-windows-amd64.exe")
        if ($part -eq 'desktop') { $expected += 'windows-amd64.lwupdate' }
        $checked[$previous.Name] = @(Get-ChildItem -LiteralPath $previous.FullName -Force)
        foreach ($nested in $checked[$previous.Name]) {
            Assert-NotLink $nested.FullName
            if ($nested.PSIsContainer -or $nested.Name -cnotin $expected) { throw 'Unknown release file.' }
        }
    }
    foreach ($previous in $entries) {
        Assert-NotLink $previous.FullName
        foreach ($file in $checked[$previous.Name]) {
            Assert-NotLink $file.FullName
            if (!(Test-Path -LiteralPath $file.FullName -PathType Leaf)) { throw 'Release file changed.' }
            Remove-Item -LiteralPath $file.FullName -Force
        }
        [IO.Directory]::Delete($previous.FullName,$false)
        Write-Host "Previous $($previous.Name) build removed from: $ComponentRoot"
    }
}

function Get-SourceFingerprint {
    # These are source inputs only. Never enumerate config, runtime data,
    # signing keys or unrelated workspace directories. Walk each directory
    # explicitly so links are rejected before descending into them.
    $files = [Collections.Generic.List[string]]::new()
    $pending = [Collections.Generic.Stack[string]]::new()
    foreach ($relative in @('go.mod', 'go.sum', 'licenses.go', 'LICENSE', 'THIRD-PARTY-NOTICES.txt', 'LICENSES\reviewed.sha256.txt', 'scripts\build-windows.ps1', 'scripts\windows-publisher.ps1', 'scripts\verify-local-image.ps1')) {
        $path = Join-Path $repo $relative
        Assert-NotLink $path
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'A required source input is missing.' }
        $files.Add($path)
    }
    foreach ($relative in @('cmd', 'internal')) { $pending.Push((Join-Path $repo $relative)) }
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        Assert-NotLink $directory
        foreach ($item in @(Get-ChildItem -LiteralPath $directory -Force)) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A source input is a link.' }
            if ($item.PSIsContainer) { $pending.Push($item.FullName) } elseif ($item.Name -like 'rsrc_windows_*.syso') { } else { $files.Add($item.FullName) }
        }
    }
    $lines = foreach ($path in @($files | Sort-Object -Unique)) {
        $relative = [IO.Path]::GetRelativePath($repo, $path).Replace('\', '/')
        "$relative`t$((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash)"
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
    return [ordered]@{ sha256 = $hash; files = $lines.Count }
}

Push-Location $repo
try {
    $env:GOTMPDIR = Join-Path $repo '.gotmp'
    $env:GOTOOLCHAIN = 'local'
    $env:GOPROXY = 'off'
    $env:GOSUMDB = 'off'
    $env:GOWORK = 'off'
    $env:GOFLAGS = '-mod=readonly'
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:GOAMD64 = 'v1'
    $env:CGO_ENABLED = '0'

    $commit = (Read-Checked $git @('rev-parse', 'HEAD') | Out-String).Trim()
    if ($commit -notmatch '^(?:[0-9a-f]{40}|[0-9a-f]{64})$') { throw 'Cannot identify the source commit.' }
    $statusBefore = @(Read-Checked $git @('status', '--porcelain=v1', '--untracked-files=normal'))
    $dirty = $statusBefore.Count -gt 0
    if ($SignWindows) {
        if ($dirty) { throw 'Windows publisher signing requires a clean working tree.' }
        . (Join-Path $PSScriptRoot 'windows-publisher.ps1')
        $publisher = Get-WindowsPublisher -Signing -LocalPublisher:$LocalPublisher
    }
    $commitLabel = $commit
    if ($dirty) { $commitLabel += '+dirty' }
    $goVersion = (Read-Checked $go @('version') | Out-String).Trim()
    $sourceBefore = Get-SourceFingerprint

    foreach ($directory in @((Join-Path $repo 'artifacts'), $releasesRoot, $env:GOTMPDIR)) {
        Assert-NotLink $directory
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
            New-Item -ItemType Directory -Path $directory | Out-Null
        }
    }
    # The invocation builds into its own staging directory. Nothing under bin
    # is replaced, removed, installed or executed.
    if (Test-Path -LiteralPath $stagingDir) { throw 'Staging directory already exists; refusing to reuse it.' }
    New-Item -ItemType Directory -Path $stagingDir | Out-Null

    $builds = @(
        @{ name = 'server'; version = $serverVersion; package = './cmd/lazywolf'; subsystem = 'console'; file = "lazywolf-$serverVersion-windows-amd64.exe" },
        @{ name = 'desktop'; version = $desktopVersion; package = './cmd/lazywolf-desktop'; subsystem = 'windows-gui'; file = "lazywolf-desktop-$desktopVersion-windows-amd64.exe" }
    )
    if ($DesktopOnly) { $builds = @($builds | Where-Object { $_.name -eq 'desktop' }) }
    if ($ServerOnly) { $builds = @($builds | Where-Object { $_.name -eq 'server' }) }

    $needsDesktop = @($builds | Where-Object { $_.name -eq 'desktop' }).Count -gt 0
    if ($needsDesktop) {
        $winres = Join-Path $env:USERPROFILE 'go\bin\go-winres.exe'
        if (-not (Test-Path -LiteralPath $winres)) {
            throw 'go-winres.exe is required to embed the desktop icon. Install with: go install github.com/tc-hib/go-winres@latest'
        }
        $desktopPkg = Join-Path $repo 'cmd\lazywolf-desktop'
        $iconFile = Join-Path $desktopPkg 'lazywolf.ico'
        if (-not (Test-Path -LiteralPath $iconFile)) {
            $iconFile = Join-Path $repo 'installer\assets\lazywolf.ico'
        }
        Assert-NotLink $iconFile
        Get-ChildItem -LiteralPath $desktopPkg -Filter 'rsrc_windows_*.syso' -ErrorAction SilentlyContinue | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }
        Push-Location $desktopPkg
        try {
            & $winres simply --arch amd64 --manifest gui --icon $iconFile --product-name '懒狼 LazyWolf' --copyright '© 2026 龙' --file-description '懒狼桌面客户端' --product-version $desktopVersion --file-version $desktopVersion --original-filename 'lazywolf-desktop.exe' --out rsrc
            if ($LASTEXITCODE -ne 0) { throw "go-winres failed with exit code $LASTEXITCODE." }
        }
        finally { Pop-Location }
    }

    foreach ($build in $builds) {
        $flags = "-X lazywolf/internal/version.Version=$($build.version) -X lazywolf/internal/version.Commit=$commitLabel"
        if ($build.name -eq 'desktop') {
            $flags = '-H=windowsgui ' + $flags
            if ($setupPin) { $flags += " -X lazywolf/internal/hostsetup.officialURL=$HostSetupURL" }
        }
        Write-Host "Building $($build.name) $($build.version) for Windows x64..."
        Invoke-Checked $go @('build', '-trimpath', '-buildvcs=true', '-ldflags', $flags, '-o', (Join-Path $stagingDir $build.file), $build.package)
    }

    $images = @($builds | ForEach-Object { Join-Path $stagingDir $_.file })
    Assert-DistributionBytes $images -DesktopSetupPin $setupPin
    if ($SignWindows) {
        foreach ($image in $images) { Set-StagedWindowsSignature $image $publisher }
        Assert-DistributionBytes $images -DesktopSetupPin $setupPin
    }
    Assert-ReleaseNotices $images
    $sourceAfter = Get-SourceFingerprint
    $commitAfter = (Read-Checked $git @('rev-parse', 'HEAD') | Out-String).Trim()
    $statusAfter = @(Read-Checked $git @('status', '--porcelain=v1', '--untracked-files=normal'))
    if ($sourceBefore.sha256 -ne $sourceAfter.sha256 -or $commit -ne $commitAfter -or
        ($statusBefore -join "`n") -ne ($statusAfter -join "`n")) {
        throw 'Source changed during the build. Release files are incomplete; no success manifest was written.'
    }

    $outputs = foreach ($build in $builds) {
        $path = Join-Path $stagingDir $build.file
        $item = Get-Item -LiteralPath $path
        if ($item.Length -le 0) { throw 'A release binary is empty.' }
        [ordered]@{
            component = $build.name
            version = $build.version
            file = $build.file
            bytes = $item.Length
            sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            subsystem = $build.subsystem
        }
    }
    $manifestBase = [ordered]@{
        schema = 1
        status = 'release-not-deployed'
        built_at_utc = [DateTime]::UtcNow.ToString('o')
        git_commit = $commit
        git_dirty = $dirty
        embedded_commit = $commitLabel
        go_version = $goVersion
        target = 'windows/amd64'
        goamd64 = 'v1'
        cgo_enabled = $false
        trimpath = $true
        dependencies = 'existing-cache-offline-readonly'
        source = $sourceAfter
    }

    if ($SignWindows) { $manifestBase['windows_publisher'] = Get-PublisherRecord $publisher }
    # Publish each component into artifacts\releases\<component>\<version>\.
    foreach ($output in $outputs) {
        $componentRoot = Join-Path $releasesRoot $output.component
        Assert-NotLink $componentRoot
        if (-not (Test-Path -LiteralPath $componentRoot -PathType Container)) {
            New-Item -ItemType Directory -Path $componentRoot | Out-Null
        }
        $finalDir = Join-Path $componentRoot $output.version
        Remove-PreviousRelease $componentRoot
        New-Item -ItemType Directory -Path $finalDir | Out-Null
        Move-Item -LiteralPath (Join-Path $stagingDir $output.file) -Destination (Join-Path $finalDir $output.file)
        $manifest = [ordered]@{}
        foreach ($key in $manifestBase.Keys) { $manifest[$key] = $manifestBase[$key] }
        if ($output.component -eq 'desktop' -and $setupPin) { $manifest['host_setup_url_sha256'] = $setupPin }
        $manifest['binaries'] = @($output)
        $hashLines = @("# git_commit=$commit", "# git_dirty=$($dirty.ToString().ToLowerInvariant())", "$($output.sha256)  $($output.file)")
        [IO.File]::WriteAllText((Join-Path $finalDir 'SHA256SUMS.txt'), ($hashLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $finalDir 'build-info.json'), ($manifest | ConvertTo-Json -Depth 6) + "`n", [Text.UTF8Encoding]::new($false))
        Write-Host "Release build complete: $finalDir"
    }
    Write-Host 'No binaries were started or deployed. Existing services and bin files are unchanged.'
}
finally {
    # Only remove this invocation's staging directory.
    if ((Test-Path -LiteralPath $stagingDir) -and ([IO.Path]::GetFileName($stagingDir) -like 'windows-release-*')) {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force
    }
    foreach ($name in $envNames) { [Environment]::SetEnvironmentVariable($name, $savedEnv[$name], 'Process') }
    Pop-Location
}
