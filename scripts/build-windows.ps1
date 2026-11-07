#requires -Version 7.0
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'This build script requires Windows.' }

$repo = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$serverVersion = '0.1.2'
$desktopVersion = '0.1.2'
$go = (Get-Command go.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$git = (Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$outputRoot = Join-Path $repo 'artifacts\web-desktop'
$runID = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$outputDir = Join-Path $outputRoot $runID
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

function Get-SourceFingerprint {
    # These are source inputs only. Never enumerate config, runtime data,
    # signing keys or unrelated workspace directories. Walk each directory
    # explicitly so links are rejected before descending into them.
    $files = [Collections.Generic.List[string]]::new()
    $pending = [Collections.Generic.Stack[string]]::new()
    foreach ($relative in @('go.mod', 'go.sum', 'scripts\build-windows.ps1')) {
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
            if ($item.PSIsContainer) { $pending.Push($item.FullName) } else { $files.Add($item.FullName) }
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
    $commitLabel = $commit
    if ($dirty) { $commitLabel += '+dirty' }
    $goVersion = (Read-Checked $go @('version') | Out-String).Trim()
    $sourceBefore = Get-SourceFingerprint

    foreach ($directory in @((Join-Path $repo 'artifacts'), $outputRoot, $env:GOTMPDIR)) {
        Assert-NotLink $directory
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
            New-Item -ItemType Directory -Path $directory | Out-Null
        }
    }
    # Every invocation owns a new directory. Nothing under bin or an earlier
    # release directory is replaced, removed, installed or executed.
    if (Test-Path -LiteralPath $outputDir) { throw 'Release output already exists; refusing to overwrite it.' }
    New-Item -ItemType Directory -Path $outputDir | Out-Null

    $builds = @(
        @{ name = 'server'; version = $serverVersion; package = './cmd/lazywolf'; subsystem = 'console'; file = "lazywolf-$serverVersion-windows-amd64.exe" },
        @{ name = 'desktop'; version = $desktopVersion; package = './cmd/lazywolf-desktop'; subsystem = 'windows-gui'; file = "lazywolf-desktop-$desktopVersion-windows-amd64.exe" }
    )
    foreach ($build in $builds) {
        $flags = "-X lazywolf/internal/version.Version=$($build.version) -X lazywolf/internal/version.Commit=$commitLabel"
        if ($build.name -eq 'desktop') { $flags = '-H=windowsgui ' + $flags }
        Write-Host "Building $($build.name) $($build.version) for Windows x64..."
        Invoke-Checked $go @('build', '-trimpath', '-buildvcs=true', '-ldflags', $flags, '-o', (Join-Path $outputDir $build.file), $build.package)
    }

    $sourceAfter = Get-SourceFingerprint
    $commitAfter = (Read-Checked $git @('rev-parse', 'HEAD') | Out-String).Trim()
    $statusAfter = @(Read-Checked $git @('status', '--porcelain=v1', '--untracked-files=normal'))
    if ($sourceBefore.sha256 -ne $sourceAfter.sha256 -or $commit -ne $commitAfter -or
        ($statusBefore -join "`n") -ne ($statusAfter -join "`n")) {
        throw 'Source changed during the build. Release files are incomplete; no success manifest was written.'
    }

    $outputs = foreach ($build in $builds) {
        $path = Join-Path $outputDir $build.file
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
    $manifest = [ordered]@{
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
        binaries = @($outputs)
    }
    $hashLines = @("# git_commit=$commit", "# git_dirty=$($dirty.ToString().ToLowerInvariant())")
    foreach ($output in $outputs) { $hashLines += "$($output.sha256)  $($output.file)" }
    [IO.File]::WriteAllText((Join-Path $outputDir 'SHA256SUMS.txt'), ($hashLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $outputDir 'build-info.json'), ($manifest | ConvertTo-Json -Depth 6) + "`n", [Text.UTF8Encoding]::new($false))
    Write-Host "Release build complete: $outputDir"
    Write-Host 'No binaries were started or deployed. Existing services and bin files are unchanged.'
}
finally {
    foreach ($name in $envNames) { [Environment]::SetEnvironmentVariable($name, $savedEnv[$name], 'Process') }
    Pop-Location
}
