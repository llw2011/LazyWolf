#requires -Version 7.0
param([ValidateSet('relay','relay-check','desktop-update-lab')][string]$Product, [switch]$SignWindows, [switch]$LocalPublisher)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$version = $releaseVersions.relay
$revision = (git -C $repo rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $revision -notmatch '^[a-f0-9]{40}$') { throw 'Missing build revision' }
$dirty = @(git -C $repo status --porcelain=v1)
if ($LASTEXITCODE -ne 0) { throw 'Unable to read build state' }
if ($SignWindows) {
    if ($Product -ne 'relay' -or $dirty.Count) { throw 'Only clean production relay builds can be signed.' }
    . (Join-Path $PSScriptRoot 'windows-publisher.ps1')
    $publisher = Get-WindowsPublisher -Signing -LocalPublisher:$LocalPublisher
}
$root = $repo
foreach ($part in @('artifacts','releases',$Product,$version)) {
    $root = Join-Path $root $part
    if (!(Test-Path -LiteralPath $root)) { New-Item -ItemType Directory -Path $root | Out-Null }
    $node = Get-Item -LiteralPath $root -Force
    if (!$node.PSIsContainer -or ($node.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe output directory' }
}
if ($Product -eq 'desktop-update-lab') {
    $targets = ,@('windows','./tools/desktop-update-lab','lazywolf-desktop-update-lab')
} elseif ($Product -eq 'relay') {
    $targets = @(@('linux','./cmd/lazywolf-relay','lazywolf-relay'), @('windows','./cmd/lazywolf-relay','lazywolf-relay'))
} else {
    $targets = @(@('linux','./tools/relay-check/client','lazywolf-relay-client'), @('windows','./tools/relay-check/home','lazywolf-relay-home'))
}
$stage = Join-Path $repo ('.gotmp\relay-build-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage |Out-Null
try {
    $files = @(foreach ($tuple in $targets) {
        $platform, $package, $name = $tuple
        $file = "$name-$version-$platform-amd64" + $(if ($platform -eq 'windows') { '.exe' } else { '' })
        $temp = Join-Path $stage $file
        Write-Host "Building $name for $platform"
        $options = @('build','-trimpath','-buildvcs=true')
        if ($Product -in 'relay','desktop-update-lab' -and $platform -eq 'windows') {
            $options += @('-ldflags','-H=windowsgui')
        }
        Invoke-Go ($options + @('-o',$temp,$package)) $platform
        if ($SignWindows -and $platform -eq 'windows') {
            Assert-DistributionBytes @($temp) | Out-Host
            Set-StagedWindowsSignature $temp $publisher | Out-Host
        }
        $hash = (Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash
        [pscustomobject]@{file=$file;sha256=$hash}
    })
    $images = @($files | ForEach-Object { Join-Path $stage $_.file })
    if ($Product -eq 'relay') { Assert-ReleaseNotices $images }
    Assert-DistributionBytes $images
    $headAfter = (git -C $repo rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $revision -ne $headAfter) { throw 'Build revision changed' }
    $after = @(git -C $repo status --porcelain=v1)
    if ($LASTEXITCODE -ne 0 -or ($after -join "`n") -ne ($dirty -join "`n")) { throw 'Working tree changed during build' }
    $manifest = @{version=$version;component=$Product;commit=$revision;dirty=[bool]$dirty;built_utc=[DateTime]::UtcNow.ToString('o');files=$files}
    if ($SignWindows) { $manifest['windows_publisher'] = Get-PublisherRecord $publisher }
    $manifest | ConvertTo-Json -Depth 4 |Set-Content -LiteralPath "$stage\build-info.json" -Encoding utf8
    $files | ForEach-Object { "$($_.sha256)  $($_.file)" } |Set-Content -LiteralPath "$stage\SHA256SUMS.txt" -Encoding ascii
    foreach ($leaf in @($files.file) + @('SHA256SUMS.txt','build-info.json')) {
        $dest = Join-Path $root $leaf
        if (Test-Path -LiteralPath $dest) {
            $item = Get-Item -LiteralPath $dest -Force
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe release file' }
        }
        [IO.File]::Move((Join-Path $stage $leaf),$dest,$true)
    }
    # Remove only known, older releases of this product. Never traverse a link.
    $base = Split-Path -LiteralPath $root
    foreach ($old in Get-ChildItem -LiteralPath $base -Directory -Force) {
        if ($old.Name -eq $version) { continue }
        if ($old.Name -notmatch '^\d+\.\d+\.\d+$' -or [version]$old.Name -ge [version]$version -or
            $old.Parent.FullName -ne $base -or ($old.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected previous release directory'
        }
        $allowed = @('build-info.json','SHA256SUMS.txt') + @($files.file | ForEach-Object { $_.Replace($version,$old.Name) })
        $previous = @(Get-ChildItem -LiteralPath $old.FullName -Force)
        foreach ($file in $previous) {
            if ($file.PSIsContainer -or $file.Name -notin $allowed -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Unexpected previous release content'
            }
        }
        foreach ($file in $previous) { Remove-Item -LiteralPath $file.FullName -Force }
        [IO.Directory]::Delete($old.FullName,$false)
    }
    Write-Host "$Product $version ready"
} finally {
    if ([IO.Path]::GetDirectoryName($stage) -eq (Join-Path $repo '.gotmp') -and [IO.Path]::GetFileName($stage) -match '^relay-build-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
