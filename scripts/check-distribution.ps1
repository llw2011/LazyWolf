# Called from build.ps1. Never execute release files or follow paths from a manifest.
param([switch]$RequireFeed)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-ReleaseEntry([string]$Parent, [string]$Name, [bool]$Directory) {
    $item = Get-Item -LiteralPath (Join-Path $Parent $Name) -Force
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected release file or link.'
    }
    return $item.FullName
}

$root = Get-ReleaseEntry (Get-ReleaseEntry $repo 'artifacts' $true) 'releases' $true
$files = @()
$licenseInputs = @()
$versions = @{}
$hashes = @{}
$commits = @{}
$desktopSetupPin = ''
foreach ($part in 'server','desktop','android','installer') {
    $base = Get-ReleaseEntry $root $part $true
    $dirs = @(Get-ChildItem -LiteralPath $base -Force -Directory)
    if ($dirs.Count -ne 1 -or $dirs[0].Name -notmatch '^\d+\.\d+\.\d+$') { throw "Expected one version of $part." }
    $v = $dirs[0].Name
    if ($v -cne $releaseVersions[$part]) { throw "Expected $part $($releaseVersions[$part]) from release.properties, found $v." }
    $dir = Get-ReleaseEntry $base $v $true
    $info = Get-Content -LiteralPath (Get-ReleaseEntry $dir 'build-info.json' $false) -Raw | ConvertFrom-Json
    switch ($part) {
        'android' {
            $name = "lazywolf-$v.apk"
            $digest = $info.apk_sha256
            $commit = $info.source_commit
            if ($info.version -ne $v -or $info.channel -ne 'release' -or $info.source_dirty -ne $false -or
                $info.abi -ne 'arm64-v8a' -or $info.version_code -ne $releaseVersions.androidCode) { throw 'Unexpected Android release.' }
        }
        'installer' {
            $name = "LazyWolf-Setup-$v.exe"
            $digest = $info.sha256
            $commit = $info.commit
            if ($info.version -ne $v -or $info.setup -cne $name -or
                $info.serverVersion -ne $versions.server -or $info.serverCommit -ne $commits.server -or $info.serverExeSha256 -ne $hashes.server -or
                $info.relayVersion -cne $releaseVersions.relay -or
                $info.desktopVersion -ne $versions.desktop -or $info.desktopCommit -ne $commits.desktop -or
                $info.desktopExeSha256 -ne $hashes.desktop) { throw 'Installer inputs do not match the checked releases.' }
            . (Join-Path $PSScriptRoot 'installer-provenance.ps1')
            foreach ($key in 'server','desktop') {
                Assert-InstallerProvenance $commit $key $versions[$key] $commits[$key] $hashes[$key]
            }
            $versions.relay = $info.relayVersion
            $commits.relay = $info.relayCommit
        }
        default {
            $name = if ($part -eq 'desktop') { "lazywolf-desktop-$v-windows-amd64.exe" } else { "lazywolf-$v-windows-amd64.exe" }
            $b = $info.binaries[0]
            $digest = $b.sha256
            $commit = $info.git_commit
            if ($info.git_dirty -ne $false -or $info.trimpath -ne $true -or $info.target -ne 'windows/amd64' -or
                $info.embedded_commit -ne $commit -or $info.binaries.Count -ne 1 -or $b.component -ne $part -or
                $b.file -cne $name -or $b.version -ne $v) { throw "Unexpected $part release." }
        }
    }
    if ($part -eq 'installer') { $relayHash = $info.relayExeSha256 }
    if ($part -eq 'desktop') { $desktopSetupPin = Get-DesktopSetupPin $info }
    $path = Get-ReleaseEntry $dir $name $false
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    if ($hash -ne $digest -or $commit -notmatch '^(?:[a-f0-9]{40}|[a-f0-9]{64})$') {
        throw "Unverified $part source or digest."
    }
    if ($part -ne 'installer') { $licenseInputs += $path }
    $hashes[$part] = $hash
    $versions[$part] = $v
    $commits[$part] = $commit
    $files += $path
    Write-Host "Input $($files.Count): $part $v verified"
}

$web = Get-ReleaseEntry $repo 'website' $true
foreach ($asset in 'index.html','site.js','site.css','home.svg','wolf.svg') {
    $files += Get-ReleaseEntry $web $asset $false
}
$index = Get-Content -LiteralPath $files[4] -Raw -Encoding utf8
foreach ($part in 'android','installer') {
    $v = $versions[$part]
    $file = if ($part -eq 'android') { "lazywolf-$v.apk" } else { "LazyWolf-Setup-$v.exe" }
    if (!$index.Contains("href=""artifacts/releases/$part/$v/$file""")) { throw "Website download mismatch: $part." }
}
# A desktop without an embedded URL can still load the separate bootstrap
# from the website's manual download. Verify the same pinned bytes either way.
$bootstrapLinks = [regex]::Matches($index, 'href="([^"]*/LazyWolf-Setup-Host-[^"]+)"')
if ($desktopSetupPin -or $bootstrapLinks.Count) {
    $base = Get-ReleaseEntry $root 'host-bootstrap' $true
    $dirs = @(Get-ChildItem -LiteralPath $base -Force -Directory)
    if ($dirs.Count -ne 1 -or $dirs[0].Name -notmatch '^\d+\.\d+\.\d+$') { throw 'Expected one signed host bootstrap.' }
    $v = $dirs[0].Name
    $dir = Get-ReleaseEntry $base $v $true
    $name = "LazyWolf-Setup-Host-$v.exe"
    foreach ($link in $bootstrapLinks) {
        if ($link.Groups[1].Value -cne "artifacts/releases/installer/$v/$name") {
            throw 'Website download mismatch: host bootstrap.'
        }
    }
    $path = Get-ReleaseEntry $dir $name $false
    $info = Get-Content -LiteralPath (Get-ReleaseEntry $dir 'build-info.json' $false) -Raw | ConvertFrom-Json
    $digest = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $length = (Get-Item -LiteralPath $path).Length
    $source = Get-Content -LiteralPath (Join-Path $repo 'internal\hostsetup\source.go') -Raw
    if ($info.component -cne 'host-bootstrap' -or $info.version -cne $v -or $info.setup -cne $name -or
        $info.sha256 -cne $digest -or $info.serverVersion -cne $v -or $info.serverCommit -cne $info.commit -or
        $info.commit -cnotmatch '^(?:[a-f0-9]{40}|[a-f0-9]{64})$' -or
        ($v -eq $versions.server -and ($info.serverCommit -cne $commits.server -or $info.serverExeSha256 -cne $hashes.server)) -or
        $source -cnotmatch ('(?m)^\s*Filename\s*=\s*"' + [regex]::Escape($name) + '"\r?$') -or
        $source -cnotmatch ('(?m)^\s*imageSHA256\s*=\s*"' + $digest.ToLowerInvariant() + '"\r?$') -or
        $source -cnotmatch ('(?m)^\s*imageSize\s*=\s*' + $length + '\r?$')) {
        throw 'The signed host bootstrap does not match the desktop download policy.'
    }
    $files += $path
    Write-Host "Host bootstrap $v verified"
}
# Check independent relay packages for both platforms, including the Windows setup input.
# If built, include both platforms in the same publication gate.
if (!(Test-Path -LiteralPath (Join-Path $root 'relay'))) { throw 'Standalone relay release missing.' } else {
    $base = Get-ReleaseEntry $root 'relay' $true
    $v = $versions.relay
    $dirs = @(Get-ChildItem -LiteralPath $base -Force -Directory)
    if ($dirs.Count -ne 1 -or $dirs[0].Name -cne $v) { throw "Expected only relay $v." }
    $dir = Get-ReleaseEntry $base $v $true
    $info = Get-Content -LiteralPath (Get-ReleaseEntry $dir 'build-info.json' $false) -Raw | ConvertFrom-Json
    if ($info.component -ne 'relay' -or $info.version -ne $v -or $info.dirty -ne $false -or
        $info.commit -cne $commits.relay -or $info.files.Count -ne 2) { throw 'Unexpected standalone relay release.' }
    foreach ($platform in 'linux-amd64','windows-amd64.exe') {
        $name = "lazywolf-relay-$v-$platform"
        $path = Get-ReleaseEntry $dir $name $false
        $record = @($info.files | Where-Object { $_.file -ceq $name })
        if ($record.Count -ne 1 -or $record[0].sha256 -ne (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash) {
            throw 'Unverified standalone relay binary.'
        }
        $component = if ($platform -eq 'linux-amd64') { 'linuxRelay' } else { 'relay' }
        Assert-InstallerProvenance $commits.installer $component $v $info.commit $record[0].sha256
        if ($platform -eq 'windows-amd64.exe' -and $record[0].sha256 -ne $relayHash) { throw 'Installer relay does not match the checked release.' }
        if ($platform -eq 'linux-amd64' -and !$index.Contains("href=""artifacts/releases/relay/$v/$name""")) {
            throw 'Website download mismatch: Linux relay.'
        }
        $licenseInputs += $path
        $files += $path
    }
    Write-Host "Relay Windows and Linux $v verified"
}
# A release may update a single client. Verify every present feed artifact
# against the exact payload before allowing an operator to distribute it.
$feed = @()
foreach ($part in 'desktop','android') {
    $componentDir = Get-ReleaseEntry (Get-ReleaseEntry $root $part $true) $versions[$part] $true
    $product = if ($part -eq 'desktop') { 'windows-amd64' } else { 'android-arm64' }
    $name = "$product.lwupdate"
    if ($RequireFeed) {
        # Windows is usually case-insensitive. A static Linux mirror is not.
        $bundles = @(Get-ChildItem -LiteralPath $componentDir -Force | Where-Object Name -like '*.lwupdate')
        if ($bundles.Count -ne 1 -or $bundles[0].Name -cne $name) { throw "Expected exactly $name in the $part release." }
    } elseif (!(Test-Path -LiteralPath (Join-Path $componentDir $name))) { continue }
    $bundle = Get-ReleaseEntry $componentDir $name $false
    $code = '0'
    if ($part -eq 'android') {
        $meta = Get-Content -LiteralPath (Get-ReleaseEntry $componentDir 'build-info.json' $false) -Raw | ConvertFrom-Json
        $code = [string]$meta.version_code
    }
    $digest = (Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash
    Invoke-Go @('run','./tools/otapack','verify',$product,$versions[$part],$code,$bundle,$hashes[$part])
    $feed += [pscustomobject]@{
        path=$bundle; file=$name; version=$versions[$part]; commit=$commits[$part]
        sha256=$digest; payload_sha256=$hashes[$part]
        version_code=if ($part -eq 'android') { [long]$code } else { $null }
    }
    $files += $bundle
}
Assert-ReleaseNotices $licenseInputs
$files += Get-ReleaseEntry $repo 'LICENSE' $false
$files += Get-ReleaseEntry $repo 'THIRD-PARTY-NOTICES.txt' $false
Assert-DistributionBytes $files -DesktopSetupPin $desktopSetupPin
if ($RequireFeed) {
    Invoke-Script 'build-official-feed.ps1' @{ReleaseRoot=$root; Packages=$feed}
}
Write-Host 'distribution: OK' -ForegroundColor Green
