#requires -Version 7.0
# Invoked only after check-distribution has authenticated the two exact bundles.
param([Parameter(Mandatory)][string]$ReleaseRoot, [Parameter(Mandatory)][object[]]$Packages)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($Packages.Count -ne 2 -or $Packages[0].file -cne 'windows-amd64.lwupdate' -or
    $Packages[1].file -cne 'android-arm64.lwupdate') { throw 'Expected both feed platforms.' }
$version = $Packages.version -join '-'
$pair = '^\d+\.\d+\.\d+-\d+\.\d+\.\d+$'
if ($version -notmatch $pair) { throw 'Unexpected feed version.' }
$zipName = 'lazywolf-official-feed.zip'
$members = @($zipName,'build-info.json','SHA256SUMS.txt')
$base = Join-Path $ReleaseRoot 'official-feed'
if (!(Test-Path -LiteralPath $base)) { New-Item -ItemType Directory -Path $base | Out-Null }
$rootItem = Get-Item -LiteralPath $base -Force
if (!$rootItem.PSIsContainer -or ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe feed location.' }

# Never replace an unrelated directory or reuse a published version with new bytes.
function Confirm-PreviousFeed([IO.DirectoryInfo]$Folder) {
    if ($Folder.Parent.FullName -cne $base -or $Folder.Name -notmatch $pair -or
        ($Folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected feed directory.' }
    $files = @(Get-ChildItem -LiteralPath $Folder.FullName -Force)
    if ($files.Count -ne $members.Count) { throw 'Unexpected feed directory contents.' }
    foreach ($f in $files) {
        if ($f.PSIsContainer -or $f.Name -cnotin $members -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unsafe previous feed file.'
        }
    }
    $info = Get-Content -LiteralPath (Join-Path $Folder.FullName 'build-info.json') -Raw | ConvertFrom-Json
    $digest = (Get-FileHash -LiteralPath (Join-Path $Folder.FullName $zipName) -Algorithm SHA256).Hash
    if ($info.component -cne 'official-feed' -or $info.version -cne $Folder.Name -or
        $info.file -cne $zipName -or $info.sha256 -cne $digest -or $info.packages.Count -ne 2 -or
        ($info.packages.version -join '-') -cne $Folder.Name -or
        (Get-Content -LiteralPath (Join-Path $Folder.FullName 'SHA256SUMS.txt') -Raw).TrimEnd() -cne "$digest  $zipName") {
        throw 'Unverified previous feed. Original files retained.'
    }
    foreach ($i in 0,1) {
        $old, $next = $info.packages[$i], $Packages[$i]
        if ($old.file -cne $next.file -or [version]$old.version -gt [version]$next.version -or
            ($i -eq 1 -and $old.version -cne $next.version -and $old.version_code -ge $next.version_code) -or
            ($old.version -ceq $next.version -and $old.sha256 -cne $next.sha256)) { throw 'Feed downgrade or reused version.' }
    }
    return $digest
}

$prior = @(Get-ChildItem -LiteralPath $base -Force)
foreach ($entry in $prior) {
    if (!$entry.PSIsContainer) { throw 'Unexpected feed file.' }
    $null = Confirm-PreviousFeed $entry
}

$id = [guid]::NewGuid().ToString('N')
$stage = Join-Path $base ".stage-$id"
$archive = Join-Path $stage $zipName
$destination = Join-Path $base $version
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    $zip = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($pkg in $Packages) {
            $entry = $zip.CreateEntry($pkg.file, [IO.Compression.CompressionLevel]::NoCompression)
            $entry.LastWriteTime = [DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero)
            $out = $entry.Open()
            try {
                $inputStream = [IO.File]::OpenRead($pkg.path)
                try { $inputStream.CopyTo($out) } finally { $inputStream.Dispose() }
            } finally { $out.Dispose() }
        }
    } finally { $zip.Dispose() }
    $digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    $metadata = [ordered]@{
        component='official-feed'; version=$version; file=$zipName; sha256=$digest
        packages=@($Packages | Select-Object file,version,commit,sha256,payload_sha256,version_code)
    }
    $metadata | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$stage\build-info.json" -Encoding utf8
    "$digest  $zipName" | Set-Content -LiteralPath "$stage\SHA256SUMS.txt" -Encoding ascii
    $saved = $env:LAZYWOLF_FEED_STAGE
    try {
        $env:LAZYWOLF_FEED_STAGE = $id
        Invoke-Go @('test','-count=1','-v','-run','^TestOfficial(Feed|TransportRejects)','./internal/console')
    } finally { $env:LAZYWOLF_FEED_STAGE = $saved }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -cne $digest) { throw 'Feed changed during validation.' }
    if (Test-Path -LiteralPath $destination) {
        if ((Confirm-PreviousFeed (Get-Item -LiteralPath $destination -Force)) -cne $digest) { throw 'Unexpected archive for this version.' }
        # An identical archive can acquire more complete build metadata.
        [IO.File]::Move("$stage\build-info.json", "$destination\build-info.json", $true)
    } else {
        [IO.Directory]::Move($stage, $destination)
    }
    foreach ($entry in $prior) {
        if ($entry.Name -ceq $version) { continue }
        $null = Confirm-PreviousFeed $entry
        foreach ($name in $members) { Remove-Item -LiteralPath (Join-Path $entry.FullName $name) -Force }
        [IO.Directory]::Delete($entry.FullName, $false)
    }
    Write-Host "Official feed candidate verified: $version $digest"
    Write-Host 'No upload performed. Check Windows publisher signatures before public release.'
} finally {
    if (Test-Path -LiteralPath $stage) {
        $item = Get-Item -LiteralPath $stage -Force
        if ($item.Parent.FullName -cne $base -or $item.Name -cne ".stage-$id" -or
            ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe staging directory.' }
        foreach ($file in Get-ChildItem -LiteralPath $stage -Force) {
            if ($file.PSIsContainer -or $file.Name -cnotin $members -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected staged file.' }
            Remove-Item -LiteralPath $file.FullName -Force
        }
        [IO.Directory]::Delete($stage, $false)
    }
}
