# Called only after build.ps1's distribution check has matched the payloads
# against the installer manifest and verified any present signed OTA bundle.
param([switch]$LocalPublisher)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'windows-publisher.ps1')

$root = Join-Path $repo 'artifacts\releases'
if ($LocalPublisher) { $publisher = Get-WindowsPublisher -LocalPublisher }
$components = @('desktop','server','relay')
if (Test-Path -LiteralPath (Join-Path $root 'host-bootstrap') -PathType Container) {
    $components += 'host-bootstrap'
}
$components += 'installer'
$images = foreach ($component in $components) {
    $base = Join-Path $root $component
    $dirs = @(Get-ChildItem -LiteralPath $base -Force -Directory)
    if ($dirs.Count -ne 1 -or $dirs[0].LinkType -or $dirs[0].Name -notmatch '^\d+\.\d+\.\d+$') {
        throw "Expected one release directory for $component."
    }
    $dir = $dirs[0].FullName
    if ($component -eq 'desktop' -and !(Test-Path -LiteralPath (Join-Path $dir 'windows-amd64.lwupdate') -PathType Leaf)) {
        throw 'The signed Windows OTA bundle must be present for the publisher check.'
    }
    $files = @(Get-ChildItem -LiteralPath $dir -Force -File -Filter '*.exe')
    if ($files.Count -ne 1 -or $files[0].LinkType) { throw "Expected one Windows $component executable." }
    $sums = Get-Item -LiteralPath (Join-Path $dir 'SHA256SUMS.txt') -Force
    if ($sums.PSIsContainer -or $sums.LinkType -or ($sums.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected $component checksum file."
    }
    $manifest = @(Get-Content -LiteralPath $sums.FullName)
    $hash = (Get-FileHash -LiteralPath $files[0].FullName -Algorithm SHA256).Hash
    if ($manifest -cnotcontains "$hash  $($files[0].Name)") { throw "Invalid $component checksum file." }
    $info = Get-Content -Raw -LiteralPath (Join-Path $dir 'build-info.json') | ConvertFrom-Json
    if ($LocalPublisher) {
        if (!$info.PSObject.Properties['windows_publisher'] -or
            $info.windows_publisher.mode -cne 'local-self-signed' -or
            $info.windows_publisher.certificate_sha256 -cne $publisher.CertificateSHA256) {
            throw "The $component manifest does not identify this local signing certificate."
        }
    } elseif ($info.PSObject.Properties['windows_publisher'] -and $info.windows_publisher.mode -eq 'local-self-signed') {
        throw 'Local signatures cannot be used for the trusted public publisher check.'
    }
    $files[0].FullName
}

if ($LocalPublisher) {
    foreach ($image in $images) { Assert-WindowsPublisher $image $publisher }
    . (Join-Path $PSScriptRoot 'verify-local-image.ps1')
    # Include a PE32+ executable and the PE32 installer with its payload.
    foreach ($image in $images[0], $images[-1]) {
        Test-LocalPublisherTamper -File $image -Thumbprint $publisher.Thumbprint -CertificateSHA256 $publisher.CertificateSHA256
    }
    Write-Host "publisher: local signatures verified ($($components -join ', ') and matching Windows OTA payload). No public trust assertion."
    return
}
$unsigned = @($images | Where-Object { (Get-AuthenticodeSignature -LiteralPath $_).Status -eq 'NotSigned' })
if ($unsigned.Count) {
    throw "Missing Windows publisher signatures on $($unsigned.Count) of $($images.Count) files. Rebuild with -SignWindows before publication."
}
$publisher = Get-WindowsPublisher
foreach ($image in $images) { Assert-WindowsPublisher $image $publisher }
Write-Host 'publisher: OK (desktop, server, relay, setup and matching Windows OTA payload)'
