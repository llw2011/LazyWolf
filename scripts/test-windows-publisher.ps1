# Pure policy tests: no certificate store, SignTool invocation, signing or network.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'windows-publisher.ps1')
. (Join-Path $PSScriptRoot 'installer-provenance.ps1')

function Assert-Rejected([string]$Description, [scriptblock]$Call) {
    try { & $Call | Out-Null } catch { return }
    throw "Publisher check accepted $Description."
}

$pin = 'A1' * 20
$tsa = 'https://timestamp.example.com/rfc3161'
$policy = New-PublisherPolicy $pin.ToLowerInvariant() $tsa -Signing
$policy.Tool = 'C:\Program Files (x86)\SDK\signtool.exe'
$argsExpected = 'sign /q /s My /sha1 ' + $pin + ' /fd SHA256 /tr ' + $tsa + ' /td SHA256'
if (((Get-PublisherSignArguments $policy) -join ' ') -cne $argsExpected) { throw 'Unexpected signing arguments.' }
$innoExpected = '/SLazyWolfPublisher=$q' + $policy.Tool + '$q ' + $argsExpected + ' $f'
if ((Get-InstallerSignTool $policy) -cne $innoExpected) { throw 'Invalid Inno Setup signing command.' }
$localPolicy = New-PublisherPolicy $pin '' -Signing -LocalPublisher
$localPolicy.Tool = $policy.Tool
$localPolicy.CertificateSHA256 = 'C3' * 32
$localExpected = 'sign /q /s My /sha1 ' + $pin + ' /fd SHA256'
if (((Get-PublisherSignArguments $localPolicy) -join ' ') -cne $localExpected -or
    (Get-InstallerSignTool $localPolicy) -cne ('/SLazyWolfPublisher=$q' + $policy.Tool + '$q ' + $localExpected + ' $f')) {
    throw 'Local signing must pin the certificate with no external timestamp service.'
}
$localRecord = Get-PublisherRecord $localPolicy
if ($localRecord.mode -ne 'local-self-signed' -or $localRecord.certificate_sha256 -ne $localPolicy.CertificateSHA256 -or
    (Get-PublisherRecord $policy).mode -ne 'trusted-timestamped') { throw 'Signing identities must remain separate.' }
Assert-Rejected 'local signing with a timestamp' { New-PublisherPolicy $pin $tsa -Signing -LocalPublisher }
Assert-Rejected 'missing public timestamp' { New-PublisherPolicy $pin '' -Signing }
foreach ($bad in @('', 'A1', ($pin + '0'), ('X' * 40))) {
    Assert-Rejected 'malformed certificate thumbprint' { New-PublisherPolicy $bad $tsa -Signing }
}
foreach ($bad in @('', 'file:///input', 'https://u@example.com/', ($tsa+'?x=1'), ($tsa+' $f'), ($tsa+'$q'))) {
    Assert-Rejected 'unsafe timestamp URL' { New-PublisherPolicy $pin $bad -Signing }
}
$evidence = @{
    Status='Valid'
    SignatureType='Authenticode'
    SignerCertificate=@{ Thumbprint=$pin }
    TimeStamperCertificate=@{ Present=$true }
}
Assert-PublisherEvidence $evidence $policy
foreach ($change in @(@{Status='NotSigned'}, @{Status='NotTrusted'}, @{Status='HashMismatch'},
    @{SignatureType='Catalog'}, @{SignerCertificate=$null}, @{SignerCertificate=@{Thumbprint=('B2' * 20)}},
    @{TimeStamperCertificate=$null})) {
    $bad = $evidence.Clone()
    foreach ($key in $change.Keys) { $bad[$key] = $change[$key] }
    Assert-Rejected 'invalid signature evidence' { Assert-PublisherEvidence $bad $policy }
}
$reused = @{
    SetupCommit = 'a' * 40
    Component = 'desktop'
    Version = '0.1.48'
    Commit = 'af1d43780a000e8a7c6c4a2ac611957f23b904b3'
    Hash = 'A6708E3D6886C366F36F54401C418F138225BAF0043AFCBE0BECC4D32DA7126A'
}
Assert-InstallerProvenance @reused
foreach ($change in @(@{Component='server'}, @{Version='0.1.47'}, @{SetupCommit=''},
    @{Commit='b' * 40}, @{Hash='C' * 64}, @{Hash=''})) {
    $bad = $reused.Clone()
    foreach ($key in $change.Keys) { $bad[$key] = $change[$key] }
    Assert-Rejected 'unverified mixed-revision installer' { Assert-InstallerProvenance @bad }
}
foreach ($component in 'server','desktop','relay','linuxRelay') {
    Assert-InstallerProvenance ('a' * 40) $component '1.0.0' ('a' * 40) ('C' * 64)
    Assert-Rejected 'missing revision' { Assert-InstallerProvenance '' $component '1.0.0' '' ('C' * 64) }
}
$sample = @('installer=2.3.4','server=2.1.1','desktop=2.2.2','relay=1.0.0','android=3.0.1','androidCode=9')
$parsed = Read-ReleaseVersions $sample
if ($parsed.relay -ne '1.0.0' -or $parsed.androidCode -ne 9) { throw 'Product versions were not preserved.' }
Assert-Rejected 'duplicate key' { Read-ReleaseVersions ($sample + 'relay=1.0.0') }
Assert-Rejected 'missing key' { Read-ReleaseVersions $sample[1..5] }
foreach ($invalid in 'relay=../1.0.0','relay=1.00.0','relay=65536.0.0','androidCode=0','androidCode=2100000001','extra=1') {
    $key = $invalid.Split('=')[0]
    Assert-Rejected $invalid { Read-ReleaseVersions (@($sample | Where-Object { !$_.StartsWith("$key=") }) + $invalid) }
}
Write-Host 'publisher-test: OK (publisher identity, signatures, timestamp, installer inputs and release plan)'
