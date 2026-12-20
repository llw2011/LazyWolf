param([switch]$LocalPublisher)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (!$LocalPublisher -or $Target -ne 'publisher-init') { throw 'Explicit local publisher initialization is required.' }
. (Join-Path $PSScriptRoot 'windows-publisher.ps1')

# Do not import roots, change trust policies or create any certificate on an
# ordinary build. Lock the find/create sequence across concurrent invocations.
$lock = [Threading.Mutex]::new($false, 'Local\LazyWolf-LocalPublisher-Init')
$locked = $false
try {
    $locked = $lock.WaitOne(0)
    if (!$locked) { throw 'Another local publisher initialization is in progress.' }
    $certificate = Find-LocalPublisherCertificate
    if (!$certificate) {
        $options = @{
            Subject=$localPublisherSubject
            FriendlyName=$localPublisherName
            Type='CodeSigningCert'
            CertStoreLocation='Cert:\CurrentUser\My'
            KeyExportPolicy='NonExportable'
            Provider='Microsoft Software Key Storage Provider'
            KeyAlgorithm='RSA'
            KeyLength=3072
            KeyUsage='DigitalSignature'
            HashAlgorithm='SHA256'
            NotAfter=(Get-Date).AddYears(3)
        }
        $created = PKI\New-SelfSignedCertificate @options
        $certificate = Find-LocalPublisherCertificate
        if (!$certificate -or $certificate.Thumbprint -ne $created.Thumbprint) {
            throw 'Unable to confirm the new local signing identity.'
        }
        Write-Host 'Created the dedicated LazyWolf signing certificate in CurrentUser\My.'
    } else {
        Write-Host 'Reusing the existing LazyWolf signing certificate in CurrentUser\My.'
    }
    $digest = $certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
    Write-Host "Local publisher certificate SHA256: $digest"
} finally {
    if ($locked) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
