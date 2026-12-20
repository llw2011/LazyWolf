# Offline policy for LazyWolf's single, pinned local signer. No certificate
# import, chain building, timestamp lookup or execution of the inspected file.
# Public builds must still use Assert-WindowsPublisher's trusted /pa branch.
function Assert-LocalPublisherImage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$File,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{40}\z')][string]$Thumbprint,
        [ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$CertificateSHA256
    )
    $bytes = Read-LocalPublisherFile $File
    Assert-LocalPublisherBytes $bytes $Thumbprint $CertificateSHA256
}

function Read-LocalPublisherFile([string]$File) {
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    $item = Get-Item -LiteralPath $File -Force
    if ($item -isnot [IO.FileInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected an ordinary signed file.'
    }
    $source = [IO.File]::Open($item.FullName, 'Open', 'Read', 'Read')
    try {
        if ($source.Length -lt 512 -or $source.Length -gt 256MB) { throw 'Unexpected PE image size.' }
        $image = [byte[]]::new([int]$source.Length)
        for ($p = 0; $p -lt $image.Length; $p += $read) {
            $read = $source.Read($image, $p, $image.Length - $p)
            if (!$read) { throw 'Incomplete PE image.' }
        }
    } finally { $source.Dispose() }
    return ,$image
}

function Assert-LocalPublisherBytes([byte[]]$image, [string]$Thumbprint, [string]$CertificateSHA256) {
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    if ($image.Length -lt 512 -or $image.Length -gt 256MB) { throw 'Unexpected PE image size.' }
    # PE32 (Inno) and PE32+ (Go). Reject nonstandard layouts instead of
    # guessing which bytes Windows would include in the Authenticode hash.
    $pe = [BitConverter]::ToInt32($image, 60)
    if ([BitConverter]::ToUInt16($image, 0) -ne 0x5a4d -or $pe -lt 64 -or $pe -gt $image.Length - 264 -or
        [BitConverter]::ToUInt32($image, $pe) -ne 0x4550) { throw 'Invalid PE signature.' }
    $opt = $pe + 24
    $headerSize = [BitConverter]::ToUInt16($image, $pe + 20)
    $magic = [BitConverter]::ToUInt16($image, $opt)
    $machine = [BitConverter]::ToUInt16($image, $pe + 4)
    if ($magic -eq 0x10b -and $machine -eq 0x14c -and $headerSize -eq 224) { $directories = $opt + 96 }
    elseif ($magic -eq 0x20b -and $machine -eq 0x8664 -and $headerSize -eq 240) { $directories = $opt + 112 }
    else { throw 'Unsupported Windows image format.' }
    $checkOffset = $opt + 64
    $securityOffset = $directories + 32
    $table = [BitConverter]::ToInt32($image, $securityOffset)
    $size = [BitConverter]::ToInt32($image, $securityOffset + 4)
    $count = [BitConverter]::ToUInt16($image, $pe + 6)
    $end = [BitConverter]::ToInt32($image, $opt + 60)
    if ([BitConverter]::ToUInt32($image, $directories - 4) -ne 16 -or $count -lt 1 -or $count -gt 96 -or
        $end -lt ($opt + $headerSize + $count * 40) -or $end -gt $table -or
        $size -lt 16 -or $size -gt 1MB -or $table -ne $image.Length - $size -or
        $table % 8 -or $size % 8 -or [BitConverter]::ToUInt32($image, $table) -ne $size -or
        [BitConverter]::ToUInt16($image, $table + 4) -ne 0x200 -or
        [BitConverter]::ToUInt16($image, $table + 6) -ne 2) {
        throw 'Expected a single embedded WIN_CERTIFICATE at end of image.'
    }
    for ($i = 0; $i -lt $count; $i++) {
        $at = $opt + $headerSize + $i * 40
        $rawSize = [BitConverter]::ToUInt32($image, $at + 16)
        if (!$rawSize) { continue }
        if ([BitConverter]::ToUInt32($image, $at + 20) -ne $end -or $rawSize -gt $table - $end) {
            throw 'Overlapping, discontiguous or invalid PE section.'
        }
        $end += $rawSize
    }

    # DER outer length, followed only by the zero bytes needed to align the
    # WIN_CERTIFICATE. SignedCms.Decode alone would ignore trailing bytes.
    $der = [System.Formats.Asn1.AsnEncodingRules]::DER
    $block = [ReadOnlyMemory[byte]]::new($image, $table + 8, $size - 8)
    $envelope = [System.Formats.Asn1.AsnReader]::new($block, $der)
    $encoded = $envelope.ReadEncodedValue()
    $padding = $block.Length - $encoded.Length
    if ($padding -gt 7) { throw 'Unexpected data after the CMS envelope.' }
    for ($i = $image.Length - $padding; $i -lt $image.Length; $i++) {
        if ($image[$i]) { throw 'Nonzero certificate padding.' }
    }
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
    $cms.Decode($encoded.ToArray())
    $sha256 = '2.16.840.1.101.3.4.2.1'
    if ($cms.ContentInfo.ContentType.Value -ne '1.3.6.1.4.1.311.2.1.4' -or $cms.Detached -or
        $cms.SignerInfos.Count -ne 1 -or $cms.Certificates.Count -ne 1) {
        throw 'Expected embedded Authenticode data for one local certificate.'
    }
    $signer = $cms.SignerInfos[0]
    $cert = $signer.Certificate
    if (!$cert -or $cert.Thumbprint -ne $Thumbprint -or $cms.Certificates[0].Thumbprint -ne $Thumbprint -or
        ($CertificateSHA256 -and $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -ne $CertificateSHA256) -or
        $signer.DigestAlgorithm.Value -ne $sha256 -or
        $signer.SignatureAlgorithm.Value -notin '1.2.840.113549.1.1.1','1.2.840.113549.1.1.11' -or
        $cert.SignatureAlgorithm.Value -ne '1.2.840.113549.1.1.11' -or
        $cert.Subject -cne $cert.Issuer -or [DateTime]::Now -lt $cert.NotBefore -or [DateTime]::Now -gt $cert.NotAfter -or
        $signer.UnsignedAttributes.Count -ne 0 -or $signer.CounterSignerInfos.Count -ne 0) {
        throw 'Unexpected local signing identity, algorithm or unsigned attributes.'
    }
    $eku = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
    if ($eku.Count -ne 1 -or $eku[0].EnhancedKeyUsages.Count -ne 1 -or
        $eku[0].EnhancedKeyUsages[0].Value -ne '1.3.6.1.5.5.7.3.3' -or
        @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' -and $_.CertificateAuthority }).Count) {
        throw 'Not a dedicated code-signing certificate.'
    }
    $cms.CheckSignature($true)

    # SpcIndirectDataContent ::= SEQUENCE { data, messageDigest DigestInfo }.
    # Bind the verified CMS message to this PE, not just its embedded certificate.
    $content = [System.Formats.Asn1.AsnReader]::new([ReadOnlyMemory[byte]]::new($cms.ContentInfo.Content), $der)
    $indirect = $content.ReadSequence()
    $content.ThrowIfNotEmpty()
    $data = $indirect.ReadSequence()
    if ($data.ReadObjectIdentifier() -ne '1.3.6.1.4.1.311.2.1.15') { throw 'Not an SPC PE image.' }
    if ($data.HasData) { [void]$data.ReadSequence() }
    $data.ThrowIfNotEmpty()
    $digest = $indirect.ReadSequence()
    $indirect.ThrowIfNotEmpty()
    $algorithm = $digest.ReadSequence()
    if ($algorithm.ReadObjectIdentifier() -ne $sha256) { throw 'Only SHA-256 image digests are allowed.' }
    if ($algorithm.HasData) { $algorithm.ReadNull() }
    $algorithm.ThrowIfNotEmpty()
    $expected = $digest.ReadOctetString()
    $digest.ThrowIfNotEmpty()
    $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $hash.AppendData($image, 0, $checkOffset)
        $hash.AppendData($image, $checkOffset + 4, $securityOffset - $checkOffset - 4)
        # All section bytes plus the signed Inno payload, stopping at the table.
        $hash.AppendData($image, $securityOffset + 8, $table - $securityOffset - 8)
        $actual = $hash.GetHashAndReset()
    } finally { $hash.Dispose() }
    if ($expected.Length -ne 32 -or [Convert]::ToHexString($expected) -cne [Convert]::ToHexString($actual)) {
        throw 'Signed PE digest does not match the image.'
    }

    # Authenticode excludes CheckSum. Verify it independently on the same
    # in-memory bytes. Use a managed 16-bit one's complement sum to avoid
    # file reopens and the single-threaded native ImageHlp global state.
    if (!('LazyWolf.LocalImageSum' -as [type])) {
        Add-Type -TypeDefinition @'
namespace LazyWolf {
    public static class LocalImageSum {
        public static uint Compute(byte[] image, int offset) {
            ulong sum = 0;
            for (int i = 0; i < image.Length; i += 2) {
                if (i == offset || i == offset + 2) continue;
                sum += (uint)(image[i] | (image[i + 1] << 8));
            }
            while (sum > 65535) sum = (sum & 65535) + (sum >> 16);
            return (uint)(sum + (uint)image.Length);
        }
    }
}
'@
    }
    if ([BitConverter]::ToUInt32($image, $checkOffset) -ne [LazyWolf.LocalImageSum]::Compute($image, $checkOffset)) {
        throw 'PE checksum mismatch.'
    }
}

# Run on a real signed release after the positive check. No mutated executable
# is saved. Require the expected failure, not simply any PowerShell exception.
function Test-LocalPublisherTamper {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$File,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{40}\z')][string]$Thumbprint,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$CertificateSHA256
    )
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    $bytes = Read-LocalPublisherFile $File
    Assert-LocalPublisherBytes $bytes $Thumbprint $CertificateSHA256
    $opt = [BitConverter]::ToInt32($bytes, 60) + 24
    $check = $opt + 64
    $sec = $opt + $(if ([BitConverter]::ToUInt16($bytes, $opt) -eq 0x20b) { 144 } else { 128 })
    $table = [BitConverter]::ToInt32($bytes, $sec)
    $size = $bytes.Length - $table
    function Assert-ImageRejected([byte[]]$Candidate, [string]$Reason, [string]$Pin=$Thumbprint, [string]$Digest=$CertificateSHA256) {
        try { Assert-LocalPublisherBytes $Candidate $Pin $Digest }
        catch {
            if (!$_.Exception.Message.StartsWith($Reason, [StringComparison]::Ordinal)) { throw }
            return
        }
        throw "Image test unexpectedly accepted tampering. Expected $Reason"
    }
    function Switch-HexDigit([string]$Hex) {
        if ($Hex[0] -eq '0') { return '1' + $Hex.Substring(1) }
        return '0' + $Hex.Substring(1)
    }
    $identity = 'Unexpected local signing identity'
    $layout = 'Expected a single embedded WIN_CERTIFICATE'
    Assert-ImageRejected $bytes $identity -Pin (Switch-HexDigit $Thumbprint)
    Assert-ImageRejected $bytes $identity -Digest (Switch-HexDigit $CertificateSHA256)
    $bytes[$check] = $bytes[$check] -bxor 1
    Assert-ImageRejected $bytes 'PE checksum mismatch'
    $bytes[$check] = $bytes[$check] -bxor 1
    # Flip the last signed byte (including the end of the Inno payload) and
    # repair CheckSum. Only recomputing the embedded PE digest catches this.
    $bytes[$table - 1] = $bytes[$table - 1] -bxor 1
    [BitConverter]::GetBytes([LazyWolf.LocalImageSum]::Compute($bytes,$check)).CopyTo($bytes,$check)
    Assert-ImageRejected $bytes 'Signed PE digest does not match'
    $bytes[$table - 1] = $bytes[$table - 1] -bxor 1
    [BitConverter]::GetBytes([LazyWolf.LocalImageSum]::Compute($bytes,$check)).CopyTo($bytes,$check)

    $extra = [byte[]]::new($bytes.Length + 8)
    $bytes.CopyTo($extra,0)
    Assert-ImageRejected $extra $layout
    [BitConverter]::GetBytes([int]($size+8)).CopyTo($extra,$sec+4)
    [BitConverter]::GetBytes([int]($size+8)).CopyTo($extra,$table)
    Assert-ImageRejected $extra 'Unexpected data after the CMS envelope'
    $short = [byte[]]::new($bytes.Length - 1)
    [Buffer]::BlockCopy($bytes,0,$short,0,$short.Length)
    Assert-ImageRejected $short $layout
    [Array]::Clear($bytes,$sec,8)
    Assert-ImageRejected $bytes $layout
    Write-Host 'Local image checks: valid signature and 8 negative cases passed.'
}
