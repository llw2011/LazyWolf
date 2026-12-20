# Dot-sourced by the Windows build and release checks. No key export, PFX or password.
$localPublisherName = 'LazyWolf Local Code Signing'
$localPublisherSubject = 'CN=LazyWolf Local Code Signing'

function Find-LocalPublisherCertificate {
    # Enumerate public certificate metadata only. A partial name match is a
    # conflict, not permission to mint a second identity or select by date.
    $matchesFound = @(Get-ChildItem -LiteralPath 'Cert:\CurrentUser\My' |
        Where-Object { $_.Subject -eq $localPublisherSubject -or $_.FriendlyName -eq $localPublisherName })
    if (!$matchesFound.Count) { return }
    if ($matchesFound.Count -ne 1 -or $matchesFound[0].Subject -cne $localPublisherSubject -or
        $matchesFound[0].FriendlyName -cne $localPublisherName) {
        throw 'Conflicting local LazyWolf signing identities. No certificate was selected or replaced.'
    }
    $cert = $matchesFound[0]
    $eku = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
    $date = Get-Date
    if (!$cert.HasPrivateKey -or $cert.Subject -cne $cert.Issuer -or $date -lt $cert.NotBefore -or
        $date -gt $cert.NotAfter -or $eku.Count -ne 1 -or $eku[0].EnhancedKeyUsages.Count -ne 1 -or
        $eku[0].EnhancedKeyUsages[0].Value -ne '1.3.6.1.5.5.7.3.3' -or
        @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' -and $_.CertificateAuthority }).Count) {
        throw 'Local signing certificate is unavailable, expired or not a dedicated code-signing certificate.'
    }
    return $cert
}

function New-PublisherPolicy([string]$Thumbprint, [string]$Timestamp, [switch]$Signing, [switch]$LocalPublisher) {
    if ($Thumbprint -notmatch '\A[0-9A-Fa-f]{40}\z') {
        throw 'Set LAZYWOLF_SIGNING_WINDOWS_THUMBPRINT to the expected 40-digit certificate thumbprint.'
    }
    # This public TSA URL is also passed through ISCC's SignTool substitution.
    # No credentials, queries, shell quoting or Inno placeholders are allowed.
    if ($LocalPublisher -and $Timestamp) { throw 'Local signing never uses a timestamp service.' }
    if ($Signing -and !$LocalPublisher -and ($Timestamp -notmatch '\Ahttps://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~/-]*)?\z' -or
        ![uri]::IsWellFormedUriString($Timestamp, [UriKind]::Absolute))) {
        throw 'Set LAZYWOLF_SIGNING_WINDOWS_TIMESTAMP to a public HTTPS RFC 3161 timestamp URL.'
    }
    return [pscustomobject]@{ Thumbprint=$Thumbprint.ToUpperInvariant(); Timestamp=$Timestamp; Tool=$null
        Local=[bool]$LocalPublisher; CertificateSHA256=$null }
}

function Get-WindowsPublisher([switch]$Signing, [switch]$LocalPublisher) {
    if ($LocalPublisher) {
        $cert = Find-LocalPublisherCertificate
        if (!$cert) { throw 'Initialize the local certificate first with ./build.ps1 -Target publisher-init -LocalPublisher.' }
        $policy = New-PublisherPolicy $cert.Thumbprint '' -LocalPublisher -Signing:$Signing
        $policy.CertificateSHA256 = $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
        if (!$Signing) { return $policy }
    } else {
        $policy = New-PublisherPolicy $env:LAZYWOLF_SIGNING_WINDOWS_THUMBPRINT $env:LAZYWOLF_SIGNING_WINDOWS_TIMESTAMP -Signing:$Signing
    }
    # Do not use a signtool.exe supplied by the working directory or PATH.
    $sdk = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
    $tool = Get-ChildItem -LiteralPath $sdk -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (!$tool) { throw 'The Windows SDK x64 SignTool is required for Windows publisher checks.' }
    $signature = Get-AuthenticodeSignature -LiteralPath $tool
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {
        throw 'Windows SDK SignTool does not have a valid Microsoft signature.'
    }
    $policy.Tool = $tool
    return $policy
}

function Assert-PublisherEvidence($Signature, $Publisher) {
    if ($Signature.Status -ne 'Valid' -or $Signature.SignatureType -ne 'Authenticode' -or
        !$Signature.SignerCertificate -or $Signature.SignerCertificate.Thumbprint -ne $Publisher.Thumbprint -or
        !$Signature.TimeStamperCertificate) {
        throw 'Expected a trusted embedded Windows signature, the selected publisher and a timestamp.'
    }
}

function Assert-WindowsPublisher([string]$File, $Publisher) {
    if ($Publisher.Local) {
        . (Join-Path $PSScriptRoot 'verify-local-image.ps1')
        Assert-LocalPublisherImage -File $File -Thumbprint $Publisher.Thumbprint -CertificateSHA256 $Publisher.CertificateSHA256
        return
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $File
    Assert-PublisherEvidence $signature $Publisher
    # /pa selects Authenticode. Fail on warnings as well as errors, including /tw.
    & $Publisher.Tool verify /q /pa /all /tw $File
    if ($LASTEXITCODE -ne 0) { throw 'Windows signature or timestamp verification failed.' }
}

function Get-PublisherSignArguments($Publisher) {
    # /sha1 selects the certificate by its Windows thumbprint, not the digest.
    $common = @('sign','/q','/s','My','/sha1',$Publisher.Thumbprint,'/fd','SHA256')
    if ($Publisher.Local) { return $common }
    if (!$Publisher.Timestamp) { throw 'Publisher signing requires a timestamp.' }
    return $common + @('/tr',$Publisher.Timestamp,'/td','SHA256')
}

function Get-PublisherRecord($Publisher) {
    if ($Publisher.Local) {
        return [ordered]@{ mode='local-self-signed'; certificate_sha256=$Publisher.CertificateSHA256 }
    }
    return [ordered]@{ mode='trusted-timestamped'; thumbprint=$Publisher.Thumbprint }
}

function Set-StagedWindowsSignature([string]$File, $Publisher) {
    $image = Get-Item -LiteralPath $File -Force
    $stage = $image.Directory
    if ($stage.Parent.FullName -ne (Join-Path (Split-Path -Parent $PSScriptRoot) '.gotmp') -or
        $stage.Name -notmatch '^(windows-release-|relay-build-)' -or $stage.LinkType -or
        $image.LinkType -or $image.Extension -ne '.exe') {
        throw 'Refusing to sign outside Windows build staging.'
    }
    $arguments = Get-PublisherSignArguments $Publisher
    & $Publisher.Tool @arguments $image.FullName
    if ($LASTEXITCODE -ne 0) { throw 'Windows signing failed. No unsigned fallback is permitted.' }
    Assert-WindowsPublisher $image.FullName $Publisher
}

function Get-InstallerSignTool($Publisher) {
    # ISCC expands $q to quotes and $f to the quoted target, including the uninstaller.
    $command = (Get-PublisherSignArguments $Publisher) -join ' '
    return '/SLazyWolfPublisher=$q' + $Publisher.Tool.Replace('$','$$') + '$q ' + $command + ' $f'
}
