[CmdletBinding()]
param(
    [string]$Jdk = 'C:\Program Files\Android\Android Studio\jbr',
    [string]$Sdk = (Join-Path $env:LOCALAPPDATA 'Android\Sdk')
)
$ErrorActionPreference = 'Stop'
$android = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$platform = Join-Path $Sdk 'platforms\android-35\android.jar'
$out = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Path $out -Force | Out-Null
$source = Join-Path $android 'app\src\main\java\local\lazywolf\client\vpn\filter'
$privacy = Join-Path $android 'app\src\main\java\local\lazywolf\client\filter\PrivacyDomains.java'
& (Join-Path $Jdk 'bin\javac.exe') -encoding UTF-8 --release 17 -cp $platform -d $out $privacy (Join-Path $source 'IpPacket.java') (Join-Path $source 'Tuple.java') (Join-Path $source 'PrivacyHomeGate.java') (Join-Path $source 'DnsPrivacyRules.java') (Join-Path $source 'DnsRoute.java') (Join-Path $source 'FilterDns.java') (Join-Path $source 'FilterPolicyDispatch.java') (Join-Path $PSScriptRoot 'src\FilterPacketCheck.java') (Join-Path $PSScriptRoot 'src\DnsPrivacyCheck.java') (Join-Path $PSScriptRoot 'src\PrivacyHomeCheck.java')
if ($LASTEXITCODE -ne 0) { throw 'Filter packet compile failed' }
& (Join-Path $Jdk 'bin\java.exe') -cp "$out;$platform" local.lazywolf.client.vpn.filter.FilterPacketCheck
if ($LASTEXITCODE -ne 0) { throw 'Filter packet checks failed' }
& (Join-Path $Jdk 'bin\java.exe') -cp "$out;$platform" local.lazywolf.client.vpn.filter.DnsPrivacyCheck
if ($LASTEXITCODE -ne 0) { throw 'DNS privacy checks failed' }
& (Join-Path $Jdk 'bin\java.exe') -cp "$out;$platform" local.lazywolf.client.vpn.filter.PrivacyHomeCheck
if ($LASTEXITCODE -ne 0) { throw 'Home privacy checks failed' }
& (Join-Path $Jdk 'bin\javac.exe') -encoding UTF-8 --release 17 -cp "$out;$platform" -d $out (Join-Path $source 'FlowObservation.java') (Join-Path $source 'FilterTcp.java') (Join-Path $PSScriptRoot 'src\TcpPolicyCheck.java')
if ($LASTEXITCODE -ne 0) { throw 'TCP policy check compile failed' }
& (Join-Path $Jdk 'bin\java.exe') -cp "$out;$platform" local.lazywolf.client.vpn.filter.TcpPolicyCheck
if ($LASTEXITCODE -ne 0) { throw 'TCP policy checks failed' }
