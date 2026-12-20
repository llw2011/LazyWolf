[CmdletBinding()]
param([string]$Jdk = 'C:\Program Files\Android\Android Studio\jbr')
$ErrorActionPreference='Stop'
$android=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$source=Join-Path $android 'app\src\main\java\local\lazywolf\client\filter'
$out=Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Path $out -Force|Out-Null
& (Join-Path $Jdk 'bin\javac.exe') -encoding UTF-8 --release 17 -d $out (Join-Path $source 'PrivacyDomains.java') (Join-Path $source 'PrivacySafety.java') (Join-Path $PSScriptRoot 'src\PrivacyRuleCheck.java')
if($LASTEXITCODE -ne 0){throw 'Privacy rule compile failed'}
& (Join-Path $Jdk 'bin\java.exe') -cp $out PrivacyRuleCheck
if($LASTEXITCODE -ne 0){throw 'Privacy rule checks failed'}
$hello = Join-Path $android 'app\src\privacyAcceptance\java\local\lazywolf\client\ObservedClientHello.java'
& (Join-Path $Jdk 'bin\javac.exe') -encoding UTF-8 --release 17 -cp $out -d $out $hello (Join-Path $PSScriptRoot 'src\ObservedHelloCheck.java')
if($LASTEXITCODE -ne 0){throw 'Observed TLS compile failed'}
& (Join-Path $Jdk 'bin\java.exe') -cp $out local.lazywolf.client.ObservedHelloCheck
if($LASTEXITCODE -ne 0){throw 'Observed TLS checks failed'}
$hostParser = Join-Path $android 'app\src\privacyAcceptance\java\local\lazywolf\client\ObservedHttpHost.java'
& (Join-Path $Jdk 'bin\javac.exe') -encoding UTF-8 --release 17 -cp $out -d $out $hostParser (Join-Path $PSScriptRoot 'src\ObservedHttpHostCheck.java')
if($LASTEXITCODE -ne 0){throw 'Observed HTTP Host compile failed'}
& (Join-Path $Jdk 'bin\java.exe') -cp $out local.lazywolf.client.ObservedHttpHostCheck
if($LASTEXITCODE -ne 0){throw 'Observed HTTP Host checks failed'}
