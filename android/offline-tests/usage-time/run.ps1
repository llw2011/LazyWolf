[CmdletBinding()]
param([string]$Jdk = 'C:\Program Files\Android\Android Studio\jbr')
$ErrorActionPreference = 'Stop'
$android = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$source = Join-Path $android 'app\src\main\java\local\lazywolf\client\usage'
$out = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Path $out -Force | Out-Null
& (Join-Path $Jdk 'bin\javac.exe') -encoding UTF-8 --release 17 -d $out (Join-Path $source 'UsageTimeline.java') (Join-Path $source 'UsageBudget.java') (Join-Path $source 'UsageRules.java') (Join-Path $source 'UsagePersistence.java') (Join-Path $source 'UsageDiagnostics.java') (Join-Path $source 'WindowPolicy.java') (Join-Path $source 'UsageWindowTracker.java') (Join-Path $source 'UsageSegment.java') (Join-Path $source 'UsageTotals.java') (Join-Path $source 'UsageWriteEpoch.java') (Join-Path $source 'UsageDisplay.java') (Join-Path $android 'app\src\test\java\local\lazywolf\client\usage\UsageCheck.java') (Join-Path $android 'app\src\test\java\local\lazywolf\client\usage\WindowCheck.java')
if ($LASTEXITCODE -ne 0) { throw 'Usage checks compile failed' }
& (Join-Path $Jdk 'bin\java.exe') -cp $out local.lazywolf.client.usage.UsageCheck
if ($LASTEXITCODE -ne 0) { throw 'Usage checks failed' }
& (Join-Path $Jdk 'bin\java.exe') -cp $out local.lazywolf.client.usage.WindowCheck
if ($LASTEXITCODE -ne 0) { throw 'Window checks failed' }
