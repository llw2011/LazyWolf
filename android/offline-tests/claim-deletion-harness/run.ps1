param([Parameter(Mandatory=$true)][string]$ClassesDir)
$ErrorActionPreference = 'Stop'
$jbr = 'C:\Program Files\Android\Android Studio\jbr\bin'
$cache = Join-Path $env:USERPROFILE '.gradle\caches\modules-2\files-2.1\org.jetbrains.kotlin\kotlin-stdlib\1.9.24'
$matches = @(Get-ChildItem -LiteralPath $cache -Recurse -File -Filter 'kotlin-stdlib-1.9.24.jar')
if ($matches.Count -ne 1) { throw 'Expected one Kotlin stdlib' }
$classes = (Resolve-Path -LiteralPath $ClassesDir).Path
$out = Join-Path $PSScriptRoot ('build\run-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out | Out-Null
$sources = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Recurse -File -Filter '*.java' | ForEach-Object FullName)
& "$jbr\javac.exe" -encoding UTF-8 -cp "$classes;$($matches[0].FullName)" -d $out @sources
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
& "$jbr\java.exe" -ea -cp "$out;$classes;$($matches[0].FullName)" local.lazywolf.client.DeleteCheck
if ($LASTEXITCODE -ne 0) { throw 'deletion checks failed' }
& "$jbr\java.exe" -ea -cp "$out;$classes;$($matches[0].FullName)" local.lazywolf.client.ClaimInterruptedCheck
if ($LASTEXITCODE -ne 0) { throw 'interrupted claim checks failed' }
