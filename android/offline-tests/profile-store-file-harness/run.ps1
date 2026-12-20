[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$ClassesDir)
$ErrorActionPreference='Stop'
$javaHome='C:\Program Files\Android\Android Studio\jbr\bin'
$cache=Join-Path $env:USERPROFILE '.gradle\caches\modules-2\files-2.1\org.jetbrains.kotlin\kotlin-stdlib\1.9.24'
$stdlib=@(Get-ChildItem $cache -Recurse -Filter 'kotlin-stdlib-1.9.24.jar')
if($stdlib.Count -ne 1){throw 'Kotlin stdlib unavailable or ambiguous'}
$classes=(Resolve-Path -LiteralPath $ClassesDir).Path
$source=Join-Path $PSScriptRoot 'src\android\util\AtomicFile.java'
$sdkSource=Join-Path $env:LOCALAPPDATA 'Android\Sdk\sources\android-36\android\util\AtomicFile.java'
if((Get-FileHash $source).Hash -ne (Get-FileHash $sdkSource).Hash){throw 'Pinned SDK AtomicFile source differs'}
$out=Join-Path $env:TEMP ('lazywolf-profile-store-file-harness-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $out | Out-Null
$files=@(Get-ChildItem (Join-Path $PSScriptRoot 'src') -Recurse -Filter '*.java' | ForEach-Object FullName)
& (Join-Path $javaHome 'javac.exe') -encoding UTF-8 -cp "$classes;$($stdlib[0].FullName)" -d $out $files
if($LASTEXITCODE -ne 0){throw "javac failed: $LASTEXITCODE"}
& (Join-Path $javaHome 'java.exe') -ea -cp "$out;$classes;$($stdlib[0].FullName)" Check
if($LASTEXITCODE -ne 0){throw "file checks failed: $LASTEXITCODE"}
