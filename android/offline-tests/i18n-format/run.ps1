$ErrorActionPreference='Stop'
$android=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$javaHome='C:\Program Files\Android\Android Studio\jbr'
$env:JAVA_HOME=$javaHome
$env:ANDROID_HOME=Join-Path $env:LOCALAPPDATA 'Android\Sdk'
Push-Location $android
try { & .\gradlew.bat :app:compileDebugKotlin; if ($LASTEXITCODE -ne 0) { throw 'Kotlin compilation failed' } }
finally { Pop-Location }
$classes=Join-Path $android 'app\build\tmp\kotlin-classes\debug'
$stdlibRoot=Join-Path $env:USERPROFILE '.gradle\caches\modules-2\files-2.1\org.jetbrains.kotlin\kotlin-stdlib\1.9.24'
$stdlibs=@(Get-ChildItem -LiteralPath $stdlibRoot -Recurse -File -Filter 'kotlin-stdlib-1.9.24.jar')
if($stdlibs.Count -ne 1) { throw 'Kotlin standard library unavailable' }
$out=Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Force $out | Out-Null
$cp="$classes;$($stdlibs[0].FullName)"
& (Join-Path $javaHome 'bin\javac.exe') -encoding UTF-8 -cp $cp -d $out (Join-Path $PSScriptRoot 'src\Check.java')
if($LASTEXITCODE -ne 0) { throw 'javac failed' }
& (Join-Path $javaHome 'bin\java.exe') -cp "$out;$cp" Check
if($LASTEXITCODE -ne 0) { throw 'formatter test failed' }
