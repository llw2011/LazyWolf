$ErrorActionPreference='Stop'
$android=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$javaHome='C:\Program Files\Android\Android Studio\jbr'
$kotlinHome='C:\Program Files\Android\Android Studio\plugins\Kotlin\kotlinc'
$cache=Join-Path $env:USERPROFILE '.gradle\caches\modules-2\files-2.1\com.google.zxing\core\3.5.4'
$jars=@(Get-ChildItem -LiteralPath $cache -Recurse -Filter 'core-3.5.4.jar' -File -ErrorAction SilentlyContinue)
if($jars.Count -ne 1){throw 'ZXing core 3.5.4 is not cached; this test does not download dependencies'}
$out=Join-Path $PSScriptRoot 'build\decode'; New-Item -ItemType Directory -Path $out -Force | Out-Null
$source=Join-Path $android 'app\src\main\java\local\lazywolf\client\scan'
& (Join-Path $javaHome 'bin\java.exe') -cp "$(Join-Path $kotlinHome 'lib')\*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -kotlin-home $kotlinHome -classpath $jars[0].FullName (Join-Path $source 'QrLuminance.kt') (Join-Path $source 'QrDecoder.kt') -d $out
if($LASTEXITCODE -ne 0){throw 'Kotlin compile failed'}
$cp="$out;$(Join-Path $kotlinHome 'lib\kotlin-stdlib.jar');$($jars[0].FullName)"
& (Join-Path $javaHome 'bin\javac.exe') -encoding UTF-8 -cp $cp -d $out (Join-Path $PSScriptRoot 'src\DecoderCheck.java')
if($LASTEXITCODE -ne 0){throw 'Java compile failed'}
& (Join-Path $javaHome 'bin\java.exe') -cp $cp local.lazywolf.client.scan.DecoderCheck
if($LASTEXITCODE -ne 0){throw 'QR decoder checks failed'}
