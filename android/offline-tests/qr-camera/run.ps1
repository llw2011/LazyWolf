$ErrorActionPreference='Stop'
$android=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$javaHome='C:\Program Files\Android\Android Studio\jbr'
$kotlinHome='C:\Program Files\Android\Android Studio\plugins\Kotlin\kotlinc'
$env:JAVA_HOME=$javaHome
$out=Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Path $out -Force | Out-Null
& (Join-Path $javaHome 'bin\java.exe') -cp "$(Join-Path $kotlinHome 'lib')\*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -kotlin-home $kotlinHome (Join-Path $android 'app\src\main\java\local\lazywolf\client\scan\QrLuminance.kt') -d $out
if($LASTEXITCODE -ne 0){throw 'Kotlin compile failed'}
$cp="$out;$(Join-Path $kotlinHome 'lib\kotlin-stdlib.jar')"
& (Join-Path $javaHome 'bin\javac.exe') -encoding UTF-8 -cp $cp -d $out (Join-Path $PSScriptRoot 'src\Check.java')
if($LASTEXITCODE -ne 0){throw 'Java compile failed'}
& (Join-Path $javaHome 'bin\java.exe') -cp $cp local.lazywolf.client.scan.Check
if($LASTEXITCODE -ne 0){throw 'QR luminance checks failed'}
