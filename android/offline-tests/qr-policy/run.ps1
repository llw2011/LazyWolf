$ErrorActionPreference='Stop'
$android=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$javaHome='C:\Program Files\Android\Android Studio\jbr'
$kotlinHome='C:\Program Files\Android\Android Studio\plugins\Kotlin\kotlinc'
$env:JAVA_HOME=$javaHome
$env:PATH="$javaHome\bin;$env:PATH"
$out=Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Force $out | Out-Null
$jar=Join-Path $out 'qr-policy-check.jar'
& (Join-Path $javaHome 'bin\java.exe') "-Dkotlin.home=$kotlinHome" -cp (Join-Path $kotlinHome 'lib\kotlin-preloader.jar') org.jetbrains.kotlin.preloading.Preloader -cp (Join-Path $kotlinHome 'lib\kotlin-compiler.jar') org.jetbrains.kotlin.cli.jvm.K2JVMCompiler (Join-Path $android 'app\src\main\java\local\lazywolf\client\QrClaimPolicy.kt') (Join-Path $PSScriptRoot 'src\Check.kt') -include-runtime -d $jar
if($LASTEXITCODE -ne 0){throw 'Kotlin compilation failed'}
& (Join-Path $javaHome 'bin\java.exe') -jar $jar
if($LASTEXITCODE -ne 0){throw 'QR admission check failed'}
