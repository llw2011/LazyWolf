$ErrorActionPreference = 'Stop'
$android = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$javaRoot = 'C:\Program Files\Android\Android Studio\jbr'
$kotlinRoot = 'C:\Program Files\Android\Android Studio\plugins\Kotlin\kotlinc'
$out = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Force $out | Out-Null
$jar = Join-Path $out 'service-launch-check.jar'
& (Join-Path $javaRoot 'bin\java.exe') "-Dkotlin.home=$kotlinRoot" -cp (Join-Path $kotlinRoot 'lib\kotlin-preloader.jar') org.jetbrains.kotlin.preloading.Preloader -cp (Join-Path $kotlinRoot 'lib\kotlin-compiler.jar') org.jetbrains.kotlin.cli.jvm.K2JVMCompiler (Join-Path $android 'app\src\main\java\local\lazywolf\client\ServiceLaunchPolicy.kt') (Join-Path $PSScriptRoot 'src\Check.kt') -include-runtime -d $jar
if ($LASTEXITCODE -ne 0) { throw 'Service launch policy compilation failed' }
& (Join-Path $javaRoot 'bin\java.exe') -jar $jar
if ($LASTEXITCODE -ne 0) { throw 'Service launch policy checks failed' }
