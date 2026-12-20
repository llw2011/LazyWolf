$ErrorActionPreference='Stop'
$classes=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\app\build\tmp\kotlin-classes\debug'))
$javaHome='C:\Program Files\Android\Android Studio\jbr'
$stdlibRoot=Join-Path $env:USERPROFILE '.gradle\caches\modules-2\files-2.1\org.jetbrains.kotlin\kotlin-stdlib\1.9.24'
$stdlibs=@(Get-ChildItem -LiteralPath $stdlibRoot -Recurse -File -Filter 'kotlin-stdlib-1.9.24.jar')
if($stdlibs.Count -ne 1 -or -not (Test-Path -LiteralPath (Join-Path $classes 'local\lazywolf\client\vpn\VpnController.class'))) {throw 'missing classes'}
$out=Join-Path $PSScriptRoot ('build\run-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out -Force | Out-Null
$sources=@(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Recurse -File -Filter '*.java' | ForEach-Object FullName)
$sdk=if($env:ANDROID_HOME){$env:ANDROID_HOME}else{Join-Path $env:LOCALAPPDATA 'Android\Sdk'}
$cp="$classes;$($stdlibs[0].FullName);$(Join-Path $sdk 'platforms\android-35\android.jar')"
& (Join-Path $javaHome 'bin\javac.exe') -encoding UTF-8 -cp $cp -d $out @sources
if($LASTEXITCODE -ne 0){throw 'javac failed'}
& (Join-Path $javaHome 'bin\java.exe') -cp "$out;$cp" local.lazywolf.client.vpn.JournalControllerCheck
if($LASTEXITCODE -ne 0){throw 'controller check failed'}
& (Join-Path $javaHome 'bin\java.exe') -cp "$out;$cp" local.lazywolf.client.vpn.FilterSaveDuringStartCheck
if($LASTEXITCODE -ne 0){throw 'filter save during startup check failed'}

& (Join-Path $javaHome 'bin\java.exe') -cp "$out;$cp" local.lazywolf.client.vpn.RemoteControllerCheck
if($LASTEXITCODE -ne 0){throw 'remote controller check failed'}
& (Join-Path $javaHome 'bin\java.exe') -cp "$out;$cp" local.lazywolf.client.vpn.NativeRuntimeOwnershipCheck
if($LASTEXITCODE -ne 0){throw 'runtime ownership check failed'}
& (Join-Path $javaHome 'bin\java.exe') -cp "$out;$cp" local.lazywolf.client.vpn.LateSystemAfterStopCheck contract
if($LASTEXITCODE -ne 0){throw 'late system start check failed'}

$unitClasses=Join-Path (Split-Path $classes -Parent) 'debugUnitTest'
if(!(Test-Path -LiteralPath $unitClasses)){throw 'Run :app:compileDebugUnitTestKotlin before the policy checks'}
foreach($name in @('DesiredConnectionJournalPolicyCheck','NativeWorkerGateCheck')) {
 & (Join-Path $javaHome 'bin\java.exe') -cp "$unitClasses;$cp" ("local.lazywolf.client.vpn."+$name)
 if($LASTEXITCODE -ne 0){throw "$name failed"}
}
