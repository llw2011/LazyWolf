param([string]$JavaHome = 'C:\Program Files\Android\Android Studio\jbr')
$ErrorActionPreference = 'Stop'
$javac = Join-Path $JavaHome 'bin\javac.exe'
$java = Join-Path $JavaHome 'bin\java.exe'
if (-not (Test-Path -LiteralPath $javac) -or -not (Test-Path -LiteralPath $java)) { throw "JDK not found at $JavaHome" }
$out = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Path $out -Force | Out-Null
& $javac -encoding UTF-8 -d $out (Join-Path $PSScriptRoot 'RecoveryMachine.java') (Join-Path $PSScriptRoot 'RecoveryMachineTest.java')
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }
& $java -cp $out RecoveryMachineTest
if ($LASTEXITCODE -ne 0) { throw 'State-machine tests failed.' }
