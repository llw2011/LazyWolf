param([string]$JavaHome = 'C:\Program Files\Android\Android Studio\jbr')
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$javac = Join-Path $JavaHome 'bin\javac.exe'
$java = Join-Path $JavaHome 'bin\java.exe'
if (-not (Test-Path -LiteralPath $javac) -or -not (Test-Path -LiteralPath $java)) {
    throw "JDK not found at $JavaHome. Supply -JavaHome pointing to a JDK."
}
$out = Join-Path $root 'build'
New-Item -ItemType Directory -Path $out -Force | Out-Null
& $javac -encoding UTF-8 -d $out (Join-Path $root 'RecoveryModel.java') (Join-Path $root 'RecoveryModelTest.java')
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }
& $java -cp $out RecoveryModelTest
if ($LASTEXITCODE -ne 0) { throw 'Reference model tests failed.' }
