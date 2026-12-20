[CmdletBinding()]
param([string]$Jdk = 'C:\Program Files\Android\Android Studio\jbr')
$ErrorActionPreference = 'Stop'
$android = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$source = Join-Path $android 'app\src\main\java\local\lazywolf\client\FilterEditorState.java'
$out = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Path $out -Force | Out-Null
& (Join-Path $Jdk 'bin\javac.exe') -encoding UTF-8 --release 17 -d $out $source (Join-Path $PSScriptRoot 'src\FilterEditorCheck.java')
if ($LASTEXITCODE -ne 0) { throw 'Filter editor compile failed' }
& (Join-Path $Jdk 'bin\java.exe') -cp $out FilterEditorCheck
if ($LASTEXITCODE -ne 0) { throw 'Filter editor checks failed' }
