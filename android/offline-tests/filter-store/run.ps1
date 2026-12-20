[CmdletBinding()]
param(
    [string]$Jdk = 'C:\Program Files\Android\Android Studio\jbr',
    [string]$Kotlin = 'C:\Program Files\Android\Android Studio\plugins\Kotlin\kotlinc',
    [string]$Sdk = (Join-Path $env:LOCALAPPDATA 'Android\Sdk')
)
$ErrorActionPreference = 'Stop'
$android = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$out = Join-Path $PSScriptRoot 'build'
$framework = Join-Path $Sdk 'platforms\android-35\android.jar'
$jsonRoot = Join-Path $Sdk 'sources\android-36\org\json'
$atomicRoot = Join-Path $android 'offline-tests\profile-store-file-harness\src'
$atomic = Join-Path $atomicRoot 'android\util\AtomicFile.java'
$sdkAtomic = Join-Path $Sdk 'sources\android-36\android\util\AtomicFile.java'
foreach ($path in @($framework, $jsonRoot, $sdkAtomic, (Join-Path $Kotlin 'lib\kotlin-compiler.jar'))) {
    if (-not (Test-Path -LiteralPath $path)) { throw 'Existing offline test dependency is unavailable; nothing was downloaded.' }
}
if ((Get-FileHash -LiteralPath $atomic).Hash -ne (Get-FileHash -LiteralPath $sdkAtomic).Hash) { throw 'Pinned AtomicFile source differs from the SDK.' }
New-Item -ItemType Directory -Path $out -Force | Out-Null
# File.renameTo cannot replace an existing file on Windows. The desktop test
# uses a marked rename adapter; this does not test Android filesystem durability.
$atomicText = [IO.File]::ReadAllText($atomic)
$needle = 'source.renameTo(target)'
if ([regex]::Matches($atomicText, [regex]::Escape($needle)).Count -ne 1) { throw 'AtomicFile rename adaptation no longer matches.' }
$adapted = Join-Path $out 'AtomicFile.java'
[IO.File]::WriteAllText($adapted, $atomicText.Replace($needle, 'WindowsAtomicRename.rename(source, target)'), [Text.UTF8Encoding]::new($false))
$stubs = @(Get-ChildItem -LiteralPath (Join-Path $atomicRoot 'android') -Recurse -File -Filter '*.java' |
    Where-Object { $_.FullName -ne (Join-Path $atomicRoot 'android\content\Context.java') -and $_.FullName -ne $atomic } | ForEach-Object FullName)
$stubs += $adapted
$stubs += Join-Path $atomicRoot 'libcore\io\IoUtils.java'
$stubs += @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Recurse -File -Filter '*.java' | ForEach-Object FullName)
$json = @(Get-ChildItem -LiteralPath $jsonRoot -File -Filter '*.java' | ForEach-Object FullName)
$source = Join-Path $android 'app\src\main\java\local\lazywolf\client\filter'
& (Join-Path $Jdk 'bin\javac.exe') -encoding UTF-8 -cp $framework -d $out @stubs @json `
    (Join-Path $source 'PrivacyDomains.java') (Join-Path $source 'PrivacySafety.java')
if ($LASTEXITCODE -ne 0) { throw 'Framework fixture compilation failed' }
$classpath = "$out;$framework"
& (Join-Path $Jdk 'bin\java.exe') -cp "$(Join-Path $Kotlin 'lib')\*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler `
    -kotlin-home $Kotlin -classpath $classpath -d $out `
    (Join-Path $source 'AppFilterStore.kt') (Join-Path $source 'NetworkAppInventory.kt') `
    (Join-Path $source 'PrivacyCatalog.kt') (Join-Path $source 'PrivacyBlockHits.kt') `
    (Join-Path $PSScriptRoot 'src\StoreCheck.kt') (Join-Path $PSScriptRoot 'src\CatalogCheck.kt') (Join-Path $PSScriptRoot 'src\BlockHitsCheck.kt')
if ($LASTEXITCODE -ne 0) { throw 'Actual filter store compilation failed' }
& (Join-Path $Jdk 'bin\java.exe') -ea -cp "$classpath;$(Join-Path $Kotlin 'lib\kotlin-stdlib.jar')" `
    local.lazywolf.client.filter.StoreCheckKt $out (Join-Path (Split-Path -Parent $android) 'internal\privacycatalog\assets')
if ($LASTEXITCODE -ne 0) { throw 'Filter store file checks failed' }
