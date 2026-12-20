[CmdletBinding()]
param(
    [string]$SdkPath = (Join-Path $env:LOCALAPPDATA 'Android\Sdk'),
    [string]$JavaPath = 'C:\Program Files\Android\Android Studio\jbr',
    [string]$GoToolsPath = (Join-Path $env:USERPROFILE 'go\bin'),
    [switch]$Online,
    [switch]$Emulator,
    [switch]$WindowAcceptance,
    [switch]$Release
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($WindowAcceptance -and ($Release -or $Emulator)) {
    throw 'Window acceptance requires a separate, debug-only phone package.'
}
$repo = Split-Path -Parent $PSScriptRoot
$android = Join-Path $repo 'android'
$ndk = Join-Path $SdkPath 'ndk\28.2.13676358'
$versionName = $releaseVersions.android
$versionCode = $releaseVersions.androidCode
# Keep release metadata distinct from any explicitly versioned prerelease build.
$channel = if ($versionName.Contains('-')) { 'prerelease' } else { 'release' }
$mobileVersion = 'v0.0.0-20260813181013-1960c775504c'
$buildTools = Join-Path $SdkPath 'build-tools\35.0.0'
$goArch = if ($Emulator) { 'amd64' } else { 'arm64' }
$nativeAbi = if ($Emulator) { 'x86_64' } else { 'arm64-v8a' }
$aarName = if ($Emulator) { 'lwmobile-emulator.aar' } else { 'lwmobile.aar' }
$appBuildDir = Join-Path $android $(if ($Emulator) { 'app\build-emulator' } elseif ($WindowAcceptance) { 'window-acceptance\build' } else { 'app\build' })
# All compiled products go to artifacts\releases.
$outputDir = Join-Path $repo $(if ($Release) { "artifacts\releases\android\$versionName" } elseif ($Emulator) { 'artifacts\releases\android-emulator' } else { 'artifacts\releases\android-debug' })
$debugSuffix = if ($Emulator) { 'emulator-debug' } elseif ($WindowAcceptance) { 'window-debug' } else { 'debug' }
$checkDir = Join-Path $repo ('.gotmp\android-check-' + [guid]::NewGuid().ToString('N'))
$envNames = @('JAVA_HOME', 'ANDROID_HOME', 'ANDROID_SDK_ROOT', 'ANDROID_NDK_HOME', 'PATH',
    'GOTOOLCHAIN', 'GOTMPDIR', 'GOPROXY', 'GOFLAGS', 'GOOS', 'GOARCH', 'CGO_ENABLED', 'CC', 'CXX')
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with code $LASTEXITCODE" }
}

function Get-TextHash([string]$Value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value)))).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Get-SourceFingerprint {
    # Include tracked and non-ignored untracked build inputs, including dirty contents;
    # ignored output, AAR, signing material and unrelated runtime state are excluded.
    $inputs = @('go.mod', 'go.sum', 'LICENSE', 'THIRD-PARTY-NOTICES.txt',
        'internal', 'mobile', 'android/app/src/main', 'android/app/build.gradle.kts',
        'android/app/src/test/java/local/lazywolf/client/BrowserScrollCheck.java',
        'android/app/src/test/java/local/lazywolf/client/DeviceAccessCheck.java',
        'android/build.gradle.kts', 'android/settings.gradle.kts', 'android/gradle.properties',
        'android/gradle/wrapper', 'android/gradlew.bat', 'scripts/build-android.ps1')
    $paths = @(& git -c core.quotepath=false ls-files --cached --others --exclude-standard -- @inputs)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate source inputs.' }
    # Gradle/Go may consume a file even if a user marked it ignored in Git.
    foreach ($root in @('android/app/src/main', 'mobile', 'internal')) {
        $directory = Join-Path $repo $root
        $actualFiles = @(Get-ChildItem -LiteralPath $directory -Recurse -Force -File)
        foreach ($item in $actualFiles) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A source input is a link.' }
            $relative = $item.FullName.Substring($repo.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
            $paths += $relative
        }
    }
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($path in @($paths | Sort-Object -Unique)) {
        $file = Join-Path $repo $path
        if (Test-Path -LiteralPath $file -PathType Leaf) {
            $lines.Add("$path`t$((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash)")
        } else { $lines.Add("$path`t<deleted>") }
    }
    if ($lines.Count -eq 0) { throw 'No source inputs found.' }
    return @{ hash = Get-TextHash ($lines -join "`n"); count = $lines.Count }
}

function Test-AndroidLicenseAssets([string]$Apk) {
    # Reject missing, stale, duplicate or mis-cased entries before copying a product.
    $expected = [ordered]@{
        'assets/licenses/LICENSE' = 'LICENSE'
        'assets/licenses/THIRD-PARTY-NOTICES.txt' = 'THIRD-PARTY-NOTICES.txt'
        'assets/licenses/zxing-LICENSE.txt' = 'android/app/src/main/assets/licenses/zxing-LICENSE.txt'
        'assets/licenses/zxing-NOTICE.txt' = 'android/app/src/main/assets/licenses/zxing-NOTICE.txt'
        'assets/NOIR-NOTICE.txt' = 'internal/privacycatalog/assets/NOIR-NOTICE.txt'
        'assets/privacy-rules.v2.json' = 'internal/privacycatalog/assets/privacy-rules.v2.json'
    }
    $archive = [IO.Compression.ZipFile]::OpenRead($Apk)
    try {
        foreach ($entry in $expected.Keys) {
            $matchesInApk = @($archive.Entries | Where-Object { $_.FullName -eq $entry })
            if ($matchesInApk.Count -ne 1 -or $matchesInApk[0].FullName -cne $entry -or !$matchesInApk[0].Length) {
                throw "Expected one non-empty Android asset: $entry"
            }
            $stream = $matchesInApk[0].Open()
            try { $hash = (Get-FileHash -Algorithm SHA256 -InputStream $stream).Hash }
            finally { $stream.Dispose() }
            if ($hash -ne (Get-FileHash -LiteralPath (Join-Path $repo $expected[$entry]) -Algorithm SHA256).Hash) {
                throw "Android asset does not match its source: $entry"
            }
        }
    } finally { $archive.Dispose() }
    Write-Output 'APK project license, third-party notices and privacy rules verified.'
}

function Test-NativePackage([string]$AarNative, [string]$MergedNative, [string]$StrippedNative,
    [string]$ApkNative, [string]$ReadElf) {
    foreach ($file in @($AarNative, $MergedNative, $StrippedNative, $ApkNative, $ReadElf)) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'Native verification input is unavailable.' }
    }
    $aarHash = (Get-FileHash -LiteralPath $AarNative -Algorithm SHA256).Hash
    if ((Get-FileHash -LiteralPath $MergedNative -Algorithm SHA256).Hash -ne $aarHash) {
        throw 'Merged native library differs from the inspected AAR.'
    }
    $apkHash = (Get-FileHash -LiteralPath $ApkNative -Algorithm SHA256).Hash
    if ((Get-FileHash -LiteralPath $StrippedNative -Algorithm SHA256).Hash -ne $apkHash) {
        throw 'APK native library differs from the stripped Gradle output.'
    }
    $elf = & $ReadElf -lW $ApkNative
    if ($LASTEXITCODE -ne 0) { throw 'Packaged native ELF inspection failed.' }
    $loads = @($elf | Where-Object { $_ -match '^\s*LOAD\s' })
    if ($loads.Count -eq 0 -or @($loads | Where-Object { $_ -notmatch '\s0x4000\s*$' }).Count -ne 0) {
        throw 'Packaged native library does not use the expected 16 KB LOAD alignment.'
    }
    return @{ aar = $aarHash; packaged = $apkHash }
}

if ($Release -and $Emulator) { throw 'Release is available only for the normal ARM64 phone build.' }
if ($Release) {
    foreach ($name in @('LAZYWOLF_SIGNING_KEYSTORE', 'LAZYWOLF_SIGNING_STORE_PASSWORD',
        'LAZYWOLF_SIGNING_KEY_ALIAS', 'LAZYWOLF_SIGNING_KEY_PASSWORD')) {
        if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name, 'Process'))) {
            throw 'Release signing environment is incomplete.'
        }
    }
    if (-not (Test-Path -LiteralPath $env:LAZYWOLF_SIGNING_KEYSTORE -PathType Leaf)) {
        throw 'Release signing keystore is unavailable.'
    }
    # Earlier release APKs (any version) are removed when the new one is published;
    # previous builds are not kept (no archive).
}

Push-Location $repo
try {
    foreach ($required in @((Join-Path $JavaPath 'bin\java.exe'),
        (Join-Path $SdkPath 'platforms\android-35\android.jar'),
        (Join-Path $ndk 'source.properties'), (Join-Path $GoToolsPath 'gomobile.exe'),
        (Join-Path $GoToolsPath 'gobind.exe'), (Join-Path $buildTools 'zipalign.exe'))) {
        if (-not (Test-Path -LiteralPath $required)) { throw "Missing tool: $required (see docs/android-build.md)" }
    }
    if ($Release) {
        foreach ($tool in @('apksigner.bat', 'aapt.exe')) {
            if (-not (Test-Path -LiteralPath (Join-Path $buildTools $tool))) { throw 'Missing Android APK inspection tool.' }
        }
    }
    $env:JAVA_HOME = $JavaPath
    $env:ANDROID_HOME = $SdkPath
    $env:ANDROID_SDK_ROOT = $SdkPath
    $env:ANDROID_NDK_HOME = $ndk
    $env:PATH = "$GoToolsPath;$(Join-Path $JavaPath 'bin');$env:PATH"
    $env:GOTOOLCHAIN = 'local'
    $env:GOTMPDIR = Join-Path $repo '.gotmp'
    $env:GOFLAGS = '-mod=readonly'
    if (-not $Online) { $env:GOPROXY = 'off' }
    if (-not $Online) {
        $gradleUser = if ($env:GRADLE_USER_HOME) { $env:GRADLE_USER_HOME } else { Join-Path $env:USERPROFILE '.gradle' }
        # Wrapper's URL-derived cache key for the pinned distributionUrl. --offline
        # alone does not prevent the wrapper from downloading Gradle itself.
        $gradleCache = Join-Path $gradleUser 'wrapper\dists\gradle-8.9-bin\90cnw93cvbtalezasaz0blq0a'
        if (-not (Test-Path -LiteralPath (Join-Path $gradleCache 'gradle-8.9\bin\gradle.bat')) -or
            -not (Test-Path -LiteralPath (Join-Path $gradleCache 'gradle-8.9-bin.zip.ok'))) {
            throw 'Gradle 8.9 is not cached. Run once with -Online to allow the pinned download.'
        }
    }
    New-Item -ItemType Directory -Path $checkDir -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $android 'app\libs') -Force | Out-Null

    $declaredMobile = & go list -m -f '{{.Version}}' golang.org/x/mobile
    if ($LASTEXITCODE -ne 0 -or $declaredMobile -ne $mobileVersion) { throw 'Unexpected x/mobile version in go.mod.' }
    foreach ($toolName in @('gomobile.exe', 'gobind.exe')) {
        $toolInfo = & go version -m (Join-Path $GoToolsPath $toolName)
        if ($LASTEXITCODE -ne 0 -or -not (($toolInfo -join "`n").Contains($mobileVersion))) {
            throw "$toolName must be built from x/mobile $mobileVersion."
        }
    }
    # Check the Android dependency graph without executing Android code.
    $env:GOOS = 'android'
    $env:GOARCH = $goArch
    $env:CGO_ENABLED = '0'
    if ($Emulator) {
        # Android/amd64 requires external linking even for the dependency check.
        # Match gomobile's API 28 NDK target without changing the ARM64 check.
        $compilerDir = Join-Path $ndk 'toolchains\llvm\prebuilt\windows-x86_64\bin'
        $cc = Join-Path $compilerDir 'x86_64-linux-android28-clang.cmd'
        $cxx = Join-Path $compilerDir 'x86_64-linux-android28-clang++.cmd'
        foreach ($compiler in @($cc, $cxx)) {
            if (-not (Test-Path -LiteralPath $compiler)) { throw "Missing NDK compiler: $compiler" }
        }
        $env:CC = $cc
        $env:CXX = $cxx
        $env:CGO_ENABLED = '1'
    }
    Invoke-Checked 'go' @('build', './mobile/lwmobile')
    Invoke-Checked 'go' @('vet', './mobile/lwmobile')
    $deps = & go list -deps ./mobile/lwmobile
    if ($LASTEXITCODE -ne 0) { throw 'Android dependency inspection failed.' }
    if ($deps | Where-Object { $_ -match '^(gvisor\.dev/|golang.org/x/sys/windows|lazywolf/internal/(client|console|secret|store)(/|$))' }) {
        throw 'Android binding contains a forbidden desktop dependency.'
    }

    # gomobile sets its own target and CGO toolchain; never change global settings.
    foreach ($name in @('GOOS', 'GOARCH', 'CGO_ENABLED')) { [Environment]::SetEnvironmentVariable($name, $null, 'Process') }
    if ($Emulator) {
        foreach ($name in @('CC', 'CXX')) { Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue }
    }
    $revision = & git rev-parse --short=12 HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read source revision.' }
    $dirty = & git status --porcelain
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read source status.' }
    if ($dirty) { $revision += '-dirty' }
    $sourceFingerprint = if ($Release) { Get-SourceFingerprint } else { $null }
    $sourceStatusHash = if ($Release) { Get-TextHash (@($dirty) -join "`n") } else { $null }
    $sourceCommit = if ($Release) { (& git rev-parse HEAD).Trim() } else { $null }
    if ($Release -and $LASTEXITCODE -ne 0) { throw 'Cannot read source commit.' }
    $aar = Join-Path (Join-Path $android 'app\libs') $aarName
    $ldflags = "-X lazywolf/internal/version.Version=$versionName -X lazywolf/internal/version.Commit=$revision -extldflags=-Wl,-z,max-page-size=16384"
    # -trimpath handles source paths, but gomobile also generates a go.mod with
    # an absolute replacement for the local module. Bind from a scratch module
    # at the same depth as gomobile-work-*/src-android-* so both can use one
    # relative replacement. The pinned generator's tidy only edits scratch files.
    $driver = Join-Path $checkDir 'src'
    New-Item -ItemType Directory -Path $driver | Out-Null
    Copy-Item -LiteralPath @('go.mod', 'go.sum') -Destination $driver
    $oldTmp, $oldTemp, $oldFlags, $oldWork = $env:TMP, $env:TEMP, $env:GOFLAGS, $env:GOWORK
    Push-Location $driver
    try {
        $env:GOWORK = 'off'
        $env:TMP = $env:TEMP = $env:GOTMPDIR
        $relativeRepo = [IO.Path]::GetRelativePath($driver, $repo).Replace('\', '/')
        Invoke-Checked 'go' @('mod', 'edit', '-module=gobind', '-require=lazywolf@v0.0.0', "-replace=lazywolf=$relativeRepo")
        $env:GOFLAGS = "$oldFlags `"-modfile=$driver\go.mod`""
        Invoke-Checked (Join-Path $GoToolsPath 'gomobile.exe') @('bind', '-trimpath', "-target=android/$goArch", '-androidapi', '28',
            '-javapkg', 'local.lazywolf.go', "-ldflags=$ldflags", '-o', $aar, 'lazywolf/mobile/lwmobile')
    } finally {
        Pop-Location
        $env:TMP, $env:TEMP, $env:GOFLAGS, $env:GOWORK = $oldTmp, $oldTemp, $oldFlags, $oldWork
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($aar)
    try {
        $nativeEntries = @($archive.Entries | Where-Object { $_.FullName -match '^jni/.+\.so$' })
        if ($nativeEntries.Count -ne 1 -or $nativeEntries[0].FullName -ne "jni/$nativeAbi/libgojni.so") {
            throw 'Unexpected native ABIs in the AAR.'
        }
        $nativeFile = Join-Path $checkDir 'libgojni.so'
        [IO.Compression.ZipFileExtensions]::ExtractToFile($nativeEntries[0], $nativeFile)
    } finally { $archive.Dispose() }
    if ($Release) { Assert-DistributionBytes @($nativeFile) }
    $readelf = Join-Path $ndk 'toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-readelf.exe'
    $elfInfo = & $readelf -lW $nativeFile
    if ($LASTEXITCODE -ne 0) { throw 'ELF inspection failed.' }
    $loads = @($elfInfo | Where-Object { $_ -match '^\s*LOAD\s' })
    if ($loads.Count -eq 0 -or @($loads | Where-Object { $_ -notmatch '\s0x4000\s*$' }).Count -ne 0) {
        throw 'The native library does not use the expected 16 KB LOAD alignment.'
    }

    $gradleArgs = @('-p', $android, '--no-daemon', '--console=plain',
        "-PlazywolfVersionName=$versionName", "-PlazywolfVersionCode=$versionCode")
    if (-not $Online) { $gradleArgs += '--offline' }
    if ($Emulator) { $gradleArgs += '-PemulatorAcceptance=true' }
    $gradleArgs += if ($WindowAcceptance) { '-PwindowAcceptance=true' } else { '-PwindowAcceptance=false' }
    if ($Release) {
        $gradleArgs += @('-PreleaseSigning=true', '-PuiAcceptance=false', '-PemulatorAcceptance=false',
            '-PprivacyAcceptance=false', '-PprivacyDnsLab=false',
            '-PmanualVpnAcceptance=false', '-PrealServerAcceptance=false', '-PsystemVpnFixture=false',
            ':app:assembleRelease', ':app:lintRelease')
    } elseif ($WindowAcceptance) {
        $gradleArgs += @(':app:assembleDebug', ':app:lintDebug')
    } else {
        $gradleArgs += @(':app:assembleDebug', ':app:assembleDebugAndroidTest', ':app:lintDebug')
    }
    $gradleArgs += @(':app:checkBrowserScroll', ':app:checkDeviceAccess')
    Invoke-Checked (Join-Path $android 'gradlew.bat') $gradleArgs
    # Exercise the exact preview math compiled for this APK, without requesting a camera.
    $variant = if ($Release) { 'release' } else { 'debug' }
    $compiled = Join-Path $appBuildDir "tmp\kotlin-classes\$variant"
    $previewCheck = Join-Path $android 'app\src\test\java\local\lazywolf\client\scan\PreviewTransformCheck.java'
    Invoke-Checked (Join-Path $JavaPath 'bin\java.exe') @('-cp', $compiled, $previewCheck)

    $apk = Join-Path $appBuildDir "outputs\apk\$variant\app-$variant.apk"
    Test-AndroidLicenseAssets $apk
    if ($Release) {
        Invoke-Checked (Join-Path $buildTools 'zipalign.exe') @('-c', '-P', '16', '4', $apk)
        Invoke-Checked (Join-Path $buildTools 'apksigner.bat') @('verify', '--verbose', '--print-certs', $apk)
        $badging = @(& (Join-Path $buildTools 'aapt.exe') dump badging $apk)
        if ($LASTEXITCODE -ne 0 -or -not ($badging | Where-Object {
            $_ -match "^package: name='local\.lazywolf\.client' versionCode='$versionCode' versionName='$([regex]::Escape($versionName))'"
        }) -or ($badging | Where-Object { $_ -match '^application-debuggable' })) {
            throw 'Unexpected release package, version, or debuggable state.'
        }
        $binaryManifest = @(& (Join-Path $buildTools 'aapt.exe') dump xmltree $apk AndroidManifest.xml)
        if ($LASTEXITCODE -ne 0 -or ($binaryManifest | Where-Object {
                $_ -match 'Acceptance|PrivacyNetwork|privacycheck|trafficprobe|android\.permission\.WAKE_LOCK|E: instrumentation'
            }) -or
            -not ($binaryManifest | Where-Object { $_ -match 'local\.lazywolf\.client\.vpn\.LwVpnService' }) -or
            -not ($binaryManifest | Where-Object { $_ -match 'local\.lazywolf\.client\.vpn\.NativeWorkerService' })) {
            throw 'Unexpected release manifest components.'
        }
        $currentFingerprint = Get-SourceFingerprint
        if ($sourceFingerprint.hash -ne $currentFingerprint.hash -or $sourceFingerprint.count -ne $currentFingerprint.count) {
            throw 'Source inputs changed during the build; release output was not copied.'
        }
        $statusAfter = & git status --porcelain
        if ($LASTEXITCODE -ne 0 -or $sourceStatusHash -ne (Get-TextHash (@($statusAfter) -join "`n"))) {
            throw 'Source working-tree status changed during the build; release output was not copied.'
        }
        # AGP strips native symbols: compare each stage to its own source bytes.
        $apkArchive = [IO.Compression.ZipFile]::OpenRead($apk)
        try {
            $packedNative = @($apkArchive.Entries | Where-Object { $_.FullName -match '^lib/.+\.so$' })
            if ($packedNative.Count -ne 1 -or $packedNative[0].FullName -ne "lib/$nativeAbi/libgojni.so") {
                throw 'Unexpected native ABIs in the APK.'
            }
            $apkNative = Join-Path $checkDir 'apk-libgojni.so'
            [IO.Compression.ZipFileExtensions]::ExtractToFile($packedNative[0], $apkNative)
        } finally { $apkArchive.Dispose() }
        $mergedNative = Join-Path $appBuildDir "intermediates\merged_native_libs\release\mergeReleaseNativeLibs\out\lib\$nativeAbi\libgojni.so"
        $strippedNative = Join-Path $appBuildDir "intermediates\stripped_native_libs\release\stripReleaseDebugSymbols\out\lib\$nativeAbi\libgojni.so"
        $nativeHashes = Test-NativePackage $nativeFile $mergedNative $strippedNative $apkNative $readelf
        Assert-ReleaseNotices @($apk)
        Assert-DistributionBytes @($apk)
        # Only the newest release APK is kept: earlier release versions are removed.
        $androidReleaseRoot = Split-Path -Parent $outputDir
        if (Test-Path -LiteralPath $androidReleaseRoot -PathType Container) {
            foreach ($previous in @(Get-ChildItem -LiteralPath $androidReleaseRoot -Force)) {
                Remove-Item -LiteralPath $previous.FullName -Recurse -Force -Confirm:$false
                Write-Output "Previous $channel APK $($previous.Name) removed."
            }
        }
        New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
        $outputApk = Join-Path $outputDir "lazywolf-$versionName.apk"
        Copy-Item -LiteralPath $apk -Destination $outputApk
        $manifest = [ordered]@{
            channel = $channel
            version = $versionName
            version_code = $versionCode
            source_commit = $sourceCommit
            source_revision_embedded = $revision
            source_dirty = [bool]$dirty
            source_status_sha256 = $sourceStatusHash
            source_inputs_sha256 = $sourceFingerprint.hash
            source_inputs_count = $sourceFingerprint.count
            abi = $nativeAbi
            min_sdk = 28
            target_sdk = 35
            native_page_alignment = 16384
            built_at_utc = [DateTime]::UtcNow.ToString('o')
            apk_sha256 = (Get-FileHash -LiteralPath $outputApk -Algorithm SHA256).Hash
            aar_sha256 = (Get-FileHash -LiteralPath $aar -Algorithm SHA256).Hash
            native_unstripped_sha256 = $nativeHashes.aar
            native_packaged_sha256 = $nativeHashes.packaged
        }
        $manifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $outputDir 'build-info.json') -Encoding utf8
        Write-Output "Built $channel APK: $outputApk"
        Write-Output "SHA256: $($manifest.apk_sha256)"
        Write-Output 'Go Android build/vet, dependency isolation, lint, ELF, APK alignment and APK signature verified.'
    } else {
        $testApk = Join-Path $appBuildDir 'outputs\apk\androidTest\debug\app-debug-androidTest.apk'
        Invoke-Checked (Join-Path $buildTools 'zipalign.exe') @('-c', '-P', '16', '4', $apk)
        if ($WindowAcceptance) {
            $badging = @(& (Join-Path $buildTools 'aapt.exe') dump badging $apk)
            if ($LASTEXITCODE -ne 0 -or !($badging -match "^package: name='local\.lazywolf\.client\.windowcheck'") -or
                !($badging -match '^application-debuggable') -or !($badging -match "^uses-permission: name='android.permission.INTERNET'") -or
                ($badging -match "^uses-permission: name='(?!android\.permission\.INTERNET')")) {
                throw 'Unexpected window acceptance package, permissions or debuggable state.'
            }
            $xml = @(& (Join-Path $buildTools 'aapt.exe') dump xmltree $apk AndroidManifest.xml)
            if ($LASTEXITCODE -ne 0 -or ($xml -match 'E: (service|receiver|provider|activity-alias|intent-filter)\b') -or
                @($xml -match 'E: activity\b').Count -ne 1 -or !($xml -match 'local\.lazywolf\.client\.WindowAcceptanceActivity')) {
                throw 'Window acceptance must expose only its test activity.'
            }
        }
        # Only the newest debug (or emulator) build of this kind is kept.
        if (Test-Path -LiteralPath $outputDir -PathType Container) {
            foreach ($previous in @(Get-ChildItem -LiteralPath $outputDir -Force)) {
                Remove-Item -LiteralPath $previous.FullName -Recurse -Force -Confirm:$false
            }
        }
        New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
        $outputApk = Join-Path $outputDir "lazywolf-$versionName-$debugSuffix.apk"
        $outputTest = Join-Path $outputDir "lazywolf-$versionName-$debugSuffix-tests.apk"
        Copy-Item -LiteralPath $apk -Destination $outputApk -Force
        $manifest = [ordered]@{
            version = $versionName
            source = $revision
            abi = $nativeAbi
            min_sdk = 28
            target_sdk = 35
            native_page_alignment = 16384
            built_at_utc = [DateTime]::UtcNow.ToString('o')
            apk_sha256 = (Get-FileHash -LiteralPath $outputApk -Algorithm SHA256).Hash
            aar_sha256 = (Get-FileHash -LiteralPath $aar -Algorithm SHA256).Hash
        }
        if ($WindowAcceptance) {
            $manifest['acceptance'] = 'window'
            $manifest['application_id'] = 'local.lazywolf.client.windowcheck'
        } else {
            Copy-Item -LiteralPath $testApk -Destination $outputTest -Force
            $manifest['test_apk_sha256'] = (Get-FileHash -LiteralPath $outputTest -Algorithm SHA256).Hash
        }
        $manifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $outputDir 'build-info.json') -Encoding utf8
        Write-Output "Built: $outputApk"
        Write-Output "SHA256: $($manifest.apk_sha256)"
        Write-Output 'Go Android build/vet, dependency isolation, lint, ELF and APK alignment passed.'
        if ($WindowAcceptance) { Write-Output 'Window acceptance only. No VPN or instrumentation package.' }
        else { Write-Output 'Device instrumentation is separate: see docs/android-build.md.' }
    }
} finally {
    foreach ($name in $envNames) {
        if ($null -eq $savedEnv[$name]) {
            # PowerShell 7.5/.NET 9 distinguishes absent variables from empty
            # strings; passing $null through string binding can leave an empty one.
            if (Test-Path -LiteralPath "Env:$name") {
                Remove-Item -LiteralPath "Env:$name" -ErrorAction Stop
            }
        } else {
            [Environment]::SetEnvironmentVariable($name, $savedEnv[$name], 'Process')
        }
    }
    Pop-Location
    # Only remove this invocation's private directory, never another build's work.
    $tempRoot = [IO.Path]::GetFullPath((Join-Path $repo '.gotmp')) + [IO.Path]::DirectorySeparatorChar
    $resolvedCheck = [IO.Path]::GetFullPath($checkDir)
    if ($resolvedCheck.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $resolvedCheck)) {
        Remove-Item -LiteralPath $resolvedCheck -Recurse -Force
    }
}
