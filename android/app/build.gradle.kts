import java.util.Properties
import org.gradle.api.artifacts.component.ModuleComponentIdentifier

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Emulator acceptance uses native x86_64 and keeps the phone build untouched.
val emulatorAcceptance = providers.gradleProperty("emulatorAcceptance").orNull == "true"
val uiAcceptance = providers.gradleProperty("uiAcceptance").orNull == "true"
val windowAcceptance = providers.gradleProperty("windowAcceptance").orNull == "true"
val privacyAcceptance = providers.gradleProperty("privacyAcceptance").orNull == "true"
val privacyDnsLab = providers.gradleProperty("privacyDnsLab").orNull == "true"
require(!privacyDnsLab || privacyAcceptance) { "The DNS lab requires the isolated privacy build" }
val releaseSigning = providers.gradleProperty("releaseSigning").orNull == "true"
val versionsFile = rootProject.layout.projectDirectory.file("../internal/version/release.properties")
val releaseVersions = Properties().apply { load(providers.fileContents(versionsFile).asText.get().reader()) }
val releaseVersionName = releaseVersions.getProperty("android") ?: error("Missing Android version")
val releaseVersionCode = releaseVersions.getProperty("androidCode").toInt()
require(providers.gradleProperty("lazywolfVersionName").orElse(releaseVersionName).get() == releaseVersionName &&
    providers.gradleProperty("lazywolfVersionCode").orElse(releaseVersionCode.toString()).get() == releaseVersionCode.toString()) {
    "Android inputs differ from internal/version/release.properties"
}
require(releaseVersionName.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,63}")) && releaseVersionCode > 0) {
    "Invalid Android version"
}
val acceptanceCount = listOf(emulatorAcceptance, uiAcceptance, privacyAcceptance, windowAcceptance).count { it }
require(!releaseSigning || acceptanceCount == 0) { "Release signing requires the normal phone build" }
require(acceptanceCount <= 1) { "Acceptance builds cannot be combined" }
if (emulatorAcceptance) {
    layout.buildDirectory.set(layout.projectDirectory.dir("build-emulator"))
} else if (uiAcceptance) {
    layout.buildDirectory.set(layout.projectDirectory.dir("../ui-acceptance/build"))
} else if (windowAcceptance) {
    layout.buildDirectory.set(layout.projectDirectory.dir("../window-acceptance/build"))
} else if (privacyDnsLab) {
    layout.buildDirectory.set(layout.projectDirectory.dir("../privacy-dns-lab/build"))
} else if (privacyAcceptance) {
    layout.buildDirectory.set(layout.projectDirectory.dir("../privacy-acceptance/build"))
}

android {
    namespace = "local.lazywolf.client"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "local.lazywolf.client"
        minSdk = 28
        targetSdk = 35
        versionCode = releaseVersionCode
        versionName = releaseVersionName
        // Live acceptance stays opt-in and separate from the default isolated suite.
        val manualVpnAcceptance = providers.gradleProperty("manualVpnAcceptance").orNull == "true"
        val realServerAcceptance = providers.gradleProperty("realServerAcceptance").orNull == "true"
        val systemVpnFixture = providers.gradleProperty("systemVpnFixture").orNull == "true"
        require(!(uiAcceptance || windowAcceptance) || !manualVpnAcceptance && !realServerAcceptance && !systemVpnFixture) {
            "UI acceptance cannot use VPN acceptance runners"
        }
        require(!privacyAcceptance || !manualVpnAcceptance && !realServerAcceptance && !systemVpnFixture) {
            "Privacy acceptance uses only its explicitly scoped runner"
        }
        require(listOf(manualVpnAcceptance, realServerAcceptance, systemVpnFixture).count { it } <= 1) {
            "Select only one live acceptance runner"
        }
        require(!systemVpnFixture || emulatorAcceptance) { "System VPN fixtures require the native emulator build" }
        testInstrumentationRunner = when {
            privacyAcceptance -> "local.lazywolf.client.PrivacyAcceptanceTestRunner"
            systemVpnFixture -> "local.lazywolf.client.SystemVpnFixtureRunner"
            realServerAcceptance -> "local.lazywolf.client.RealServerAcceptanceRunner"
            manualVpnAcceptance -> "local.lazywolf.client.VpnAcceptanceRunner"
            else -> "local.lazywolf.client.LazyWolfTestRunner"
        }
        if (privacyAcceptance) resValue("bool", "privacy_dns_lab", privacyDnsLab.toString())
        ndk { abiFilters += if (emulatorAcceptance || privacyDnsLab) "x86_64" else "arm64-v8a" }
    }

    // Framework-only instrumentation; no AndroidX or external test library.
    useLibrary("android.test.runner")
    useLibrary("android.test.base")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    if (releaseSigning) {
        val keystore = providers.environmentVariable("LAZYWOLF_SIGNING_KEYSTORE").orNull
        val storePasswordValue = providers.environmentVariable("LAZYWOLF_SIGNING_STORE_PASSWORD").orNull
        val keyAliasValue = providers.environmentVariable("LAZYWOLF_SIGNING_KEY_ALIAS").orNull
        val keyPasswordValue = providers.environmentVariable("LAZYWOLF_SIGNING_KEY_PASSWORD").orNull
        require(listOf(keystore, storePasswordValue, keyAliasValue, keyPasswordValue).all { !it.isNullOrBlank() }) {
            "Release signing environment is incomplete"
        }
        require(file(keystore!!).isFile) { "Release signing keystore is unavailable" }
        signingConfigs.create("internalRelease") {
            storeFile = file(keystore)
            storePassword = storePasswordValue
            keyAlias = keyAliasValue
            keyPassword = keyPasswordValue
        }
    }
    buildTypes {
        debug {
            if (uiAcceptance) applicationIdSuffix = ".uicheck"
            if (windowAcceptance) applicationIdSuffix = ".windowcheck"
            if (privacyAcceptance) applicationIdSuffix = ".privacycheck"
        }
        release {
            isMinifyEnabled = false
            isDebuggable = false
            if (releaseSigning) signingConfig = signingConfigs.getByName("internalRelease")
        }
    }
    if (uiAcceptance) {
        sourceSets.getByName("debug") {
            manifest.srcFile("src/uiAcceptance/AndroidManifest.xml")
            java.srcDir("src/uiAcceptance/java")
        }
    }
    if (windowAcceptance) {
        // Replace, don't overlay: this package has no VPN service, deep links, or other entry points.
        sourceSets.getByName("main").manifest.srcFile("src/windowAcceptance/AndroidManifest.xml")
        sourceSets.getByName("debug").java.srcDir("src/windowAcceptance/java")
        sourceSets.getByName("debug").res.srcDir("src/windowAcceptance/res")
    }
    if (privacyAcceptance) {
        sourceSets.getByName("debug") {
            manifest.srcFile("src/privacyAcceptance/AndroidManifest.xml")
            java.srcDir("src/privacyAcceptance/java")
            res.srcDir("src/privacyAcceptance/res")
        }
        sourceSets.getByName("androidTest").java.srcDir("src/privacyAcceptanceAndroidTest/java")
    }
    sourceSets.getByName("main").assets.srcDir("../../internal/privacycatalog/assets")
    packaging {
        jniLibs.useLegacyPackaging = false
    }
    lint {
        abortOnError = true
        warningsAsErrors = true
        // This distribution targets SDK 35 / arm64 phones, not Play/ChromeOS.
        // Kotlin 1.9.24 is pinned on purpose; do not fail the build when a newer stdlib exists.
        disable += setOf("OldTargetApi", "ChromeOsAbiSupport", "GradleDependency")
        // UI-only manifest removes this service; production source is still compiled.
        if (uiAcceptance) disable += "ForegroundServiceType"
        if (windowAcceptance) lintConfig = file("src/windowAcceptance/lint.xml")
    }
}

// Never register the repository root as an assets directory. Expose only the
// two legal documents and check the resolved graph, including transitive JARs.
abstract class PrepareLicenseAssets : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val documents: ConfigurableFileCollection

    @get:Input
    abstract val modules: ListProperty<String>

    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @TaskAction
    fun prepare() {
        val files = documents.files
        val notices = files.single { it.name == "THIRD-PARTY-NOTICES.txt" }
        val listed = notices.readLines().map { it.trim().substringBefore(' ') }.toSet()
        val missing = modules.get().filterNot { it in listed }
        check(missing.isEmpty()) { "Missing Android dependency notices: ${missing.joinToString()}" }
        val directory = output.dir("licenses").get().asFile
        files.forEach { it.copyTo(directory.resolve(it.name), overwrite = true) }
    }
}

val mobileLibrary = file(if (emulatorAcceptance || privacyDnsLab) "libs/lwmobile-emulator.aar" else "libs/lwmobile.aar")
androidComponents {
    // Acceptance artifacts are debug-only; never emit a normal-ID release under these properties.
    beforeVariants(selector().withBuildType("release")) { variant ->
        if (uiAcceptance || privacyAcceptance || windowAcceptance) variant.enable = false
    }
    onVariants { variant ->
        val coordinates = variant.runtimeConfiguration.incoming.artifacts.resolvedArtifacts.map { artifacts ->
            artifacts.mapNotNull { artifact ->
                val id = artifact.id.componentIdentifier
                if (id is ModuleComponentIdentifier) {
                    "${id.group}:${id.module}:${id.version}"
                } else {
                    check(artifact.file == mobileLibrary) { "Unreviewed Android library: ${artifact.file.name}" }
                    null
                }
            }.distinct().sorted()
        }
        val prepare = tasks.register<PrepareLicenseAssets>("prepare${variant.name.replaceFirstChar { it.uppercase() }}LicenseAssets") {
            documents.from(rootProject.file("../LICENSE"), rootProject.file("../THIRD-PARTY-NOTICES.txt"))
            modules.set(coordinates)
        }
        checkNotNull(variant.sources.assets).addGeneratedSourceDirectory(prepare, PrepareLicenseAssets::output)
    }
}

dependencies {
    implementation(files(mobileLibrary))
    implementation("org.jetbrains.kotlin:kotlin-stdlib:1.9.24")
    implementation("com.google.zxing:core:3.5.4")
}

// Use the APK's compiled Kotlin and the same runtime for device-free checks.
for (check in listOf("BrowserScroll", "DeviceAccess")) {
    tasks.register<JavaExec>("check$check") {
        val variant = if (releaseSigning) "release" else "debug"
        dependsOn("compile" + variant.replaceFirstChar { it.uppercase() } + "Kotlin")
        classpath(layout.buildDirectory.dir("tmp/kotlin-classes/$variant"),
            configurations.getByName(variant + "RuntimeClasspath").filter { it.name.startsWith("kotlin-stdlib-") })
        mainClass.set(file("src/test/java/local/lazywolf/client/${check}Check.java").absolutePath)
    }
}
