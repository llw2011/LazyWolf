plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Emulator acceptance uses native x86_64 and keeps the phone build untouched.
val emulatorAcceptance = providers.gradleProperty("emulatorAcceptance").orNull == "true"
val uiAcceptance = providers.gradleProperty("uiAcceptance").orNull == "true"
val privacyAcceptance = providers.gradleProperty("privacyAcceptance").orNull == "true"
val privacyDnsLab = providers.gradleProperty("privacyDnsLab").orNull == "true"
require(!privacyDnsLab || privacyAcceptance) { "The DNS lab requires the isolated privacy build" }
val releaseSigning = providers.gradleProperty("releaseSigning").orNull == "true"
val releaseVersionName = providers.gradleProperty("lazywolfVersionName").orElse("0.1.5").get()
val releaseVersionCode = providers.gradleProperty("lazywolfVersionCode").orElse("18").get().toInt()
require(releaseVersionName.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,63}")) && releaseVersionCode > 0) {
    "Invalid Android version"
}
require(!releaseSigning || !uiAcceptance && !emulatorAcceptance && !privacyAcceptance) { "Release signing requires the normal phone build" }
require(listOf(emulatorAcceptance, uiAcceptance, privacyAcceptance).count { it } <= 1) { "Acceptance builds cannot be combined" }
if (emulatorAcceptance) {
    layout.buildDirectory.set(layout.projectDirectory.dir("build-emulator"))
} else if (uiAcceptance) {
    layout.buildDirectory.set(layout.projectDirectory.dir("../ui-acceptance/build"))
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
        require(!uiAcceptance || !manualVpnAcceptance && !realServerAcceptance && !systemVpnFixture) {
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
        disable += setOf("OldTargetApi", "ChromeOsAbiSupport")
        // UI-only manifest removes this service; production source is still compiled.
        if (uiAcceptance) disable += "ForegroundServiceType"
    }
}

// Acceptance artifacts are debug-only; never emit a normal-ID release under these properties.
androidComponents {
    beforeVariants(selector().withBuildType("release")) { variant ->
        if (uiAcceptance || privacyAcceptance) variant.enable = false
    }
}

dependencies {
    implementation(files(if (emulatorAcceptance || privacyDnsLab) "libs/lwmobile-emulator.aar" else "libs/lwmobile.aar"))
    implementation("org.jetbrains.kotlin:kotlin-stdlib:1.9.24")
    implementation("com.google.zxing:core:3.5.4")
}
