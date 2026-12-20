@file:Suppress("DEPRECATION")

package local.lazywolf.client.update

import android.content.ComponentName
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.test.InstrumentationTestCase
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** No network, production profile, system install session or system prompt. */
class UpdatePackageTest : InstrumentationTestCase() {
    private val manifest = """{"product":"android-arm64","version":"1.0.2","code":41,"size":3,
        "sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","rollback":false}"""
    private val release get() = requireNotNull(UpdatePackage.parse(manifest))

    fun testManifestAndActualByteProgress() {
        assertNull(UpdatePackage.parse(""))
        rejected { UpdatePackage.parse(manifest.replace("false", "true")) }
        rejected { UpdatePackage.parse(manifest.replace("false", "\"false\"")) }
        rejected { UpdatePackage.parse(manifest.replace("android-arm64", "windows-amd64")) }
        rejected { UpdatePackage.parse(manifest.replace("\"size\":3", "\"size\":268435457")) }
        rejected { UpdatePackage.parse(manifest.replace("1.0.2", "invalid")) }
        assertEquals(listOf(0, 33, 66, 100), (0L..3L).map { release.percent(it, 3) })
        rejected { release.percent(4, 3) }
        rejected { release.percent(1, 9) }
    }

    fun testUpgradeRequiresHigherCodeSamePackageSameSignerAndReleaseBuild() {
        val installed = info(40)
        val next = info(41)
        val signer = byteArrayOf(1)
        fun verify() = release.verifyIdentity(installed, next, signer, signer)
        verify()
        rejected { release.verifyIdentity(installed, next, signer, byteArrayOf(2)) }
        rejected { release.verifyIdentity(installed, next, byteArrayOf(), byteArrayOf()) }
        rejected { release.verifyIdentity(info(41), next, signer, signer) }
        rejected { release.verifyIdentity(info(42), next, signer, signer) }
        rejected { release.verifyIdentity(installed, info(42), signer, signer) }
        next.versionName = "1.0.1"
        rejected { verify() }
        next.versionName = release.version
        next.applicationInfo!!.flags = ApplicationInfo.FLAG_DEBUGGABLE
        rejected { verify() }
        next.applicationInfo!!.flags = ApplicationInfo.FLAG_TEST_ONLY
        rejected { verify() }
        next.applicationInfo!!.flags = 0
        next.packageName = "example.other"
        rejected { verify() }
        installed.packageName = next.packageName
        rejected { verify() }
    }

    fun testDownloadedArchiveCollectsActualSigner() {
        val context = instrumentation.targetContext
        val pm = context.packageManager
        val current = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val file = File.createTempFile("lazywolf-", ".part", context.cacheDir)
        try {
            File(context.applicationInfo.sourceDir).copyTo(file, overwrite = true)
            val archive = release.readArchive(pm, file)
            val signer = requireNotNull(current.signingInfo).apkContentsSigners.single()
            assertEquals(signer, requireNotNull(archive.signingInfo).apkContentsSigners.single())
        } finally {
            file.delete()
        }
    }

    fun testStagedBytesMustMatchManifestEvenAfterVerification() {
        fun copy(value: String): String {
            val output = ByteArrayOutputStream()
            release.copyVerified(value.byteInputStream(), output)
            return output.toByteArray().decodeToString()
        }
        assertEquals("abc", copy("abc"))
        rejected { copy("ab") }
        rejected { copy("abcd") }
        rejected { copy("abd") }
    }

    fun testAbiMustMatchNativeHeaderAndFolder() {
        val apk = File.createTempFile("update-test-", ".apk", instrumentation.targetContext.cacheDir)
        fun verify(abi: String, machine: Int) {
            val header = ByteArray(20)
            byteArrayOf(127, 69, 76, 70, 2, 1).copyInto(header)
            header[18] = machine.toByte()
            ZipOutputStream(apk.outputStream()).use {
                it.putNextEntry(ZipEntry("lib/$abi/libgojni.so"))
                it.write(header)
            }
            release.verifyNative(apk)
        }
        try {
            verify("arm64-v8a", 183)
            rejected { verify("arm64-v8a", 62) }
            rejected { verify("x86_64", 183) }
        } finally { apk.delete() }
    }

    fun testInstallerIsPrivateAndRejectsUnownedSessionCallbacks() {
        val context = instrumentation.targetContext
        val pm = context.packageManager
        assertFalse(pm.getReceiverInfo(ComponentName(context, UpdateInstallReceiver::class.java), 0).exported)
        assertFalse(pm.getActivityInfo(ComponentName(context, UpdateActivity::class.java), 0).exported)
        assertFalse(UpdateInstaller(context).owns(Intent().putExtra(PackageInstaller.EXTRA_SESSION_ID, 1)))
    }

    private fun info(code: Long) = PackageInfo().apply {
        packageName = "local.lazywolf.client"
        versionName = release.version
        longVersionCode = code
        applicationInfo = ApplicationInfo().apply {
            minSdkVersion = 28
            targetSdkVersion = 35
        }
    }

    private fun rejected(block: () -> Unit) {
        try { block(); fail("unexpectedly accepted an invalid update") }
        catch (_: IllegalArgumentException) { /* expected */ }
    }
}
