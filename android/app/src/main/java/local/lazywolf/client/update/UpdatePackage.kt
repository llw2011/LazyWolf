package local.lazywolf.client.update

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONObject
import java.io.DataInputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

internal class UnsupportedUpdate : IllegalArgumentException()

/** Only forward releases are eligible. The signed v1 format still carries a legacy flag. */
internal data class UpdatePackage(
    val version: String, val code: Long, val size: Long, val sha256: String
) {
    companion object {
        fun parse(json: String): UpdatePackage? {
            if (json.isEmpty()) return null
            val item = JSONObject(json)
            require(item.getString("product") == "android-arm64")
            if (item.get("rollback") == true) throw UnsupportedUpdate()
            require(item.get("rollback") == false)
            return UpdatePackage(
                item.getString("version"), item.getLong("code"), item.getLong("size"),
                item.getString("sha256")
            ).also {
                require(it.code in 1L..2_100_000_000L && it.size in 1L..256L * 1024 * 1024)
                require(it.version.matches(Regex("[0-9]{1,3}([.][0-9]{1,3}){2}")))
                require(it.sha256.matches(Regex("[0-9a-f]{64}")))
            }
        }
    }

    fun percent(received: Long, total: Long): Int {
        require(total == size && received in 0..size)
        return (received * 100 / size).toInt()
    }

    fun verify(context: Context, apk: File) {
        require(apk.isFile && apk.length() == size && "arm64-v8a" in Build.SUPPORTED_ABIS)
        val pm = context.packageManager
        @Suppress("DEPRECATION")
        val current = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val next = readArchive(pm, apk)
        verifyIdentity(current, next, signer(current), signer(next))
        verifyNative(apk)
    }

    // Android 9 and 10 gate archive certificate collection on GET_SIGNATURES.
    // Request both flags, but trust only SigningInfo's single current signer.
    @Suppress("DEPRECATION")
    internal fun readArchive(pm: PackageManager, apk: File): PackageInfo =
        requireNotNull(pm.getPackageArchiveInfo(apk.path,
            PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES))

    internal fun verifyNative(apk: File) {
        ZipFile(apk).use { archive ->
            val native = archive.entries().asSequence()
                .filter { it.name.startsWith("lib/") && it.name.endsWith(".so") }.single()
            require(native.name == "lib/arm64-v8a/libgojni.so")
            val header = ByteArray(20)
            DataInputStream(archive.getInputStream(native)).use { it.readFully(header) }
            // ELF64, little endian, EM_AARCH64. Folder naming alone is insufficient.
            require(header.copyOf(6).contentEquals(byteArrayOf(0x7f, 69, 76, 70, 2, 1)))
            require(header[18] == 0xb7.toByte() && header[19] == 0.toByte())
        }
    }

    private fun signer(info: PackageInfo): ByteArray =
        requireNotNull(info.signingInfo?.apkContentsSigners?.singleOrNull()).toByteArray()

    internal fun verifyIdentity(current: PackageInfo, next: PackageInfo, installedKey: ByteArray, newKey: ByteArray) {
        require(current.packageName == "local.lazywolf.client" && next.packageName == current.packageName)
        require(installedKey.isNotEmpty() && MessageDigest.isEqual(installedKey, newKey))
        require(code > current.longVersionCode && next.longVersionCode == code && next.versionName == version)
        val app = requireNotNull(next.applicationInfo)
        require(app.flags and (ApplicationInfo.FLAG_DEBUGGABLE or ApplicationInfo.FLAG_TEST_ONLY) == 0)
        require(app.minSdkVersion <= Build.VERSION.SDK_INT)
        require(app.targetSdkVersion >= requireNotNull(current.applicationInfo).targetSdkVersion)
    }

    /** Hash the bytes actually written to the uncommitted session. A stale or
     * replaced cache file must never reach the system confirmation screen. */
    fun copyVerified(input: InputStream, output: OutputStream) {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        var written = 0L
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            written += count
            require(written <= size)
            digest.update(buffer, 0, count)
            output.write(buffer, 0, count)
        }
        val expected = sha256.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        require(written == size && MessageDigest.isEqual(digest.digest(), expected))
    }
}
