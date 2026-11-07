package local.lazywolf.client

import android.app.Activity
import android.app.Instrumentation
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Opt-in setup for a disposable official x86_64 emulator only. Unlike the isolated
 * test runner, this keeps the production Application and its default store so a
 * later normal process can exercise system VPN restart/reboot behavior. It never
 * starts a VPN, grants consent, changes settings, or overrides newApplication.
 */
class SystemVpnFixtureRunner : Instrumentation() {
    private var action: String? = null

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        if (arguments?.getString("confirmEmulatorSystemFixture") != "yes") {
            complete("SYSTEM_VPN_FIXTURE_REFUSED", "confirmation_required")
            return
        }
        val requested = arguments.getString("action")
        if (requested !in setOf("prepare", "cleanup")) {
            complete("SYSTEM_VPN_FIXTURE_REFUSED", "action_required")
            return
        }
        if (Build.HARDWARE != "ranchu" || "x86_64" !in Build.SUPPORTED_ABIS ||
            !OFFICIAL_EMULATOR.matches(Build.FINGERPRINT)) {
            complete("SYSTEM_VPN_FIXTURE_REFUSED", "official_emulator_required")
            return
        }
        action = requested
        start()
    }

    override fun onStart() {
        val requested = action ?: return
        var app: LazyWolfApplication? = null
        var reserved = false
        var failure: String? = null
        var outcome = "unchanged"
        try {
            val application = targetContext.applicationContext as? LazyWolfApplication
                ?: fail("production_application_required")
            if (application.javaClass != LazyWolfApplication::class.java) fail("production_application_required")
            app = application
            requireNoVpn()
            onMain {
                if (!application.vpn.beginProfileEdit()) fail("vpn_busy")
                reserved = true
            }
            requireNoVpn()
            val store = ProfileStore(application)
            if (requested == "prepare") {
                if (store.load() != null) fail("default_store_not_empty")
                prepare(store)
                outcome = "prepared"
            } else {
                val existing = store.load()
                if (existing == null) {
                    outcome = "already_empty"
                } else {
                    requireFixtureProfile(JSONObject(existing.profileJson))
                    requireStoredFixtureKeys(store)
                    requireNoVpn()
                    // Authentication and the complete synthetic identity are
                    // required before touching the default store's key or file.
                    store.delete()
                    if (store.load() != null) fail("cleanup_verify")
                    outcome = "cleaned"
                }
            }
        } catch (error: FixtureFailure) {
            failure = error.code
        } catch (_: Exception) {
            failure = "fixture_operation"
        } catch (_: LinkageError) {
            failure = "native_unavailable"
        } finally {
            val application = app
            if (reserved && application != null) {
                try { onMain { application.vpn.endProfileEdit() } }
                catch (_: Exception) { if (failure == null) failure = "reservation_release" }
            }
        }
        complete(if (failure == null) "SYSTEM_VPN_FIXTURE_OK" else "SYSTEM_VPN_FIXTURE_FAILED", failure, outcome)
    }

    private fun prepare(store: ProfileStore) {
        var privateKey: ByteArray? = null
        var psk: ByteArray? = null
        try {
            val bytes = readFixture()
            val fixture = try {
                val json = bytes.toString(Charsets.UTF_8)
                val encoded = json.toByteArray(Charsets.UTF_8)
                try { if (!encoded.contentEquals(bytes)) fail("fixture_encoding") }
                finally { encoded.fill(0) }
                JSONObject(json)
            } finally { bytes.fill(0) }
            if (fixture.keys().asSequence().toSet() != setOf("profile", "private_key", "preshared_key")) {
                fail("fixture_shape")
            }
            val profile = fixture.getJSONObject("profile")
            requireFixtureProfile(profile)
            try {
                privateKey = decodeFixtureKey(fixture.getString("private_key"), clientKey = true)
                psk = decodeFixtureKey(fixture.getString("preshared_key"), clientKey = false)
            } finally {
                fixture.remove("private_key")
                fixture.remove("preshared_key")
            }
            requireNoVpn()
            store.preflight()
            val json = profile.toString()
            store.save(json, privateKey ?: fail("fixture_key"), psk ?: fail("fixture_key"))
            if (store.load()?.profileJson != json) fail("prepare_verify")
            requireStoredFixtureKeys(store)
        } finally {
            privateKey?.fill(0)
            psk?.fill(0)
        }
    }

    private fun requireFixtureProfile(profile: JSONObject) {
        if (profile.keys().asSequence().toSet() != PROFILE_FIELDS || profile.getInt("schema") != 1 ||
            profile.getString("name") != "home" || profile.getString("device_name") != "Test VPN" ||
            profile.getString("device_id") != "dev_manual_vpn_fixture" ||
            profile.getString("address") != "10.66.66.20/32" || profile.getInt("mtu") != 1420 ||
            profile.getString("server_public_key") != SERVER_PUBLIC_KEY ||
            profile.getString("resolver") != "127.0.0.1:53" || profile.getInt("persistent_keepalive") != 1 ||
            !profile.getBoolean("preshared_key")) fail("fixture_scope")
        val endpoints = profile.getJSONArray("endpoints")
        if (endpoints.length() != 1) fail("fixture_scope")
        val endpoint = LOOPBACK_ENDPOINT.matchEntire(endpoints.getString(0)) ?: fail("fixture_scope")
        val port = endpoint.groupValues[1].toIntOrNull() ?: fail("fixture_scope")
        if (port !in 1..65535) fail("fixture_scope")
        val routes = profile.getJSONArray("allowed_ips")
        if (routes.length() != 2 || (0 until routes.length()).map { routes.getString(it) }.toSet() !=
            setOf("10.66.66.0/24", "10.66.67.0/24")) fail("fixture_scope")
        Lwmobile.validateProfile(profile.toString())
    }

    private fun decodeFixtureKey(text: String, clientKey: Boolean): ByteArray {
        if (text.length != 44) fail("fixture_key")
        val bytes = Base64.getDecoder().decode(text)
        try {
            if (Base64.getEncoder().encodeToString(bytes) != text) fail("fixture_key")
            requireFixtureKey(bytes, clientKey)
            return bytes
        } catch (error: Exception) {
            bytes.fill(0)
            throw error
        }
    }

    private fun requireFixtureKey(bytes: ByteArray, clientKey: Boolean) {
        // These are the public deterministic seeds in tools/android-vpn-peer.
        val expected = ByteArray(32) { if (clientKey) (0x71 + it).toByte() else (11 + 3 * it).toByte() }
        try {
            if (clientKey) {
                expected[0] = (expected[0].toInt() and 248).toByte()
                expected[31] = ((expected[31].toInt() and 127) or 64).toByte()
            }
            if (!MessageDigest.isEqual(bytes, expected)) fail("fixture_key")
        } finally { expected.fill(0) }
    }

    private fun requireStoredFixtureKeys(store: ProfileStore) = store.openSecrets().use {
        requireFixtureKey(it.privateKey, clientKey = true)
        requireFixtureKey(it.presharedKey, clientKey = false)
    }

    @Suppress("DEPRECATION")
    private fun requireNoVpn() {
        val manager = targetContext.getSystemService(ConnectivityManager::class.java)
            ?: fail("network_state_unavailable")
        if (manager.allNetworks.any {
                manager.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            } || JSONObject(Lwmobile.status()).optString("state") != "stopped") fail("vpn_active")
    }

    private fun readFixture(): ByteArray {
        val input = ParcelFileDescriptor.AutoCloseInputStream(uiAutomation.executeShellCommand(CAT_FIXTURE))
        val worker = Executors.newSingleThreadExecutor { task -> Thread(task, "system-fixture-read").apply { isDaemon = true } }
        val future = worker.submit<ByteArray> {
            val buffer = ByteArray(MAX_FIXTURE_BYTES + 1)
            var size = 0
            try {
                while (size < buffer.size) {
                    val count = input.read(buffer, size, buffer.size - size)
                    if (count < 0) return@submit buffer.copyOf(size)
                    size += count
                }
                fail("fixture_size")
            } finally { buffer.fill(0) }
        }
        try { return future.get(10, TimeUnit.SECONDS) }
        catch (error: ExecutionException) {
            val cause = error.cause
            if (cause is FixtureFailure) throw cause else fail("fixture_read")
        } catch (_: TimeoutException) { fail("fixture_timeout") }
        finally {
            try { input.close() } finally { future.cancel(true); worker.shutdownNow() }
        }
    }

    private fun onMain(action: () -> Unit) {
        var error: Throwable? = null
        runOnMainSync { try { action() } catch (caught: Throwable) { error = caught } }
        error?.let { if (it is FixtureFailure) throw it else fail("main_action") }
    }

    private fun complete(result: String, failure: String?, outcome: String = "unchanged") {
        finish(if (failure == null) Activity.RESULT_OK else Activity.RESULT_CANCELED, Bundle().apply {
            putString("result", result)
            putString("stream", "\n$result\naction=${action ?: "none"}\noutcome=$outcome\nfailure_code=${failure ?: "none"}\n")
        })
    }

    private class FixtureFailure(val code: String) : Exception(code)

    companion object {
        private const val MAX_FIXTURE_BYTES = 80 * 1024
        private const val CAT_FIXTURE = "/system/bin/cat /data/local/tmp/lazywolf-a8-test-peer.json"
        private const val SERVER_PUBLIC_KEY = "Xwm3+XpAtQIgaXBktDsnQRsHpKof4FNwsnUZgmmD0w0="
        private val OFFICIAL_EMULATOR = Regex("google/sdk_gphone64_x86_64/(?:emu64x|emu64xa):[0-9]+/[A-Za-z0-9._-]+/[0-9]+:(?:user|userdebug)/(?:release|dev)-keys")
        private val LOOPBACK_ENDPOINT = Regex("127\\.0\\.0\\.1:([0-9]{1,5})")
        private val PROFILE_FIELDS = setOf("schema", "name", "device_id", "device_name", "address", "mtu",
            "server_public_key", "preshared_key", "allowed_ips", "endpoints", "resolver", "persistent_keepalive")
        private fun fail(code: String): Nothing = throw FixtureFailure(code)
    }
}
