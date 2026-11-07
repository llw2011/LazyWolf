package local.lazywolf.client

import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.View
import android.view.KeyEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.TextView
import local.lazywolf.client.vpn.VpnState
import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference

/**
 * Manually invoked real-TUN acceptance, deliberately not a TestCase or test suite.
 * It requires an explicit argument and a public, synthetic loopback peer fixture.
 * System VPN consent is left to the operator; existing VPN restoration is external.
 */
class VpnAcceptanceRunner : Instrumentation() {
    private var confirmed = false
    private var diagnosticManager: ConnectivityManager? = null
    private val diagnosticNetwork = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { stage("default_available_$network") }
        override fun onLost(network: Network) { stage("default_lost_$network") }
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            stage("default_capabilities_${network}_vpn_${capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}")
        }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            stage("default_addresses_${network}_ipv4_${properties.linkAddresses.count { it.address is java.net.Inet4Address }}")
        }
    }
    // Accessed only on the main thread. An ActivityMonitor can return the host's
    // bootstrap Activity even after CLEAR_TASK has replaced that instance.
    private var resumedMain: MainActivity? = null
    private val activityCallbacks = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityResumed(activity: Activity) {
            if (activity is MainActivity) resumedMain = activity
        }
        override fun onActivityPaused(activity: Activity) {
            if (resumedMain === activity) resumedMain = null
        }
        override fun onActivityDestroyed(activity: Activity) {
            if (resumedMain === activity) resumedMain = null
        }
        override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
    }

    override fun newApplication(cl: ClassLoader?, className: String?, context: Context?): Application =
        super.newApplication(javaClass.classLoader, TestApplication::class.java.name, context).also {
            it.registerActivityLifecycleCallbacks(activityCallbacks)
        }

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        if (arguments?.getString("confirmTemporaryVpn") != "yes") {
            finish(Activity.RESULT_CANCELED, resultBundle("REAL_VPN_ACCEPTANCE_REFUSED", "confirmation_required"))
            return
        }
        confirmed = true
        start()
    }

    override fun onStart() {
        if (!confirmed) return
        var app: TestApplication? = null
        var screen: MainActivity? = null
        var privateKey: ByteArray? = null
        var psk: ByteArray? = null
        var failure: String? = null
        var trafficVerified = false
        var icmpSummary = "not_run"
        var verifiedTotals: TrafficTotals? = null
        try {
            app = targetContext.applicationContext as? TestApplication ?: fail("isolated_application")
            diagnosticManager = app.getSystemService(ConnectivityManager::class.java).also {
                it.registerDefaultNetworkCallback(diagnosticNetwork)
            }
            stage("reading_synthetic_fixture")
            val bytes = readShell(CAT_FIXTURE, MAX_FIXTURE_BYTES, 10)
            val fixture = try {
                val json = bytes.toString(Charsets.UTF_8)
                if (!json.toByteArray(Charsets.UTF_8).contentEquals(bytes)) fail("fixture_encoding")
                JSONObject(json)
            } finally { bytes.fill(0) }
            if (fixture.keys().asSequence().toSet() != setOf("profile", "private_key", "preshared_key")) {
                fail("fixture_shape")
            }
            val profile = fixture.getJSONObject("profile")
            requireLoopbackFixture(profile)
            privateKey = decodeFixtureKey(fixture.getString("private_key"))
            psk = decodeFixtureKey(fixture.getString("preshared_key"))
            fixture.remove("private_key")
            fixture.remove("preshared_key")
            // This random test namespace is the only store used by TestApplication.
            app.testStore.preflight()
            app.testStore.save(profile.toString(), privateKey, psk)
            val application = app
            val saved = awaitClaim(application, { application.coordinator.reload() }) {
                it.phase == ClaimCoordinator.Phase.SAVED || it.phase == ClaimCoordinator.Phase.ERROR
            }
            if (saved.phase != ClaimCoordinator.Phase.SAVED) fail("fixture_load")

            screen = launchActivity()
            stage("awaiting_vpn_permission")
            val connected = awaitVpn(application, 90, action = {
                val activity = focusedMain() ?: fail("connect_focus")
                val connect = activity.findViewById<View>(R.id.connect) ?: fail("connect_action")
                if (!connect.isEnabled || !connect.performClick()) fail("connect_action")
            }) { it.phase == VpnState.Phase.CONNECTED || it.phase == VpnState.Phase.ERROR }
            if (connected.phase != VpnState.Phase.CONNECTED) fail("vpn_connection")
            awaitFixtureNetwork()
            stage("connected_testing_real_tun")
            val baseline = readTrafficTotals()

            // Shell UID uses the system VPN. An app-local ping would bypass its
            // own tunnel because Builder excludes this application's package.
            val pingBytes = readShell(PING_TEST, 16 * 1024, 15)
            val ping = try { pingBytes.toString(Charsets.UTF_8) } finally { pingBytes.fill(0) }
            val pingExit = PING_EXIT.findAll(ping).toList().singleOrNull()?.groupValues?.get(1)?.toIntOrNull()
            val replyCount = PING_REPLY.findAll(ping).count()
            val summaryVerified = PING_SUMMARY.containsMatchIn(ping)
            // Only parsed counters and the exit marker reach diagnostics, never
            // arbitrary command output, fixture content or key material.
            trafficVerified = pingExit == 0 && summaryVerified && replyCount == 3
            icmpSummary = if (trafficVerified) "3/3 replies; 0% loss; exit 0" else
                "replies=$replyCount/3; loss_summary_verified=$summaryVerified; exit=${pingExit ?: "missing"}"
            if (!trafficVerified) fail("icmp_echo")
            stage("real_tun_echo_verified")
            val totals = readTrafficTotals()
            // Three 56-byte payloads plus ICMP and IPv4 headers cross the real
            // TUN in both directions. WireGuard handshakes do not count here.
            if (totals.rx - baseline.rx < 252 || totals.tx - baseline.tx < 252) fail("traffic_counters")
            val presented = awaitVpn(application, 5) {
                it.phase == VpnState.Phase.ERROR ||
                    (it.details?.rxBytes ?: -1) >= totals.rx && (it.details?.txBytes ?: -1) >= totals.tx
            }
            if (presented.phase != VpnState.Phase.CONNECTED) fail("traffic_presentation")
            verifiedTotals = totals
            stage("traffic_verified_rx_${totals.rx}_tx_${totals.tx}")
            saveScreenshot()
            saveDetailsScreenshot()
        } catch (error: AcceptanceFailure) {
            failure = error.code
        } catch (_: Exception) {
            failure = "acceptance_error"
        } catch (_: LinkageError) {
            failure = "native_unavailable"
        } finally {
            diagnosticManager?.let { try { it.unregisterNetworkCallback(diagnosticNetwork) } catch (_: Exception) { } }
            privateKey?.fill(0)
            psk?.fill(0)
            app?.let { application ->
                stage("cleaning_test_session")
                try { disconnectAndVerify(application, verifiedTotals) } catch (error: AcceptanceFailure) {
                    if (failure == null) failure = error.code
                } catch (_: Exception) {
                    if (failure == null) failure = "vpn_cleanup"
                } catch (_: LinkageError) {
                    if (failure == null) failure = "vpn_cleanup"
                }
                try { application.testStore.delete() } catch (_: Exception) {
                    if (failure == null) failure = "storage_cleanup"
                }
            }
            try {
                onMain {
                    (resumedMain ?: screen)?.let { if (!it.isFinishing && !it.isDestroyed) it.finish() }
                    app?.unregisterActivityLifecycleCallbacks(activityCallbacks)
                    resumedMain = null
                }
            } catch (_: Exception) {
                if (failure == null) failure = "activity_cleanup"
            }
        }
        val passed = failure == null && trafficVerified && verifiedTotals != null
        val results = resultBundle(
            if (passed) "REAL_VPN_ACCEPTANCE_OK" else "REAL_VPN_ACCEPTANCE_FAILED",
            failure, trafficVerified, icmpSummary, verifiedTotals
        )
        if (passed) {
            results.putString("screenshot", "cache/$SCREENSHOT")
            results.putString("details_screenshot", "cache/$DETAILS_SCREENSHOT")
        }
        finish(if (passed) Activity.RESULT_OK else Activity.RESULT_CANCELED, results)
    }

    private fun requireLoopbackFixture(profile: JSONObject) {
        if (profile.getString("name") != "home" || profile.getString("device_name") != "Test VPN" ||
            profile.getString("device_id") != "dev_manual_vpn_fixture" ||
            profile.getString("address") != "10.66.66.20/32" || profile.getInt("mtu") != 1420 ||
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

    private fun decodeFixtureKey(text: String): ByteArray {
        if (text.length != 44) fail("fixture_key")
        val bytes = Base64.getDecoder().decode(text)
        if (bytes.size != 32 || bytes.all { it == 0.toByte() }) {
            bytes.fill(0)
            fail("fixture_key")
        }
        return bytes
    }

    private fun launchActivity(): MainActivity {
        onMain {
            // Reuse an already resumed bootstrap Activity when available. If a
            // launch is needed, lifecycle callbacks select its current successor.
            if (resumedMain == null) {
                targetContext.startActivity(Intent(targetContext, MainActivity::class.java)
                    .setAction(Intent.ACTION_MAIN)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
            }
        }
        return awaitFocusedActivity("activity_start")
    }

    private fun focusedMain(): MainActivity? = resumedMain?.takeIf {
        !it.isFinishing && !it.isDestroyed && it.hasWindowFocus()
    }

    private fun awaitFocusedActivity(failureCode: String): MainActivity {
        val deadline = SystemClock.uptimeMillis() + 10_000
        while (SystemClock.uptimeMillis() < deadline) {
            var current: MainActivity? = null
            onMain { current = focusedMain() }
            current?.let { return it }
            Thread.sleep(50)
        }
        fail(failureCode)
    }

    private fun saveScreenshot() {
        awaitFocusedActivity("screenshot_focus")
        uiAutomation.waitForIdle(200, 5_000)
        val native = JSONObject(Lwmobile.status())
        val nativeState = native.optString("state").takeIf { it in setOf("stopped", "starting", "running", "waiting_network", "failed") } ?: "unknown"
        stage("native_${nativeState}_connected_${native.optBoolean("connected")}_no_network_${native.optBoolean("no_network")}_gave_up_${native.optBoolean("gave_up")}")
        var uiConnected = false
        onMain {
            val activity = focusedMain() ?: fail("screenshot_focus")
            if (activity.findViewById<View>(R.id.claim_input) != null) fail("screenshot_input")
            val traffic = activity.findViewById<TextView>(R.id.connection_traffic) ?: fail("screenshot_traffic")
            if (traffic.visibility != View.VISIBLE || traffic.text.isNullOrBlank()) fail("screenshot_traffic")
            val status = activity.findViewById<TextView>(R.id.connection_status)?.text?.toString()
            uiConnected = status == activity.getString(R.string.vpn_connected)
            val knownStates = mapOf(
                R.string.vpn_connected to "connected", R.string.vpn_disconnected to "disconnected",
                R.string.vpn_connecting to "connecting", R.string.vpn_waiting_network to "waiting_network",
                R.string.vpn_disconnecting to "disconnecting", R.string.vpn_authorizing to "authorizing",
                R.string.vpn_failed to "failed"
            )
            val uiState = knownStates.entries.firstOrNull { activity.getString(it.key) == status }?.value ?: "unknown"
            stage("screenshot_ui_$uiState")
        }
        val bitmap = uiAutomation.takeScreenshot() ?: fail("screenshot")
        try {
            File(targetContext.cacheDir, SCREENSHOT).outputStream().use { output ->
                if (!bitmap.compress(Bitmap.CompressFormat.PNG, 100, output)) fail("screenshot")
            }
        } finally { bitmap.recycle() }
        if (!uiConnected) fail("screenshot_status")
    }

    private fun disconnectAndVerify(app: TestApplication, expected: TrafficTotals?) {
        val stopped = CountDownLatch(1)
        onMain { app.vpn.disconnect { stopped.countDown() } }
        if (!stopped.await(15, TimeUnit.SECONDS)) fail("vpn_cleanup")
        val finalState = awaitVpn(app, 2) { it.phase == VpnState.Phase.STOPPED || it.phase == VpnState.Phase.ERROR }
        if (finalState.phase != VpnState.Phase.STOPPED || JSONObject(Lwmobile.status()).getString("state") != "stopped") {
            fail("vpn_cleanup")
        }
        if (expected != null) {
            val finalTotals = readTrafficTotals()
            if (finalTotals.rx < expected.rx || finalTotals.tx < expected.tx ||
                (finalState.details?.rxBytes ?: -1) < expected.rx ||
                (finalState.details?.txBytes ?: -1) < expected.tx) fail("traffic_cleanup")
            stage("traffic_retained_after_stop")
        }
    }

    private fun saveDetailsScreenshot() {
        onMain {
            val activity = focusedMain() ?: fail("details_focus")
            val manage = activity.findViewById<View>(R.id.manage_connection) ?: fail("details_manage")
            if (!manage.isEnabled || !manage.performClick()) fail("details_manage")
        }
        val menuDeadline = SystemClock.uptimeMillis() + 5_000
        var menuEntry: AccessibilityNodeInfo? = null
        while (SystemClock.uptimeMillis() < menuDeadline) {
            val menu = uiAutomation.rootInActiveWindow
            if (menu != null && menu.packageName?.toString() == targetContext.packageName && menu.refresh()) {
                menuEntry = menu.findAccessibilityNodeInfosByText(targetContext.getString(R.string.connection_details))
                    .firstOrNull { it.text?.toString() == targetContext.getString(R.string.connection_details) }
            }
            if (menuEntry != null) break
            Thread.sleep(50)
        }
        var entry = menuEntry ?: fail("details_menu")
        repeat(3) { if (!entry.isClickable) entry = entry.parent ?: fail("details_menu") }
        if (!entry.performAction(AccessibilityNodeInfo.ACTION_CLICK)) fail("details_open")
        // Accessibility actions are asynchronous; an idle old menu is not proof
        // that the new dialog window has reached the accessibility tree.
        val deadline = SystemClock.uptimeMillis() + 5_000
        var addressVisible = false
        while (SystemClock.uptimeMillis() < deadline) {
            val details = uiAutomation.rootInActiveWindow
            addressVisible = details?.findAccessibilityNodeInfosByText("10.66.66.20")?.isNotEmpty() == true
            if (addressVisible) break
            Thread.sleep(50)
        }
        uiAutomation.waitForIdle(200, 5_000)
        val visibleDetails = uiAutomation.rootInActiveWindow
        addressVisible = addressVisible && visibleDetails != null && visibleDetails.refresh() &&
            visibleDetails.packageName?.toString() == targetContext.packageName &&
            visibleDetails.findAccessibilityNodeInfosByText(targetContext.getString(R.string.connection_details)).isNotEmpty() &&
            visibleDetails.findAccessibilityNodeInfosByText("10.66.66.20").isNotEmpty()
        val bitmap = uiAutomation.takeScreenshot() ?: fail("details_screenshot")
        try {
            File(targetContext.cacheDir, DETAILS_SCREENSHOT).outputStream().use {
                if (!bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) fail("details_screenshot")
            }
        } finally { bitmap.recycle() }
        if (!addressVisible) fail("details_address")
        sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
        stage("details_ui_verified")
    }

    private data class TrafficTotals(val rx: Long, val tx: Long)

    // The loopback WireGuard handshake can finish before ConnectivityService
    // publishes the TUN as usable. Observe this exact synthetic VPN before the
    // first measured packet; do not warm up the path or relax the 3/3 assertion.
    private fun awaitFixtureNetwork() {
        val manager = diagnosticManager ?: fail("vpn_network_unavailable")
        val ready = CountDownLatch(1)
        val matched = AtomicReference<Network?>()
        fun matches(network: Network): Boolean {
            val capabilities = manager.getNetworkCapabilities(network) ?: return false
            if (!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return false
            val properties = manager.getLinkProperties(network) ?: return false
            if (properties.interfaceName.isNullOrBlank() || properties.mtu != 1420 ||
                properties.linkAddresses.none {
                    it.address.hostAddress == "10.66.66.20" && it.prefixLength == 32
                }) return false
            val routes = properties.routes.filter { it.type == android.net.RouteInfo.RTN_UNICAST }
                .map { it.destination.toString() }.toSet()
            return routes.containsAll(setOf("10.66.66.0/24", "10.66.67.0/24"))
        }
        val callback = object : ConnectivityManager.NetworkCallback() {
            private fun inspect(network: Network) {
                if (matches(network)) { matched.set(network); ready.countDown() }
            }
            override fun onAvailable(network: Network) = inspect(network)
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = inspect(network)
            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = inspect(network)
        }
        stage("awaiting_matching_system_vpn_network")
        manager.registerDefaultNetworkCallback(callback)
        try {
            if (!ready.await(15, TimeUnit.SECONDS) || matched.get()?.let(::matches) != true) {
                fail("vpn_network_timeout")
            }
        } finally { manager.unregisterNetworkCallback(callback) }
        stage("matching_system_vpn_network_ready")
    }

    private fun readTrafficTotals(): TrafficTotals {
        val status = JSONObject(Lwmobile.status())
        val rx = status.optLong("rx_bytes", -1)
        val tx = status.optLong("tx_bytes", -1)
        if (rx < 0 || tx < 0) fail("traffic_fields")
        return TrafficTotals(rx, tx)
    }

    private fun awaitClaim(
        app: TestApplication,
        action: () -> Unit,
        predicate: (ClaimCoordinator.State) -> Boolean
    ): ClaimCoordinator.State {
        val latch = CountDownLatch(1)
        val result = AtomicReference<ClaimCoordinator.State?>()
        val observer: (ClaimCoordinator.State) -> Unit = {
            if (predicate(it)) { result.compareAndSet(null, it); latch.countDown() }
        }
        try {
            onMain { action(); app.coordinator.observe(observer) }
            if (!latch.await(15, TimeUnit.SECONDS)) fail("fixture_load_timeout")
            return result.get() ?: fail("fixture_load")
        } finally { onMain { app.coordinator.removeObserver(observer) } }
    }

    private fun awaitVpn(
        app: TestApplication,
        seconds: Long,
        action: () -> Unit = {},
        predicate: (VpnState) -> Boolean
    ): VpnState {
        val latch = CountDownLatch(1)
        val result = AtomicReference<VpnState?>()
        val observer: (VpnState) -> Unit = {
            if (predicate(it)) { result.compareAndSet(null, it); latch.countDown() }
        }
        try {
            onMain { action(); app.vpn.observe(observer) }
            if (!latch.await(seconds, TimeUnit.SECONDS)) fail("vpn_wait_timeout")
            return result.get() ?: fail("vpn_state")
        } finally { onMain { app.vpn.removeObserver(observer) } }
    }

    private fun readShell(command: String, maximumBytes: Int, seconds: Long): ByteArray {
        val input = ParcelFileDescriptor.AutoCloseInputStream(uiAutomation.executeShellCommand(command))
        val worker = Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-acceptance-read").apply { isDaemon = true } }
        val future = worker.submit<ByteArray> {
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            try {
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (output.size() + count > maximumBytes) fail("shell_output_size")
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            } finally { buffer.fill(0) }
        }
        try {
            return future.get(seconds, TimeUnit.SECONDS)
        } catch (error: ExecutionException) {
            val cause = error.cause
            if (cause is AcceptanceFailure) throw cause else fail("shell_read")
        } catch (_: TimeoutException) {
            fail("shell_timeout")
        } finally {
            try { input.close() } finally {
                future.cancel(true)
                worker.shutdownNow()
            }
        }
    }

    private fun onMain(action: () -> Unit) {
        var error: Throwable? = null
        runOnMainSync { try { action() } catch (caught: Throwable) { error = caught } }
        error?.let { if (it is AcceptanceFailure) throw it else fail("ui_action") }
    }

    private fun stage(value: String) {
        // A detached observer must not prevent the finally block from cleaning up.
        try { sendStatus(0, Bundle().apply { putString("stage", value) }) } catch (_: Exception) { }
    }

    private fun resultBundle(
        result: String,
        code: String?,
        trafficVerified: Boolean = false,
        icmpSummary: String = "not_run",
        totals: TrafficTotals? = null
    ) = Bundle().apply {
        putString("result", result)
        // am instrument -w prints stream in preference to individual result keys.
        putString("stream", "\n$result\nfailure_code=${code ?: "none"}\n" +
            "real_tun_icmp_verified=$trafficVerified\nicmp_echo=$icmpSummary\n" +
            "traffic_counters_verified=${totals != null}\nrx_bytes=${totals?.rx ?: 0}\ntx_bytes=${totals?.tx ?: 0}\n")
        if (code != null) putString("failure_code", code)
        putBoolean("real_tun_icmp_verified", trafficVerified)
        putString("icmp_echo", icmpSummary)
    }

    private class AcceptanceFailure(val code: String) : Exception(code)

    companion object {
        private const val SCREENSHOT = "vpn-connected-test.png"
        private const val DETAILS_SCREENSHOT = "vpn-details-test.png"
        private const val MAX_FIXTURE_BYTES = 80 * 1024
        private const val CAT_FIXTURE = "cat /data/local/tmp/lazywolf-a8-test-peer.json"
        // UiAutomation uses Runtime.exec(String), which does not interpret shell
        // operators or quoting. A fixed script supplies the shell status marker.
        private const val PING_TEST = "/system/bin/sh /data/local/tmp/lazywolf-a8-ping.sh"
        private val LOOPBACK_ENDPOINT = Regex("127\\.0\\.0\\.1:([0-9]{1,5})")
        private val PING_EXIT = Regex("(?m)^LAZYWOLF_PING_EXIT=(\\d{1,3})\\s*$")
        private val PING_SUMMARY = Regex("(?m)^3 packets transmitted,\\s*3 (?:packets )?received,\\s*0(?:\\.0+)?% packet loss(?:,.*)?$")
        private val PING_REPLY = Regex("(?m)^\\d+ bytes from 10\\.66\\.67\\.1:")
        private fun fail(code: String): Nothing = throw AcceptanceFailure(code)
    }
}
