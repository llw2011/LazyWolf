package local.lazywolf.client

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Bitmap
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.view.KeyEvent
import android.view.View
import android.widget.EditText
import android.widget.TextView
import local.lazywolf.client.storage.StoredProfile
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
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Opt-in live acceptance against one operator-prepared device and grant.
 * The ordinary application and claim UI use TestApplication's random vault.
 * A one-use capability is read only from app-private storage, never arguments.
 * The operator owns server provisioning, VPN consent and fixture delivery.
 * Optional scenarios require separate confirmation and external operator actions:
 * scenario=network-cycle, confirmNetworkCycle=yes; or scenario=screen-idle,
 * confirmScreenIdle30Minutes=yes; or scenario=operator, confirmOperatorWindow=yes.
 * scenario=network-cycle-operator requires both network/operator confirmations
 * and performs those two checks sequentially using the same one-time claim.
 * The operator window lasts at most ten minutes and ends with an empty marker in
 * files/real-server-operator-finish. It verifies VPN continuity and repeats HTTP
 * and ACL probes only; browser, SSH and RDP results require separate evidence.
 * This runner never changes radios, VPN system
 * settings or screen state, and never acquires a wake lock for the idle test.
 */
class RealServerAcceptanceRunner : Instrumentation() {
    private var confirmed = false
    private var scenario = BASIC
    private var networkObservation: NetworkObservation? = null
    private var resumedMain: MainActivity? = null
    private val activityCallbacks = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityResumed(activity: Activity) { if (activity is MainActivity) resumedMain = activity }
        override fun onActivityPaused(activity: Activity) { if (resumedMain === activity) resumedMain = null }
        override fun onActivityDestroyed(activity: Activity) { if (resumedMain === activity) resumedMain = null }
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
        if (arguments?.getString("confirmRealServer") != "yes") {
            val prefix = when (arguments?.getString("scenario")) {
                OPERATOR -> "REAL_SERVER_OPERATOR"
                NETWORK_OPERATOR -> "REAL_SERVER_NETWORK_OPERATOR"
                else -> "REAL_SERVER_ACCEPTANCE"
            }
            finish(Activity.RESULT_CANCELED, resultBundle("${prefix}_REFUSED", "confirmation_required"))
            return
        }
        val requestedScenario = arguments.getString("scenario") ?: BASIC
        if (requestedScenario !in setOf(BASIC, NETWORK_CYCLE, SCREEN_IDLE, OPERATOR, NETWORK_OPERATOR)) {
            finish(Activity.RESULT_CANCELED, resultBundle("REAL_SERVER_ACCEPTANCE_REFUSED", "unknown_scenario"))
            return
        }
        scenario = requestedScenario
        val extraConfirmed = when (scenario) {
            NETWORK_CYCLE -> arguments.getString("confirmNetworkCycle") == "yes"
            SCREEN_IDLE -> arguments.getString("confirmScreenIdle30Minutes") == "yes"
            OPERATOR -> arguments.getString("confirmOperatorWindow") == "yes"
            NETWORK_OPERATOR -> arguments.getString("confirmNetworkCycle") == "yes" &&
                arguments.getString("confirmOperatorWindow") == "yes"
            else -> true
        }
        if (!extraConfirmed) {
            val prefix = when (scenario) {
                OPERATOR -> "REAL_SERVER_OPERATOR"
                NETWORK_OPERATOR -> "REAL_SERVER_NETWORK_OPERATOR"
                else -> "REAL_SERVER_ACCEPTANCE"
            }
            finish(Activity.RESULT_CANCELED, resultBundle("${prefix}_REFUSED", "scenario_confirmation_required"))
            return
        }
        confirmed = true
        start()
    }

    override fun onStart() {
        if (!confirmed) return
        var app: TestApplication? = null
        var screen: MainActivity? = null
        var fixture: Fixture? = null
        var failure: String? = null
        var claimed = false
        var catalogVerified = false
        var serviceVerified = false
        var totals: TrafficTotals? = null
        var probeSummary: ProbeSummary? = null
        var recoveryProbe: ProbeSummary? = null
        var scenarioVerified = scenario == BASIC
        var screenOffMillis = 0L
        var operatorWindowMillis = 0L
        var networkCycleVerified = false
        var operatorVerified = false
        var networkCycleProbe: ProbeSummary? = null
        var operatorProbe: ProbeSummary? = null
        val cleanupVerified: Boolean
        try {
            val application = targetContext.applicationContext as? TestApplication ?: fail("isolated_application")
            app = application
            if (includesOperator() && File(targetContext.filesDir, OPERATOR_FINISH_FILE).exists()) {
                fail("operator_stale_marker")
            }
            fixture = readFixture()
            val expected = fixture
            stage("private_fixture_validated")
            val initial = awaitClaim(application) { it.phase != ClaimCoordinator.Phase.LOADING }
            if (initial.phase != ClaimCoordinator.Phase.EMPTY || application.testStore.load() != null) fail("isolated_store_not_empty")
            application.testStore.preflight()
            screen = launchActivity()

            val preview = awaitClaim(application, action = {
                click(R.id.add_connection, "claim_open")
                val input = focusedMain()?.findViewById<EditText>(R.id.claim_input) ?: fail("claim_input")
                input.setText(expected.claimUri)
                expected.claimUri = ""
            }) { it.phase == ClaimCoordinator.Phase.READY || it.phase == ClaimCoordinator.Phase.ERROR }
            if (preview.phase != ClaimCoordinator.Phase.READY || preview.host != expected.host) fail("claim_preview")
            stage("claiming_dedicated_device")
            val saved = awaitClaim(application, 25, action = { click(R.id.check_code, "claim_submit") }) {
                it.phase == ClaimCoordinator.Phase.SAVED || it.phase == ClaimCoordinator.Phase.ERROR
            }
            if (saved.phase != ClaimCoordinator.Phase.SAVED) fail("claim_failed")
            val claimedProfile = saved.saved ?: fail("claim_profile")
            verifyProfile(claimedProfile, expected)
            val reloaded = application.testStore.load() ?: fail("sealed_profile_reload")
            verifyProfile(reloaded, expected)
            if (claimedProfile.profileJson != reloaded.profileJson) fail("sealed_profile_reload")
            claimed = true
            stage("claim_and_keystore_verified")

            val catalog = awaitCatalog(application, action = { click(R.id.open_catalog, "catalog_open") })
            val service = catalog.services.singleOrNull() ?: fail("catalog_grant_count")
            if (catalog.phase != ServiceCatalogCoordinator.Phase.READY || service.id != expected.serviceId ||
                service.name != expected.serviceName || service.address != expected.allowIp ||
                service.port != expected.allowPort || service.protocol != "tcp") fail("catalog_grant")
            verifyCatalogWindow(expected)
            saveScreenshot(CATALOG_SCREENSHOT, catalog = true)
            catalogVerified = true
            sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
            awaitFocusedActivity()
            stage("authorized_catalog_verified")

            stage("awaiting_vpn_permission")
            val connected = awaitVpn(application, 90, action = { click(R.id.connect, "vpn_connect") }) {
                it.phase == VpnState.Phase.CONNECTED || it.phase == VpnState.Phase.ERROR
            }
            if (connected.phase != VpnState.Phase.CONNECTED) fail("vpn_connection")
            stage("vpn_connected")
            val before = readTrafficTotals(requireConnected = true)
            // Shell UID crosses the VPN; the application's own UID is excluded.
            // Both command arguments have already passed strict numeric VIP checks.
            val hostArgument = if (expected.httpHost.isEmpty()) "" else " -http-host ${expected.httpHost}"
            stage("service_probe_started")
            val bytes = readShell("$PROBE -allow ${expected.allowTarget} -deny ${expected.denyTarget}$hostArgument")
            val probe = try { parseProbe(bytes) } finally { bytes.fill(0) }
            probeSummary = probe
            stage("probe_${probe.stage}_default_${probe.defaultStatus}_allowed_${probe.allowedStatus}_recheck_${probe.recheckStatus}")
            if (probe.hostOverride != expected.httpHost.isNotEmpty()) fail("probe_reply")
            if (!probe.ok) fail(probe.failureCode)
            if (probe.stage != "complete" || probe.failureCode.isNotEmpty() || !probe.deniedBlocked ||
                !validHttpResult(probe.allowedStatus, probe.allowedMethod) ||
                !validHttpResult(probe.recheckStatus, probe.recheckMethod)) fail("service_probe")
            val after = readTrafficTotals(requireConnected = true)
            if (after.rx <= before.rx || after.tx <= before.tx) fail("traffic_counters")
            val presented = awaitVpn(application, 5) {
                it.phase == VpnState.Phase.ERROR ||
                    (it.details?.rxBytes ?: -1) >= after.rx && (it.details?.txBytes ?: -1) >= after.tx
            }
            if (presented.phase != VpnState.Phase.CONNECTED) fail("traffic_presentation")
            serviceVerified = true
            totals = after
            saveScreenshot(CONNECTED_SCREENSHOT, catalog = false)
            stage("authorized_http_and_denied_tcp_verified")
            when (scenario) {
                NETWORK_CYCLE, NETWORK_OPERATOR -> {
                    awaitNetworkState(application, NETWORK_LOSS_WAIT_SECONDS, "network_loss_not_observed", loss = true)
                    stage("network_loss_verified_awaiting_external_restore")
                    awaitRecovery(application, "network_restore")
                    val verified = verifyRecoveryProbe(application, expected)
                    recoveryProbe = verified.first
                    totals = verified.second
                    networkCycleProbe = verified.first
                    networkCycleVerified = true
                    stage("real_server_network_cycle_verified")
                    if (scenario == NETWORK_OPERATOR) {
                        operatorWindowMillis = awaitOperatorWindow(application)
                        val operatorResult = verifyRecoveryProbe(application, expected)
                        recoveryProbe = operatorResult.first
                        totals = operatorResult.second
                        operatorProbe = operatorResult.first
                        operatorVerified = true
                        stage("real_server_operator_vpn_http_verified_external_results_separate")
                    }
                    scenarioVerified = true
                }
                SCREEN_IDLE -> {
                    screenOffMillis = awaitScreenIdle()
                    awaitRecovery(application, "screen_wake")
                    val verified = verifyRecoveryProbe(application, expected)
                    recoveryProbe = verified.first
                    totals = verified.second
                    scenarioVerified = true
                    stage("real_server_screen_idle_verified")
                }
                OPERATOR -> {
                    operatorWindowMillis = awaitOperatorWindow(application)
                    val verified = verifyRecoveryProbe(application, expected)
                    recoveryProbe = verified.first
                    totals = verified.second
                    operatorProbe = verified.first
                    operatorVerified = true
                    scenarioVerified = true
                    stage("real_server_operator_vpn_http_verified_external_results_separate")
                }
            }
        } catch (error: AcceptanceFailure) {
            failure = error.code
        } catch (_: Exception) {
            failure = "acceptance_error"
        } catch (_: LinkageError) {
            failure = "native_unavailable"
        } finally {
            fixture?.claimUri = ""
            var clean = true
            app?.let { application ->
                stage("cleaning_isolated_session")
                try {
                    onMain { application.catalog.close() }
                    // A claim timeout must not race a late vault write during deletion.
                    awaitClaim(application, 25) {
                        it.phase != ClaimCoordinator.Phase.LOADING && it.phase != ClaimCoordinator.Phase.CLAIMING
                    }
                    onMain {
                        resumedMain?.findViewById<EditText>(R.id.claim_input)?.setText("")
                        application.coordinator.close()
                    }
                } catch (_: Exception) { clean = false; if (failure == null) failure = "claim_cleanup" }
                try {
                    val stopped = CountDownLatch(1)
                    onMain { application.vpn.disconnect { stopped.countDown() } }
                    if (!stopped.await(20, TimeUnit.SECONDS)) fail("vpn_cleanup")
                    val state = awaitVpn(application, 3) { it.phase == VpnState.Phase.STOPPED || it.phase == VpnState.Phase.ERROR }
                    if (state.phase != VpnState.Phase.STOPPED || JSONObject(Lwmobile.status()).getString("state") != "stopped") fail("vpn_cleanup")
                } catch (_: Exception) { clean = false; if (failure == null) failure = "vpn_cleanup" }
                catch (_: LinkageError) { clean = false; if (failure == null) failure = "vpn_cleanup" }
                // Only remove the random test namespace once its claim worker is idle.
                if (clean) try {
                    application.testStore.delete()
                    if (application.testStore.load() != null) fail("storage_cleanup")
                } catch (_: Exception) { clean = false; if (failure == null) failure = "storage_cleanup" }
            }
            try {
                val input = File(targetContext.filesDir, FIXTURE_FILE)
                if (input.exists() && !input.delete()) fail("fixture_cleanup")
                onMain {
                    (resumedMain ?: screen)?.let { if (!it.isFinishing && !it.isDestroyed) it.finish() }
                    app?.unregisterActivityLifecycleCallbacks(activityCallbacks)
                    resumedMain = null
                }
            } catch (_: Exception) { clean = false; if (failure == null) failure = "activity_cleanup" }
            if (includesOperator()) try {
                val marker = File(targetContext.filesDir, OPERATOR_FINISH_FILE)
                if (marker.exists() && !marker.delete()) fail("operator_marker_cleanup")
            } catch (_: Exception) { clean = false; if (failure == null) failure = "operator_marker_cleanup" }
            cleanupVerified = app != null && clean
        }
        val passed = failure == null && claimed && catalogVerified && serviceVerified && scenarioVerified && cleanupVerified
        val resultPrefix = when (scenario) {
            NETWORK_CYCLE -> "REAL_SERVER_NETWORK_CYCLE"
            SCREEN_IDLE -> "REAL_SERVER_SCREEN_IDLE"
            OPERATOR -> "REAL_SERVER_OPERATOR"
            NETWORK_OPERATOR -> "REAL_SERVER_NETWORK_OPERATOR"
            else -> "REAL_SERVER_ACCEPTANCE"
        }
        finish(if (passed) Activity.RESULT_OK else Activity.RESULT_CANCELED,
            resultBundle(resultPrefix + if (passed) "_OK" else "_FAILED", failure,
                claimed, catalogVerified, serviceVerified, totals, cleanupVerified, probeSummary,
                scenarioVerified, screenOffMillis, recoveryProbe, operatorWindowMillis,
                networkCycleVerified, operatorVerified, networkCycleProbe, operatorProbe))
    }

    private fun includesOperator() = scenario == OPERATOR || scenario == NETWORK_OPERATOR

    /** A marker ends the operator's window; it is never evidence that their
     * browser, SSH or RDP checks passed. No wake lock or keepalive traffic. */
    private fun awaitOperatorWindow(application: TestApplication): Long {
        val marker = File(targetContext.filesDir, OPERATOR_FINISH_FILE)
        // Also reject a marker created while the initial claim/probes were running.
        if (marker.exists()) fail("operator_marker_before_window")
        val interrupted = AtomicReference<VpnState.Phase?>(null)
        val observer: (VpnState) -> Unit = {
            if (it.phase != VpnState.Phase.CONNECTED) interrupted.compareAndSet(null, it.phase)
        }
        val started = SystemClock.elapsedRealtime()
        val deadline = started + OPERATOR_WINDOW_MILLIS
        try {
            onMain { application.vpn.observe(observer) }
            if (interrupted.get() != null) fail("operator_vpn_interrupted")
            readTrafficTotals(requireConnected = true)
            stage("awaiting_operator_checks")
            while (SystemClock.elapsedRealtime() < deadline) {
                if (interrupted.get() != null) fail("operator_vpn_interrupted")
                if (marker.exists()) {
                    if (!marker.isFile || marker.length() != 0L) fail("operator_marker_invalid")
                    if (!marker.delete()) fail("operator_marker_cleanup")
                    if (SystemClock.elapsedRealtime() >= deadline) fail("operator_timeout")
                    val connected = awaitVpn(application, 3) { true }
                    if (connected.phase != VpnState.Phase.CONNECTED || interrupted.get() != null) {
                        fail("operator_vpn_interrupted")
                    }
                    readTrafficTotals(requireConnected = true)
                    stage("operator_finish_received_rechecking_http_acl")
                    return SystemClock.elapsedRealtime() - started
                }
                Thread.sleep(500)
            }
            fail("operator_timeout")
        } finally { onMain { application.vpn.removeObserver(observer) } }
    }

    private fun awaitRecovery(application: TestApplication, code: String) {
        awaitNetworkState(application, RECOVERY_WAIT_SECONDS, code, loss = false)
        readTrafficTotals(requireConnected = true)
    }

    private data class NetworkObservation(val phase: VpnState.Phase, val nativeState: String,
        val connected: Boolean, val noNetwork: Boolean, val gaveUp: Boolean) {
        fun diagnostic() = "phase_${phase.name}_native_${nativeState}_connected_${connected}_no_network_${noNetwork}_gave_up_${gaveUp}"
    }

    /** Android publishes WAITING_NETWORK immediately on an empty address set;
     * the native endpoint manager processes its notification after a debounce.
     * Require both layers to agree within the existing bounded action window.
     * Reading Status neither sends traffic nor alters the event sink. */
    private fun awaitNetworkState(application: TestApplication, seconds: Long, code: String, loss: Boolean) {
        val phase = AtomicReference<VpnState.Phase?>(null)
        val observer: (VpnState) -> Unit = { phase.set(it.phase) }
        val deadline = SystemClock.elapsedRealtime() + TimeUnit.SECONDS.toMillis(seconds)
        try {
            onMain { application.vpn.observe(observer) }
            if (loss) stage("awaiting_external_network_loss")
            while (SystemClock.elapsedRealtime() < deadline) {
                val native = JSONObject(Lwmobile.status())
                // Only enum/boolean fields are retained: no address, endpoint,
                // profile identifier, free-form error text, or credentials.
                val state = native.getString("state").takeIf {
                    it in setOf("stopped", "waiting_network", "starting", "running", "failed")
                } ?: "unknown"
                val current = NetworkObservation(phase.get() ?: fail("vpn_state"), state,
                    native.getBoolean("connected"), native.getBoolean("no_network"), native.getBoolean("gave_up"))
                if (current != networkObservation) stage("network_observation_${current.diagnostic()}")
                networkObservation = current
                if (current.phase in setOf(VpnState.Phase.ERROR, VpnState.Phase.STOPPED) ||
                    current.nativeState in setOf("failed", "stopped", "unknown")) fail(code)
                val matched = if (loss) {
                    current.phase == VpnState.Phase.WAITING_NETWORK && current.nativeState == "running" && current.noNetwork
                } else {
                    current.phase == VpnState.Phase.CONNECTED && current.nativeState == "running" &&
                        current.connected && !current.noNetwork && !current.gaveUp
                }
                if (matched) return
                Thread.sleep(100)
            }
            fail("${code}_timeout")
        } finally { onMain { application.vpn.removeObserver(observer) } }
    }

    /** Repeat the actual server VIP/ACL probe through the existing VPN, not a
     * phone loopback peer, direct app socket, new claim or reconnect action. */
    private fun verifyRecoveryProbe(application: TestApplication, expected: Fixture): Pair<ProbeSummary, TrafficTotals> {
        val before = readTrafficTotals(requireConnected = true)
        val hostArgument = if (expected.httpHost.isEmpty()) "" else " -http-host ${expected.httpHost}"
        stage("recovery_real_service_probe_started")
        val bytes = readShell("$PROBE -allow ${expected.allowTarget} -deny ${expected.denyTarget}$hostArgument")
        val probe = try { parseProbe(bytes) } finally { bytes.fill(0) }
        if (probe.hostOverride != expected.httpHost.isNotEmpty() || !probe.ok || probe.stage != "complete" ||
            probe.failureCode.isNotEmpty() || !probe.deniedBlocked ||
            !validHttpResult(probe.allowedStatus, probe.allowedMethod) ||
            !validHttpResult(probe.recheckStatus, probe.recheckMethod)) fail("recovery_service_probe")
        val after = readTrafficTotals(requireConnected = true)
        if (after.rx <= before.rx || after.tx <= before.tx) fail("recovery_traffic_counters")
        val presented = awaitVpn(application, 5) {
            it.phase == VpnState.Phase.ERROR ||
                (it.details?.rxBytes ?: -1) >= after.rx && (it.details?.txBytes ?: -1) >= after.tx
        }
        if (presented.phase != VpnState.Phase.CONNECTED) fail("recovery_traffic_presentation")
        stage("recovery_http_${probe.allowedStatus}_recheck_${probe.recheckStatus}_denied_blocked")
        return probe to after
    }

    /** Observe a continuous, real 30-minute screen-off interval. elapsedRealtime
     * includes deep sleep; no wake lock, alarm, UI input or keepalive probe is
     * introduced here. The operator wakes the phone after the completion stage. */
    private fun awaitScreenIdle(): Long {
        val power = targetContext.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: fail("screen_power_service")
        if (!power.isInteractive) fail("screen_initially_off")
        val offAt = AtomicLong(0L)
        val onAt = AtomicLong(0L)
        val off = CountDownLatch(1)
        val on = CountDownLatch(1)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> if (offAt.compareAndSet(0L, SystemClock.elapsedRealtime())) off.countDown()
                    Intent.ACTION_SCREEN_ON -> if (offAt.get() != 0L && onAt.compareAndSet(0L, SystemClock.elapsedRealtime())) on.countDown()
                }
            }
        }
        val filter = IntentFilter().apply { addAction(Intent.ACTION_SCREEN_OFF); addAction(Intent.ACTION_SCREEN_ON) }
        if (Build.VERSION.SDK_INT >= 33) targetContext.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else targetContext.registerReceiver(receiver, filter)
        try {
            stage("awaiting_external_screen_off")
            if (!off.await(SCREEN_ACTION_WAIT_SECONDS, TimeUnit.SECONDS)) fail("screen_off_timeout")
            val started = offAt.get()
            if (started <= 0L || power.isInteractive) fail("screen_off_not_observed")
            stage("screen_off_observed_waiting_30_minutes")
            while (true) {
                val firstWake = onAt.get()
                if (firstWake != 0L) {
                    if (firstWake - started < SCREEN_IDLE_MILLIS) fail("screen_woke_too_early")
                    break
                }
                val remaining = SCREEN_IDLE_MILLIS - (SystemClock.elapsedRealtime() - started)
                if (remaining <= 0L) break
                on.await(remaining, TimeUnit.MILLISECONDS)
            }
            stage("screen_idle_30_minutes_elapsed_awaiting_external_wake")
            if (!on.await(RECOVERY_WAIT_SECONDS, TimeUnit.SECONDS)) fail("screen_wake_timeout")
            val duration = onAt.get() - started
            if (duration < SCREEN_IDLE_MILLIS || !power.isInteractive) fail("screen_idle_interval")
            stage("screen_wake_observed")
            return duration
        } finally { targetContext.unregisterReceiver(receiver) }
    }

    private class Fixture(
        var claimUri: String, val host: String, val pin: String, val serverKey: String,
        val deviceId: String, val deviceName: String, val endpoints: List<String>,
        val serviceId: String, val serviceName: String, val allowIp: String, val allowPort: Int,
        val denyIp: String, val denyPort: Int, val httpHost: String
    ) {
        val allowTarget get() = "$allowIp:$allowPort"
        val denyTarget get() = "$denyIp:$denyPort"
    }

    private fun readFixture(): Fixture {
        val file = File(targetContext.filesDir, FIXTURE_FILE)
        if (!file.isFile || file.canonicalFile.parentFile != targetContext.filesDir.canonicalFile || file.length() !in 1..8192) fail("fixture_file")
        val bytes = file.inputStream().use { input ->
            ByteArray(8193).let { buffer ->
                try {
                    var size = 0
                    while (size < buffer.size) {
                        val count = input.read(buffer, size, buffer.size - size)
                        if (count < 0) break
                        size += count
                    }
                    if (size !in 1..8192) fail("fixture_size")
                    buffer.copyOf(size)
                } finally { buffer.fill(0) }
            }
        }
        val root = try {
            if (!file.delete()) fail("fixture_unlink")
            val text = bytes.toString(Charsets.UTF_8)
            if (!text.toByteArray(Charsets.UTF_8).contentEquals(bytes)) fail("fixture_encoding")
            JSONObject(text)
        } finally { bytes.fill(0) }
        if (root.keys().asSequence().toSet() != setOf("claim_uri", "server_ipv4", "console_port", "console_spki_sha256",
                "server_public_key", "device_id", "device_name", "expected_endpoints", "allow", "deny")) fail("fixture_shape")
        val ip = root.getString("server_ipv4")
        val parts = ipv4(ip)
        if (!(parts[0] == 10 || parts[0] == 172 && parts[1] in 16..31 || parts[0] == 192 && parts[1] == 168) ||
            parts[0] == 10 && parts[1] == 66 && parts[2] in 66..67 || parts[3] == 0 || parts[3] == 255) fail("fixture_server")
        val port = root.getInt("console_port").also { if (it !in 1..65535) fail("fixture_port") }
        val host = "$ip:$port"
        val pin = root.getString("console_spki_sha256")
        if (!pin.matches(Regex("[0-9a-f]{64}")) || pin.all { it == '0' }) fail("fixture_pin")
        val key = root.getString("server_public_key")
        val keyBytes = Base64.getDecoder().decode(key)
        try {
            if (keyBytes.size != 32 || keyBytes.all { it == 0.toByte() } || Base64.getEncoder().encodeToString(keyBytes) != key) fail("fixture_public_key")
        } finally { keyBytes.fill(0) }
        val device = root.getString("device_id").also { if (!it.matches(Regex("dev_[0-9a-f]{16}"))) fail("fixture_device") }
        val deviceName = publicName(root.getString("device_name"))
        val endpointsArray = root.getJSONArray("expected_endpoints")
        if (endpointsArray.length() !in 1..8) fail("fixture_endpoints")
        val endpoints = List(endpointsArray.length()) { endpointsArray.getString(it).also { value ->
            if (value.length !in 3..300 || value.any { it.isWhitespace() || it.isISOControl() } || value.contains('/') || value.contains('@')) fail("fixture_endpoints")
        } }
        if (endpoints.distinct().size != endpoints.size) fail("fixture_endpoints")
        val allow = root.getJSONObject("allow")
        val deny = root.getJSONObject("deny")
        val allowedKeys = setOf("id", "name", "virtual_ip", "port") + if (allow.has("http_host")) setOf("http_host") else emptySet()
        if (allow.keys().asSequence().toSet() != allowedKeys ||
            deny.keys().asSequence().toSet() != setOf("virtual_ip", "port")) fail("fixture_services")
        val httpHost = if (allow.has("http_host")) allow.getString("http_host").also {
            val match = Regex("127\\.0\\.0\\.1:([1-9][0-9]{0,4})").matchEntire(it) ?: fail("fixture_http_host")
            if (match.groupValues[1].toInt() !in 1..65535) fail("fixture_http_host")
        } else ""
        val serviceId = allow.getString("id").also { if (!it.matches(Regex("svc_[0-9a-f]{16}"))) fail("fixture_service_id") }
        val serviceName = publicName(allow.getString("name"))
        val allowIp = virtualIp(allow.getString("virtual_ip"))
        val denyIp = virtualIp(deny.getString("virtual_ip"))
        val allowPort = allow.getInt("port").also { if (it !in 1..65535) fail("fixture_port") }
        val denyPort = deny.getInt("port").also { if (it !in 1..65535) fail("fixture_port") }
        if (allowIp == denyIp && allowPort == denyPort) fail("fixture_services")
        val claim = root.getString("claim_uri")
        root.remove("claim_uri")
        if (claim.length !in 1..512 || claim != claim.trim()) fail("fixture_claim")
        val info = JSONObject(Lwmobile.resolveClaimInput(claim, ""))
        if (info.getString("host") != host || info.getString("hostname") != ip || info.getString("pin") != pin) fail("fixture_origin")
        return Fixture(claim, host, pin, key, device, deviceName, endpoints, serviceId, serviceName, allowIp, allowPort, denyIp, denyPort, httpHost)
    }

    private data class ProbeSummary(val ok: Boolean, val stage: String, val failureCode: String,
        val defaultStatus: Int, val defaultMethod: String, val hostOverride: Boolean,
        val allowedStatus: Int, val allowedMethod: String, val deniedBlocked: Boolean,
        val recheckStatus: Int, val recheckMethod: String)

    private fun parseProbe(bytes: ByteArray): ProbeSummary {
        if (bytes.isEmpty()) fail("probe_missing_output")
        try {
            val probe = JSONObject(bytes.toString(Charsets.UTF_8))
            if (probe.keys().asSequence().toSet() != setOf("ok", "stage", "failure_code", "default_host_status", "default_host_method",
                    "http_host_override", "allowed_http_status", "allowed_method", "denied_blocked", "allowed_recheck_status", "allowed_recheck_method")) fail("probe_reply")
            val stage = probe.getString("stage")
            val code = probe.getString("failure_code")
            val ok = probe.getBoolean("ok")
            if (stage !in setOf("validation", "default_http", "allow_http", "deny_tcp", "allow_recheck", "complete") ||
                code !in setOf("", "probe_invalid_arguments", "probe_invalid_targets", "probe_invalid_http_host", "probe_denied_reachable", "probe_timeout",
                    "probe_http_unavailable", "probe_http_status", "probe_request", "probe_failed") || !ok && code.isEmpty()) fail("probe_reply")
            fun status(key: String) = probe.getInt(key).also { if (it != 0 && it !in 100..599) fail("probe_reply") }
            fun method(key: String) = probe.getString(key).also { if (it !in setOf("", "HEAD", "GET")) fail("probe_reply") }
            return ProbeSummary(ok, stage, code, status("default_host_status"), method("default_host_method"), probe.getBoolean("http_host_override"),
                status("allowed_http_status"), method("allowed_method"), probe.getBoolean("denied_blocked"),
                status("allowed_recheck_status"), method("allowed_recheck_method"))
        } catch (error: AcceptanceFailure) { throw error }
        catch (_: Exception) { fail("probe_reply") }
    }

    private fun ipv4(value: String): List<Int> {
        if (!value.matches(Regex("[0-9]{1,3}(\\.[0-9]{1,3}){3}"))) fail("fixture_ipv4")
        val parts = value.split('.').map { it.toInt() }
        if (parts.any { it !in 0..255 } || parts.joinToString(".") != value) fail("fixture_ipv4")
        return parts
    }

    private fun virtualIp(value: String): String {
        val parts = ipv4(value)
        if (parts.take(3) != listOf(10, 66, 67) || parts[3] !in 1..254) fail("fixture_virtual_ip")
        return value
    }

    private fun publicName(value: String): String {
        if (value.length !in 1..128 || value.any { it.isISOControl() }) fail("fixture_name")
        return value
    }

    private fun verifyProfile(saved: StoredProfile, expected: Fixture) {
        val profile = JSONObject(saved.profileJson)
        Lwmobile.validateProfile(saved.profileJson)
        if (saved.deviceId != expected.deviceId || saved.deviceName != expected.deviceName || saved.name != "home" || saved.catalogVersion != 1 ||
            profile.getString("console_origin") != "https://${expected.host}" || profile.getString("console_spki_sha256") != expected.pin ||
            profile.getString("server_public_key") != expected.serverKey || !profile.getBoolean("preshared_key")) fail("profile_identity")
        val endpoints = profile.getJSONArray("endpoints")
        if (List(endpoints.length()) { endpoints.getString(it) } != expected.endpoints) fail("profile_endpoints")
        val routes = profile.getJSONArray("allowed_ips")
        if (routes.length() != 2 || (0 until routes.length()).map { routes.getString(it) }.toSet() !=
            setOf("10.66.66.1/32", "10.66.67.0/24")) fail("profile_routes")
        if (!saved.address.matches(Regex("10\\.66\\.66\\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])/32"))) fail("profile_address")
    }

    private fun launchActivity(): MainActivity {
        onMain {
            if (resumedMain == null) targetContext.startActivity(Intent(targetContext, MainActivity::class.java)
                .setAction(Intent.ACTION_MAIN).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        }
        return awaitFocusedActivity()
    }

    private fun focusedMain(): MainActivity? = resumedMain?.takeIf { !it.isFinishing && !it.isDestroyed && it.hasWindowFocus() }

    private fun awaitFocusedActivity(): MainActivity {
        val deadline = SystemClock.uptimeMillis() + 10_000
        while (SystemClock.uptimeMillis() < deadline) {
            var activity: MainActivity? = null
            onMain { activity = focusedMain() }
            activity?.let { return it }
            Thread.sleep(50)
        }
        fail("activity_focus")
    }

    private fun click(id: Int, code: String) {
        val view = focusedMain()?.findViewById<View>(id) ?: fail(code)
        if (!view.isEnabled || !view.performClick()) fail(code)
    }

    private fun verifyCatalogWindow(expected: Fixture) {
        val info = uiAutomation.serviceInfo
        val previousFlags = info.flags
        info.flags = info.flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        uiAutomation.serviceInfo = info
        try {
            val deadline = SystemClock.uptimeMillis() + 5_000
            while (SystemClock.uptimeMillis() < deadline) {
                val root = uiAutomation.rootInActiveWindow
                if (root != null && root.packageName?.toString() == targetContext.packageName && root.refresh()) {
                    val rows = root.findAccessibilityNodeInfosByViewId("${targetContext.packageName}:id/catalog_service_row")
                    if (rows.size == 1 && rows[0].contentDescription?.toString()?.contains(expected.serviceName) == true &&
                        rows[0].contentDescription?.toString()?.contains(expected.allowTarget) == true) return
                }
                Thread.sleep(50)
            }
            fail("catalog_ui")
        } finally {
            info.flags = previousFlags
            uiAutomation.serviceInfo = info
        }
    }

    private fun saveScreenshot(name: String, catalog: Boolean) {
        uiAutomation.waitForIdle(200, 5_000)
        onMain {
            val activity = resumedMain ?: fail("screenshot_activity")
            if (activity.findViewById<View>(R.id.claim_input) != null) fail("screenshot_input")
            if (!catalog && activity.findViewById<TextView>(R.id.connection_status)?.text?.toString() != activity.getString(R.string.vpn_connected)) fail("screenshot_status")
        }
        // Wait for matching frames, including window transitions, before capture.
        val deadline = SystemClock.uptimeMillis() + 5_000
        var previous: Bitmap? = null
        var equal = 0
        try {
            while (SystemClock.uptimeMillis() < deadline) {
                val current = uiAutomation.takeScreenshot() ?: fail("screenshot")
                equal = if (previous?.sameAs(current) == true) equal + 1 else 0
                previous?.recycle()
                previous = current
                if (equal >= 2) {
                    File(targetContext.cacheDir, name).outputStream().use {
                        if (!current.compress(Bitmap.CompressFormat.PNG, 100, it)) fail("screenshot")
                    }
                    return
                }
                Thread.sleep(120)
            }
            fail("screenshot_stability")
        } finally { previous?.recycle() }
    }

    private data class TrafficTotals(val rx: Long, val tx: Long)
    private fun readTrafficTotals(requireConnected: Boolean): TrafficTotals {
        val status = JSONObject(Lwmobile.status())
        val rx = status.optLong("rx_bytes", -1)
        val tx = status.optLong("tx_bytes", -1)
        if (rx < 0 || tx < 0 || requireConnected && (!status.optBoolean("connected") || status.optBoolean("no_network") || status.optBoolean("gave_up"))) fail("traffic_status")
        return TrafficTotals(rx, tx)
    }

    private fun awaitClaim(app: TestApplication, seconds: Long = 15, action: () -> Unit = {}, predicate: (ClaimCoordinator.State) -> Boolean): ClaimCoordinator.State {
        val latch = CountDownLatch(1)
        val result = AtomicReference<ClaimCoordinator.State?>()
        val observer: (ClaimCoordinator.State) -> Unit = { if (predicate(it)) { result.compareAndSet(null, it); latch.countDown() } }
        try {
            onMain { action(); app.coordinator.observe(observer) }
            if (!latch.await(seconds, TimeUnit.SECONDS)) fail("claim_timeout")
            return result.get() ?: fail("claim_state")
        } finally { onMain { app.coordinator.removeObserver(observer) } }
    }

    private fun awaitCatalog(app: TestApplication, action: () -> Unit): ServiceCatalogCoordinator.State {
        val latch = CountDownLatch(1)
        val result = AtomicReference<ServiceCatalogCoordinator.State?>()
        val observer: (ServiceCatalogCoordinator.State) -> Unit = {
            if (it.phase == ServiceCatalogCoordinator.Phase.READY || it.phase == ServiceCatalogCoordinator.Phase.ERROR) { result.compareAndSet(null, it); latch.countDown() }
        }
        try {
            onMain { action(); app.catalog.observe(observer) }
            if (!latch.await(20, TimeUnit.SECONDS)) fail("catalog_timeout")
            return result.get() ?: fail("catalog_state")
        } finally { onMain { app.catalog.removeObserver(observer) } }
    }

    private fun awaitVpn(app: TestApplication, seconds: Long, action: () -> Unit = {}, predicate: (VpnState) -> Boolean): VpnState {
        val latch = CountDownLatch(1)
        val result = AtomicReference<VpnState?>()
        val observer: (VpnState) -> Unit = { if (predicate(it)) { result.compareAndSet(null, it); latch.countDown() } }
        try {
            onMain { action(); app.vpn.observe(observer) }
            if (!latch.await(seconds, TimeUnit.SECONDS)) fail("vpn_timeout")
            return result.get() ?: fail("vpn_state")
        } finally { onMain { app.vpn.removeObserver(observer) } }
    }

    private fun readShell(command: String): ByteArray {
        val input = ParcelFileDescriptor.AutoCloseInputStream(uiAutomation.executeShellCommand(command))
        val worker = Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-real-probe").apply { isDaemon = true } }
        val future = worker.submit<ByteArray> {
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(1024)
            try {
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (output.size() + count > 8192) fail("probe_output_size")
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            } finally { buffer.fill(0) }
        }
        try {
            return future.get(25, TimeUnit.SECONDS)
        } catch (error: ExecutionException) {
            val cause = error.cause
            if (cause is AcceptanceFailure) throw cause else fail("probe_read")
        } catch (_: TimeoutException) {
            fail("probe_timeout")
        } finally {
            try { input.close() } finally { future.cancel(true); worker.shutdownNow() }
        }
    }

    private fun onMain(action: () -> Unit) {
        var error: Throwable? = null
        runOnMainSync { try { action() } catch (caught: Throwable) { error = caught } }
        error?.let { if (it is AcceptanceFailure) throw it else fail("ui_action") }
    }

    private fun stage(value: String) {
        try { sendStatus(0, Bundle().apply { putString("stage", value) }) } catch (_: Exception) { }
    }

    private fun resultBundle(result: String, code: String?, claimed: Boolean = false, catalog: Boolean = false,
        services: Boolean = false, totals: TrafficTotals? = null, cleanup: Boolean = false, probe: ProbeSummary? = null,
        scenarioVerified: Boolean = false, screenOffMillis: Long = 0L, recovery: ProbeSummary? = null,
        operatorWindowMillis: Long = 0L, networkCycleVerified: Boolean = false, operatorVerified: Boolean = false,
        networkCycleProbe: ProbeSummary? = null, operatorProbe: ProbeSummary? = null) = Bundle().apply {
        val extra = if (scenario == BASIC) "" else "scenario=$scenario\nscenario_verified=$scenarioVerified\n" +
            "screen_off_millis=$screenOffMillis\nrecovery_allowed_http_status=${recovery?.allowedStatus ?: 0}\n" +
            "recovery_allowed_recheck_status=${recovery?.recheckStatus ?: 0}\nrecovery_denied_tcp_blocked=${recovery?.deniedBlocked ?: false}\n" +
            (if (includesOperator()) "operator_window_millis=$operatorWindowMillis\n" +
                "operator_scope=vpn_continuity_and_http_acl_recheck\nbrowser_ssh_rdp_results=external_evidence_required\n" else "")
        val combined = if (scenario == NETWORK_OPERATOR) {
            "network_cycle_verified=$networkCycleVerified\noperator_verified=$operatorVerified\n" +
                "network_recovery_allowed_http_status=${networkCycleProbe?.allowedStatus ?: 0}\n" +
                "network_recovery_allowed_recheck_status=${networkCycleProbe?.recheckStatus ?: 0}\n" +
                "network_recovery_denied_tcp_blocked=${networkCycleProbe?.deniedBlocked ?: false}\n" +
                "operator_allowed_http_status=${operatorProbe?.allowedStatus ?: 0}\n" +
                "operator_allowed_recheck_status=${operatorProbe?.recheckStatus ?: 0}\n" +
                "operator_denied_tcp_blocked=${operatorProbe?.deniedBlocked ?: false}\n"
        } else ""
        val networkDiagnostic = networkObservation?.let {
            "network_observation_phase=${it.phase.name}\nnetwork_observation_native_state=${it.nativeState}\n" +
                "network_observation_connected=${it.connected}\nnetwork_observation_no_network=${it.noNetwork}\n" +
                "network_observation_gave_up=${it.gaveUp}\n"
        } ?: ""
        putString("result", result)
        putString("stream", "\n$result\nfailure_code=${code ?: "none"}\n" +
            "claim_and_keystore_verified=$claimed\nauthorized_catalog_verified=$catalog\n" +
            "authorized_http_and_denied_tcp_verified=$services\nrx_bytes=${totals?.rx ?: 0}\ntx_bytes=${totals?.tx ?: 0}\n" +
            "isolated_cleanup_verified=$cleanup\n" +
            "probe_stage=${probe?.stage ?: "not_run"}\nprobe_failure_code=${probe?.failureCode?.ifEmpty { "none" } ?: "none"}\n" +
            "default_host_status=${probe?.defaultStatus ?: 0}\ndefault_host_method=${probe?.defaultMethod?.ifEmpty { "none" } ?: "none"}\n" +
            "direct_vip_http_compatible=${probe?.let { validHttpResult(it.defaultStatus, it.defaultMethod) } ?: false}\nhttp_host_override=${probe?.hostOverride ?: false}\n" +
            "allowed_http_status=${probe?.allowedStatus ?: 0}\nallowed_method=${probe?.allowedMethod?.ifEmpty { "none" } ?: "none"}\n" +
            "denied_tcp_blocked=${probe?.deniedBlocked ?: false}\nallowed_recheck_status=${probe?.recheckStatus ?: 0}\n" + extra + combined + networkDiagnostic)
        if (code != null) putString("failure_code", code)
        if (catalog) putString("catalog_screenshot", "cache/$CATALOG_SCREENSHOT")
        if (services) putString("connected_screenshot", "cache/$CONNECTED_SCREENSHOT")
    }

    private class AcceptanceFailure(val code: String) : Exception(code)
    companion object {
        private const val FIXTURE_FILE = "real-server-acceptance.json"
        private const val PROBE = "/data/local/tmp/lazywolf-service-probe"
        private const val CATALOG_SCREENSHOT = "real-server-catalog-test.png"
        private const val CONNECTED_SCREENSHOT = "real-server-connected-test.png"
        private const val BASIC = "basic"
        private const val NETWORK_CYCLE = "network-cycle"
        private const val SCREEN_IDLE = "screen-idle"
        private const val OPERATOR = "operator"
        private const val NETWORK_OPERATOR = "network-cycle-operator"
        private const val OPERATOR_FINISH_FILE = "real-server-operator-finish"
        private const val OPERATOR_WINDOW_MILLIS = 600_000L
        private const val NETWORK_LOSS_WAIT_SECONDS = 120L
        private const val SCREEN_ACTION_WAIT_SECONDS = 120L
        private const val RECOVERY_WAIT_SECONDS = 180L
        private const val SCREEN_IDLE_MILLIS = 30 * 60 * 1000L
        private fun validHttpResult(status: Int, method: String) = method == "HEAD" && status == 200 || method == "GET" && status in setOf(200, 206)
        private fun fail(code: String): Nothing = throw AcceptanceFailure(code)
    }
}
