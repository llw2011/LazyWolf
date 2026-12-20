package local.lazywolf.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.AtomicFile
import android.util.Log
import local.lazywolf.client.filter.AppFilterMode
import local.lazywolf.client.filter.AppFilterSettings
import local.lazywolf.client.filter.AppFilterStore
import local.lazywolf.client.vpn.TunPlan
import local.lazywolf.client.vpn.filter.FilterSession
import org.json.JSONObject
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicLong

/** Fixed-scope acceptance only. No profile, server, key or production settings are read. */
class PrivacyNetworkService : VpnService() {
    private val main = Handler(Looper.getMainLooper())
    private var session: FilterSession? = null
    private var drain: WorkerDrain? = null
    private var wake: PowerManager.WakeLock? = null
    private var phase = ""
    private var observation: BackgroundObservation? = null
    private var targetPackage = PROBE
    private var started = 0L
    private var finished = false
    private val dnsLab get() = resources.getBoolean(R.bool.privacy_dns_lab)
    private var cleanupConfirmed = false
    private val cleanupErrors = mutableListOf<String>()
    private val deadline = Runnable { finishRun("deadline_90_seconds") }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (packageName != PACKAGE || intent?.action != START || intent.getStringExtra("phase") !in PHASES ||
            Build.VERSION.SDK_INT < 29 || finished) {
            stopSelf(); return START_NOT_STICKY
        }
        // A second start cannot renew the deadline or change the rules in place.
        if (session != null) { publish("already_running"); return START_NOT_STICKY }
        phase = intent.getStringExtra("phase")!!
        started = SystemClock.elapsedRealtime()
        active = this
        try {
            if (!noVpn(this)) throw IllegalStateException("active_vpn")
            if (dnsLab) {
                require(Build.VERSION.SDK_INT == 29 && Build.HARDWARE in setOf("ranchu", "goldfish") &&
                    Build.SUPPORTED_ABIS.firstOrNull() == "x86_64" && phase in setOf("allow", "domains"))
                val connectivity = getSystemService(ConnectivityManager::class.java)
                val link = connectivity.getLinkProperties(connectivity.activeNetwork)
                require(link?.dnsServers?.map { it.hostAddress } == listOf("10.0.2.3"))
            }
            if (phase in BackgroundObservation.phases) {
                observation = BackgroundObservation.load(this) {
                    main.post { if (!finished && phase == "observe_deny") finishRun("first_policy_denial") }
                }
                require(observation?.stopOnFirstDenial != true || phase == "observe_deny")
            }
            targetPackage = observation?.name ?: PROBE
            val probeUid = packageManager.getApplicationInfo(targetPackage, 0).uid
            require(packageManager.getPackagesForUid(probeUid)?.toSet() == setOf(targetPackage))
            require(packageManager.getPackagesForUid(android.os.Process.myUid())?.toSet() == setOf(PACKAGE))
            foreground()
            wake = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "$PACKAGE:deadline").apply {
                acquire(LIMIT_MS + 5000)
            }
            main.postDelayed(deadline, LIMIT_MS)
            val settings = AppFilterSettings(true, AppFilterMode.ALLOW_BY_DEFAULT,
                privacyBlock = if (phase == "deny" || phase == "observe_deny") setOf(targetPackage) else emptySet(),
                blockedDomains = if (phase == "domains") setOf("example.com", "*.example.com") else emptySet())
            val policy = AppFilterStore(this).policyFor(settings)
            val plan = TunPlan("10.66.66.254", 32, 1280, listOf(TunPlan.Route("10.66.67.2", 32)), false)
            val builder = Builder().setSession(getString(R.string.privacy_network_title)).setMtu(plan.mtu)
                .addAddress(plan.address, plan.prefixLength).addRoute("0.0.0.0", 0)
                .addDnsServer(FilterSession.DNS_ADDRESS).setBlocking(false).setMetered(true)
            // The phone includes the fixture UID for reflected TCP replies. The
            // offline emulator reproduces the production full-user VPN scope
            // so Android 10 can expose its dedicated, package-less DNS UID.
            if (!dnsLab) builder.addAllowedApplication(targetPackage).addAllowedApplication(PACKAGE)
            val tun = builder.establish() ?: throw IllegalStateException("tun_unavailable")
            session = FilterSession.start(this, tun, plan, policy::allows, policy.allowsResolverDns,
                if (settings.privacyBlock.isEmpty()) null else policy::privacyAllows, settings.blockedDomains, observation) {
                main.post { finishRun("filter_failure") }
            }
            drain = WorkerDrain(session!!.takeWorkerFd())
            publish("started")
        } catch (_: Exception) { finishRun("start_failed") }
        return START_NOT_STICKY
    }

    private fun foreground() {
        val notifications = getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.privacy_network_title), NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, PrivacyNetworkActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val notification = Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_mark_monochrome)
            .setContentTitle(getString(R.string.privacy_network_title)).setContentText(getString(R.string.privacy_network_notification))
            .setContentIntent(open).setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(7614, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        else startForeground(7614, notification)
    }

    private fun publish(reason: String) {
        val json = JSONObject().put("phase", phase).put("reason", reason).put("running", !finished && session != null)
            .put("elapsed_ms", SystemClock.elapsedRealtime() - started).put("limit_ms", LIMIT_MS)
            .put("vpn_scope", if (dnsLab) "offline_emulator_all_uids" else "selected_packages")
            .put("vpn_packages", org.json.JSONArray(if (dnsLab) emptyList() else listOf(targetPackage, PACKAGE)))
            .put("home_test", "drain_only_no_server_connection")
            .put("cleanup_confirmed", if (finished) cleanupConfirmed else JSONObject.NULL)
            .put("cleanup_errors", org.json.JSONArray(cleanupErrors))
            .put("worker_packets", drain?.count?.get() ?: 0).put("filter", session?.summary() ?: "")
        observation?.let {
            val saved = try { it.save(this, phase, reason); true } catch (_: Exception) { false }
            json.put("observation_saved", saved)
        }
        lastReport = json.toString(2)
        val atomic = AtomicFile(File(filesDir, REPORT))
        try {
            val stream = atomic.startWrite()
            try { stream.write(lastReport.toByteArray(Charsets.UTF_8)); stream.fd.sync(); atomic.finishWrite(stream) }
            catch (error: Exception) { atomic.failWrite(stream); throw error }
        } catch (_: Exception) { Log.w("LWPrivacyCheck", "report_write_failed") }
        if (phase !in BackgroundObservation.phases) Log.i("LWPrivacyCheck", json.toString())
        listeners.toList().forEach { it(lastReport) }
    }
    private fun finishRun(reason: String) {
        // Revoke/failure callbacks are not required to arrive on the main
        // thread. Never join the filter pump from its own failure callback or
        // deliver view updates from a worker.
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post { finishRun(reason) }; return
        }
        if (finished) return
        finished = true
        main.removeCallbacks(deadline)
        try { session?.close() } catch (_: Exception) { cleanupErrors.add("filter_close_unconfirmed") }
        try { drain?.close() } catch (_: Exception) { cleanupErrors.add("worker_close_unconfirmed") }
        try { wake?.let { if (it.isHeld) it.release() } } catch (_: Exception) { cleanupErrors.add("wake_release_unconfirmed") }
        wake = null
        if (active === this) active = null
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) { cleanupErrors.add("foreground_stop_unconfirmed") }
        cleanupConfirmed = cleanupErrors.isEmpty()
        publish(reason)
        session = null; drain = null
        stopSelf()
    }
    override fun onRevoke() { finishRun("revoked") }
    override fun onDestroy() { finishRun("stopped"); super.onDestroy() }

    /** Event-driven drain. It never sends a home packet to any network/server. */
    private class WorkerDrain(private val fd: ParcelFileDescriptor) : Closeable {
        val count = AtomicLong()
        private val wake = try { ParcelFileDescriptor.createPipe() } catch (error: Exception) {
            try { fd.close() } catch (_: Exception) { }; throw error
        }
        private val thread = Thread({
            try {
                val watch = arrayOf(StructPollfd().apply { this.fd = this@WorkerDrain.fd.fileDescriptor; events = OsConstants.POLLIN.toShort() },
                    StructPollfd().apply { fd = wake[0].fileDescriptor; events = OsConstants.POLLIN.toShort() })
                val packet = ByteArray(65535)
                while (true) {
                    try { Os.poll(watch, -1) } catch (error: ErrnoException) { if (error.errno == OsConstants.EINTR) continue; throw error }
                    if (watch[1].revents.toInt() != 0 || watch[0].revents.toInt() and
                        (OsConstants.POLLHUP or OsConstants.POLLERR or OsConstants.POLLNVAL) != 0) break
                    if (watch[0].revents.toInt() and OsConstants.POLLIN != 0) {
                        try { if (Os.read(fd.fileDescriptor, packet, 0, packet.size) <= 0) break else count.incrementAndGet() }
                        catch (error: ErrnoException) { if (error.errno != OsConstants.EAGAIN && error.errno != OsConstants.EINTR) throw error }
                    }
                }
            } catch (_: Exception) { /* The service deadline still closes the system TUN. */ }
            finally {
                try { fd.close() } catch (_: Exception) { }
                try { wake[0].close() } catch (_: Exception) { }
            }
        }, "privacy-check-home-drain").apply { start() }
        override fun close() {
            try { Os.write(wake[1].fileDescriptor, byteArrayOf(1), 0, 1) } catch (_: Exception) { }
            thread.join(2000)
            wake[1].close()
            if (thread.isAlive) throw IOException("worker_still_running")
        }
    }

    companion object {
        const val PACKAGE = "local.lazywolf.client.privacycheck"
        const val PROBE = "local.lazywolf.trafficprobe"
        const val START = "$PACKAGE.NETWORK_CHECK"
        private const val LIMIT_MS = 90_000L
        private const val CHANNEL = "privacy-network-check"
        private const val REPORT = "privacy-network-report.json"
        val PHASES = setOf("allow", "deny", "domains") + BackgroundObservation.phases
        internal val listeners = mutableSetOf<(String) -> Unit>()
        private var active: PrivacyNetworkService? = null
        private var lastReport = ""
        fun running() = active != null
        // Android can keep the service bound after stopService. Release the TUN
        // before waiting for the system to unbind the service.
        fun stopCurrent() { active?.finishRun("user_stop") }
        @Suppress("DEPRECATION")
        fun noVpn(context: Context): Boolean = try {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            cm.allNetworks.all {
                val capabilities = cm.getNetworkCapabilities(it)
                capabilities != null && !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        } catch (_: RuntimeException) { false }
        fun report(context: Context): String {
            active?.publish("snapshot")
            if (lastReport.isNotEmpty()) return lastReport
            return try { File(context.filesDir, REPORT).takeIf { it.length() in 1..16384 }?.readText(Charsets.UTF_8)
                ?: context.getString(R.string.privacy_network_idle) } catch (_: Exception) { context.getString(R.string.privacy_network_idle) }
        }
    }
}
