package local.lazywolf.client.usage

import android.accessibilityservice.AccessibilityService
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.ComponentName
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.view.accessibility.AccessibilityEvent
import android.widget.Toast
import local.lazywolf.client.R
import java.util.concurrent.Executors
import java.io.FileDescriptor
import java.io.PrintWriter
import local.lazywolf.client.usage.UsageDiagnostics.Reason.*

object UsageRuntime {
    private val listeners = java.util.concurrent.CopyOnWriteArraySet<() -> Unit>()
    @Volatile var connected = false
        set(value) { field = value; listeners.forEach { it() } }
    @Volatile var status = R.string.usage_waiting
        set(value) { field = value; listeners.forEach { it() } }
    fun observe(listener: () -> Unit) { listeners.add(listener) }
    fun remove(listener: () -> Unit) { listeners.remove(listener) }
}

/** Window identifiers/focus only. Never reads nodes, content, bounds, text or screenshots. */
class AppLimitService : AccessibilityService() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var store: UsageStore
    private lateinit var totals: UsageTotalsStore
    private var generation = 0
    private var querying = false
    private var destroyed = false
    private val diagnostics = UsageDiagnostics()
    private var diagnosticLimited = false
    private var diagnosticDeadline = false
    private data class Limit(val proof: WindowPolicy.Proof, val millis: Long, val segment: UsageSegment, val cleanupEpoch: Long)
    private val tracker = UsageWindowTracker<Limit>()
    private var limit: Limit? = null
    private val due = Runnable { deadline() }
    private val expireTransition = Runnable {
        if (tracker.expire(SystemClock.uptimeMillis())) { stopDeadline(); generation++; UsageRuntime.status = R.string.usage_waiting }
    }
    private val preferences: () -> Unit = {
        main.post { reset(); reconcile() }
    }
    private val appOps = AppOpsManager.OnOpChangedListener { op, pkg ->
        if (op == AppOpsManager.OPSTR_GET_USAGE_STATS && pkg == packageName) main.post { reset(); reconcile() }
    }
    private val events = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            // Screen/time changes discard the entire in-memory interval; no callback tail is charged.
            if (intent.action == Intent.ACTION_DATE_CHANGED) rollDay() else { reset(); reconcile() }
        }
    }

    override fun onServiceConnected() {
        store = UsageStore(this)
        totals = UsageTotalsStore(this)
        UsagePackageCleanup.reconcile(this)
        UsageRuntime.connected = true
        UsageRuntime.status = R.string.usage_waiting
        store.observe(preferences)
        getSystemService(AppOpsManager::class.java).startWatchingMode(AppOpsManager.OPSTR_GET_USAGE_STATS, packageName, appOps)
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON); addAction(Intent.ACTION_SCREEN_OFF); addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_TIME_CHANGED); addAction(Intent.ACTION_TIMEZONE_CHANGED); addAction(Intent.ACTION_DATE_CHANGED)
        }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(events, filter, RECEIVER_NOT_EXPORTED)
        else { @Suppress("UnspecifiedRegisterReceiverFlag") registerReceiver(events, filter) }
        // Rebinding after process death does not establish the current foreground app.
        reconcile()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (!::store.isInitialized || event == null || destroyed) return
        val stateEvent = event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
        if (!stateEvent && event.eventType != AccessibilityEvent.TYPE_WINDOWS_CHANGED) return
        diagnostics.note(if (stateEvent) EVENT_STATE else EVENT_WINDOWS)
        if (store.read()?.enabled != true || !UsageAccess.granted(this) || !authorized()) { diagnostics.note(EVENT_PERMISSION_REJECT); reset(); reconcile(); return }
        val before = tracker.generation()
        // This public bitmask describes identity/focus changes; no window content is accessed.
        val changes = if (stateEvent) 0 else event.windowChanges
        if (changes and AccessibilityEvent.WINDOWS_CHANGE_ADDED != 0) diagnostics.note(EVENT_ADDED)
        if (changes and AccessibilityEvent.WINDOWS_CHANGE_REMOVED != 0) diagnostics.note(EVENT_REMOVED)
        val metadata = windowMetadata()
        val eventAt = event.eventTime
        val uptime = SystemClock.uptimeMillis()
        val focusChanged = changes and (AccessibilityEvent.WINDOWS_CHANGE_ACTIVE or AccessibilityEvent.WINDOWS_CHANGE_FOCUSED) != 0
        if (focusChanged) diagnostics.note(EVENT_FOCUS)
        val previous = limit
        val update = tracker.event(stateEvent, event.windowId, event.packageName?.toString(),
            changes and AccessibilityEvent.WINDOWS_CHANGE_ADDED != 0,
            changes and AccessibilityEvent.WINDOWS_CHANGE_REMOVED != 0, focusChanged,
            eventAt, uptime, metadata, awake(), previous, previous?.proof)
        main.removeCallbacks(expireTransition)
        if (tracker.pending()) main.postDelayed(expireTransition, (tracker.expires() - SystemClock.uptimeMillis()).coerceAtLeast(1))
        val closed = update.closed
        if (closed != null && allowed() && SystemClock.uptimeMillis() < closed.expires &&
            total(closed.value, closed.end) != null &&
            store.read()?.minutes?.get(closed.value.proof.pkg)?.times(60_000L) == closed.value.millis) {
            if (!save(closed.value, closed.end)) {
                diagnostics.note(TOTALS_SAVE_FAILED); reset(); UsageRuntime.status = R.string.usage_timing_save_failed; return
            }
        }
        val proof = update.proof
        if (proof != null && limit?.proof?.pkg == proof.pkg) diagnostics.note(EVENT_LIMITED_CANDIDATE)
        if (limit == null) diagnostics.note(EVENT_RECONCILE_NO_LIMIT)
        if (tracker.generation() != before || proof == null || limit == null) reconcile()
    }

    private fun awake(): Boolean = getSystemService(PowerManager::class.java).isInteractive &&
        !getSystemService(KeyguardManager::class.java).isKeyguardLocked

    private fun authorized(): Boolean = try {
        val own = ComponentName(this, AppLimitService::class.java)
        Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            .orEmpty().split(':').any { ComponentName.unflattenFromString(it) == own }
    } catch (_: Exception) { false }

    private fun windowMetadata(): List<WindowPolicy.Window>? = try {
        val values = windows
        try { if (values.size > 64) null else values.map { WindowPolicy.Window(it.id, it.type, it.isActive, it.isFocused) } }
        finally { @Suppress("DEPRECATION") values.forEach { it.recycle() } }
    } catch (_: Exception) { diagnostics.note(WINDOW_METADATA_ERROR); null }

    private fun proof(): WindowPolicy.Proof? = tracker.confirm(windowMetadata(), awake(), SystemClock.uptimeMillis())
    private fun stopDeadline() { main.removeCallbacks(due); limit = null; diagnosticDeadline = false }
    private fun reset() { stopDeadline(); main.removeCallbacks(expireTransition); tracker.clear(); generation++; diagnosticLimited = false }
    private fun allowed(): Boolean = ::store.isInitialized && store.read()?.enabled == true && UsageAccess.granted(this) && authorized() && awake()

    private fun total(value: Limit, end: Long): Long? = try {
        val wall = System.currentTimeMillis()
        if (!value.segment.clockMatches(SystemClock.uptimeMillis(), wall)) null else value.segment.total(end, wall)
    } catch (_: IllegalArgumentException) { null }
    private fun rollDay() {
        val previous = limit
        val wall = System.currentTimeMillis()
        if (previous == null || wall < previous.segment.nextDay ||
            !previous.segment.clockMatches(SystemClock.uptimeMillis(), wall)) {
            reset(); UsageRuntime.status = R.string.usage_waiting; return
        }
        val current = if (allowed()) proof() else null
        stopDeadline(); generation++
        if (current == null || tracker.restart(current, SystemClock.uptimeMillis()) == null) {
            reset(); UsageRuntime.status = R.string.usage_waiting; return
        }
        reconcile()
    }
    private fun save(value: Limit, end: Long): Boolean {
        val amount = total(value, end) ?: return false
        val current = totals.read() ?: return false
        return try { totals.write(current.with(value.segment.day, value.proof.pkg, maxOf(amount, current.used(value.segment.day, value.proof.pkg))), value.cleanupEpoch).also {
            diagnostics.note(if (it) TOTALS_SAVED else TOTALS_SAVE_FAILED)
        } }
            catch (_: IllegalArgumentException) { false }
    }
    private fun schedule(value: Limit) {
        if (System.currentTimeMillis() >= value.segment.nextDay) { diagnostics.note(DEADLINE_EXPIRED_DAY); rollDay(); return }
        limit = value
        val actual = total(value, SystemClock.uptimeMillis()) ?: run { diagnostics.note(DEADLINE_INVALID_TOTAL); reset(); return }
        val remaining = (value.millis - actual).coerceAtLeast(0)
        main.postDelayed(due, minOf(remaining, value.segment.nextDay - System.currentTimeMillis()).coerceAtLeast(1))
        diagnosticDeadline = true; diagnostics.note(DEADLINE_SCHEDULE)
    }

    private fun reconcile() {
        if (destroyed || !::store.isInitialized) return
        diagnostics.note(RECONCILE)
        if (querying) diagnostics.note(RECONCILE_WHILE_QUERYING)
        stopDeadline()
        generation++
        val rules = store.read() ?: run { diagnostics.note(RULES_UNAVAILABLE); UsageRuntime.status = R.string.usage_unavailable; return }
        when {
            totals.read() == null -> { diagnostics.note(TOTALS_UNAVAILABLE); tracker.clear(); UsageRuntime.status = R.string.usage_timing_save_failed; return }
            !rules.enabled -> { diagnostics.note(FEATURE_OFF); tracker.clear(); UsageRuntime.status = R.string.usage_off; return }
            !UsageAccess.granted(this) -> { diagnostics.note(USAGE_NOT_GRANTED); tracker.clear(); UsageRuntime.status = R.string.usage_need_access; return }
            !authorized() -> { diagnostics.note(SERVICE_NOT_GRANTED); tracker.clear(); UsageRuntime.status = R.string.usage_need_service; return }
            !awake() -> { diagnostics.note(NOT_AWAKE); tracker.clear(); UsageRuntime.status = R.string.usage_waiting; return }
        }
        val candidate = proof()
        if (candidate == null) { diagnostics.note(NO_CURRENT_PROOF); diagnosticLimited = false; UsageRuntime.status = R.string.usage_foreground_unknown; return }
        val minutes = rules.minutes[candidate.pkg]
        diagnosticLimited = minutes != null
        if (minutes == null) { diagnostics.note(CURRENT_NOT_LIMITED); UsageRuntime.status = R.string.usage_ready; return }
        UsageRuntime.status = R.string.usage_checking
        if (querying) return // Coalesce transitions; at most one worker request is in flight.
        querying = true
        diagnostics.note(QUERY_BEGIN)
        val version = generation
        val cleanupEpochAtQuery = totals.snapshot().epoch
        // The system query stops at the exact start of this window interval; it cannot
        // overlap the monotonic time later added to this segment.
        val cutoff = System.currentTimeMillis() - (SystemClock.uptimeMillis() - candidate.since)
        worker.execute {
            val snapshot = UsageAccess.read(this, cutoff)
            val safe = UsageAccess.canLimit(this, candidate.pkg)
            main.post {
                querying = false
                diagnostics.note(QUERY_RESULT)
                if (destroyed) return@post
                if (version != generation) { diagnostics.note(QUERY_STALE); reconcile(); return@post }
                val latest = store.read()
                if (!allowed() || latest?.minutes?.get(candidate.pkg) != minutes || !WindowPolicy.same(candidate, proof())) {
                    diagnostics.note(QUERY_AUTH_OR_PROOF_REJECT)
                    reset(); UsageRuntime.status = R.string.usage_waiting; return@post
                }
                if (!safe) { diagnostics.note(QUERY_UNSAFE_APP); reset(); UsageRuntime.status = R.string.usage_waiting; return@post }
                val savedSnapshot = totals.snapshot()
                val saved = savedSnapshot.value
                if (saved == null) { diagnostics.note(TOTALS_UNAVAILABLE); reset(); UsageRuntime.status = R.string.usage_timing_save_failed; return@post }
                if (savedSnapshot.epoch != cleanupEpochAtQuery) { diagnostics.note(QUERY_STALE); reset(); UsageRuntime.status = R.string.usage_waiting; return@post }
                UsageRuntime.status = if (snapshot.used(candidate.pkg) == null || snapshot.partial(candidate.pkg))
                    R.string.usage_session_only else R.string.usage_ready
                diagnostics.note(QUERY_SCHEDULE)
                schedule(Limit(candidate, minutes * 60_000L, UsageSegment(snapshot.day, snapshot.nextDay, candidate.since, cutoff,
                    snapshot.confirmed(candidate.pkg), saved.used(snapshot.day, candidate.pkg)), cleanupEpochAtQuery))
            }
        }
    }

    private fun deadline() {
        diagnosticDeadline = false; diagnostics.note(DEADLINE_ENTER)
        val current = limit ?: run { diagnostics.note(DEADLINE_NO_LIMIT); return }
        val pkg = current.proof.pkg
        val now = System.currentTimeMillis()
        if (now >= current.segment.nextDay) { diagnostics.note(DEADLINE_EXPIRED_DAY); rollDay(); return }
        if (!allowed() || store.read()?.minutes?.get(pkg)?.times(60_000L) != current.millis ||
            !WindowPolicy.same(current.proof, proof())) { diagnostics.note(DEADLINE_AUTH_OR_PROOF_REJECT); reset(); UsageRuntime.status = R.string.usage_waiting; return }
        stopDeadline()
        val version = generation
        querying = true
        diagnostics.note(ROLE_QUERY_BEGIN)
        worker.execute {
            // Recheck protected roles and history. Window evidence, not old usage-frontier
            // guesses, is authoritative about the app currently in front.
            val proofStarted = SystemClock.uptimeMillis()
            val safe = UsageAccess.canLimit(this, pkg)
            main.post {
                querying = false
                diagnostics.note(ROLE_QUERY_RESULT)
                if (destroyed) return@post
                if (version != generation) { diagnostics.note(ROLE_QUERY_STALE); reconcile(); return@post }
                val fresh = proof() // Snapshot immediately before the decision; no retained WindowInfo objects.
                if (SystemClock.uptimeMillis() - proofStarted > 2_000) diagnostics.note(ROLE_PROOF_EXPIRED)
                if (SystemClock.uptimeMillis() - proofStarted > 2_000 || !safe || !allowed() ||
                    store.read()?.minutes?.get(pkg)?.times(60_000L) != current.millis ||
                    System.currentTimeMillis() >= current.segment.nextDay ||
                    !WindowPolicy.same(current.proof, fresh)) { diagnostics.note(DEADLINE_FINAL_REJECT); reset(); UsageRuntime.status = R.string.usage_waiting; return@post }
                val end = SystemClock.uptimeMillis()
                val actual = total(current, end) ?: run { diagnostics.note(DEADLINE_INVALID_TOTAL); reset(); return@post }
                if (actual < current.millis) { diagnostics.note(DEADLINE_RESCHEDULE); schedule(current); return@post }
                if (!save(current, end)) { diagnostics.note(TOTALS_SAVE_FAILED); reset(); UsageRuntime.status = R.string.usage_timing_save_failed; return@post }
                val label = try { packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString() }
                    catch (_: Exception) { getString(R.string.usage_application) }
                // Disk I/O may be delayed; check the live focus and current authorization again.
                if (SystemClock.uptimeMillis() - proofStarted > 2_000 || !allowed() ||
                    System.currentTimeMillis() >= current.segment.nextDay ||
                    store.read()?.minutes?.get(pkg)?.times(60_000L) != current.millis ||
                    !WindowPolicy.same(current.proof, proof())) { diagnostics.note(HOME_POST_SAVE_REJECT); reset(); UsageRuntime.status = R.string.usage_waiting; return@post }
                reset()
                val sent = performGlobalAction(GLOBAL_ACTION_HOME)
                diagnostics.note(if (sent) HOME_SENT else HOME_FAILED)
                if (sent) UsageLimitNotice.show(this, label)
                UsageRuntime.status = if (sent) R.string.usage_ready else R.string.usage_return_failed
                Toast.makeText(this, if (sent) getString(R.string.usage_limit_reached, label) else getString(R.string.usage_return_failed), Toast.LENGTH_SHORT).show()
            }
        }
    }

    override fun dump(fd: FileDescriptor, writer: PrintWriter, args: Array<out String>) {
        // Standard service diagnostics only. No preferences, event data or window objects are read here.
        writer.println("usage_diagnostics=1")
        writer.println("connected=" + UsageRuntime.connected)
        writer.println("destroyed=" + destroyed)
        writer.println("querying=" + querying)
        writer.println("candidate_limited=" + diagnosticLimited)
        writer.println("limit_present=" + (limit != null))
        writer.println("deadline_pending=" + diagnosticDeadline)
        diagnostics.dump(writer, "service_")
        tracker.dump(writer)
        UsagePackageState.dump(writer)
    }

    override fun onInterrupt() { diagnostics.note(INTERRUPTED); reset(); UsageRuntime.status = R.string.usage_waiting }
    override fun onDestroy() {
        diagnostics.note(DESTROYED); destroyed = true; reset()
        UsageRuntime.connected = false; UsageRuntime.status = R.string.usage_waiting
        if (::store.isInitialized) {
            store.remove(preferences)
            getSystemService(AppOpsManager::class.java).stopWatchingMode(appOps)
            try { unregisterReceiver(events) } catch (_: IllegalArgumentException) { }
        }
        worker.shutdownNow()
        super.onDestroy()
    }
}
