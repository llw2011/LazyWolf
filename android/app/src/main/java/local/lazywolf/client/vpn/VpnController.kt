package local.lazywolf.client.vpn

import android.util.Log
import android.content.Context
import android.content.Intent
import android.net.Network
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.storage.StoreException
import local.lazywolf.client.storage.ProfileEditGate
import local.lazywolf.client.ProfileDeleteGate
import local.lazywolf.client.SaveOnlyGate
import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONObject
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Correlates an app-issued command with the current process, not its origin. */
data class AppStartCommand(val process: String, val sequence: Long)

/** One process-wide session, including cleanup. Service callbacks never block the UI. */
class VpnController(
    private val context: Context,
    private val store: ProfileStore,
    private val worker: ExecutorService,
    private val backend: VpnBackend = RemoteVpnBackend(context)
) : ProfileEditGate, ProfileDeleteGate, SaveOnlyGate {
    private val main = Handler(Looper.getMainLooper())
    internal var journalOverride: DesiredConnectionJournal? = null
    internal var journalExecutor: ExecutorService = Executors.newSingleThreadExecutor { task ->
        Thread(task, "lazywolf-intent")
    }
    private val desiredJournal by lazy { journalOverride ?: DesiredConnectionJournal(context) }
    private var desiredRecord: DesiredConnectionJournal.Record? = null
    private var journalUncertain = false
    private var stopJournalPending = false
    private var stopJournalVersion = 0L
    private var foregroundRequested = false
    private var finalizingStop = false
    private val afterJournal = mutableListOf<() -> Unit>()
    private val observers = linkedSetOf<(VpnState) -> Unit>()
    private var state = VpnState(VpnState.Phase.STOPPED)
    // Main-thread request state, separate from the worker's actual resources.
    private var requestedHost: VpnHost? = null
    private var requestNumber = 0L
    private var pendingService = false
    private val commandProcess = UUID.randomUUID().toString()
    private var pendingCommand: AppStartCommand? = null
    // The newest app command issued by connect() and, once a Service delivery
    // has bound it to a request, that same command. An issued command that was
    // withdrawn before it was consumed can never start a session afterwards.
    private var issuedCommand: AppStartCommand? = null
    private var consumedCommand: AppStartCommand? = null
    // A Service host whose SERVICE_INTERFACE start is waiting for its ACTIVE write.
    private var systemStartHost: VpnHost? = null
    // That host, destroyed before its ACTIVE write completed; the write's
    // result must still be withdrawn, since no host remains to run the start.
    private var destroyedSystemStart: VpnHost? = null
    // A SERVICE_INTERFACE start for a new Service instance whose ACTIVE write
    // completed while the previous instance's session was still stopping.
    // Android does not resend that start, so it runs once the cleanup ends.
    private var queuedSystemStart: QueuedSystemStart? = null
    private var userActionInProcess = false
    // Set by the first connect, stop, profile edit or Service start in this
    // process. Until then an ACTIVE record cannot belong to a session here.
    private var sessionActivityInProcess = false
    // The ACTIVE generation whose end reconcileEndedSession is writing.
    private var endingDeadSession: UUID? = null
    private var editingProfile = false
    private var saveOnlyPending = false
    private var filterSaving = false
    private var deleteReservation = false
    private var deletionPending = false
    private var cleanupUncertain = false
    private var idleCleanup = false
    private var cancelPending = false
    private var stoppingHost: VpnHost? = null
    private var revocationStopHost: VpnHost? = null
    private var revocationStopRequest = 0L
    private var userStoppedDuringRevocation = false
    private var userStopRequested = false
    // Server authorization is independent of Android's VPN consent. A system
    // always-on start may override STOPPED/REVOKED, never a denied device.
    private var accessDenied = false
    @Volatile private var accessRevision = 0L
    private var deferredStart: DeferredStart? = null
    private var editStart: EditStart? = null
    private var startCancellation: AtomicBoolean? = null
    private val afterStop = mutableListOf<(Boolean) -> Unit>()

    // The following fields are accessed only on the serial worker.
    private var session: Session? = null
    // A failed cleanup remains owned by the worker, even when its session is
    // no longer current. A new session cannot start until this debt clears.
    private var cleanupDebt: Session? = null
    // One watcher and cancellation token belong to the user's request, not to
    // any one native attempt. The worker alone accesses this lease.
    private var recovery: RecoveryLease? = null
    private var lastCleaned: CleanedSession? = null
    private var nextSession = 0L
    private data class CleanedSession(val host: VpnHost, val request: Long,
                                      val routesLimited: Boolean, val details: VpnDetails,
                                      val cleanupFailed: Boolean)
    private data class Completion(val host: VpnHost, val request: Long, val next: VpnState, val failed: Boolean)
    private data class EditStart(val host: VpnHost, val request: Long, val onBound: ((Long) -> Unit)?)
    private class QueuedSystemStart(val host: VpnHost, val onBound: ((Long) -> Unit)?, val stopVersion: Long,
                                    val generation: UUID?)
    private class DeferredStart(val host: VpnHost, val request: Long, val onBound: ((Long) -> Unit)?) {
        var running: Boolean? = null
        var completion: Completion? = null
    }
    private class RecoveryLease(val host: VpnHost, val request: Long, val cancelled: AtomicBoolean) {
        var watcher: StartableNetworkWatcher? = null
        var waiting: Session? = null
        var addresses = ""
        var underlying: Array<Network>? = null
        var attemptRevision = -1L
        var consumedRevision = -1L
        var retries = 0
        var nativeRestarts = 0
        var restoreNetwork = false
    }
    private class Session(val host: VpnHost, val request: Long, val id: Long,
                          val cancelled: AtomicBoolean, val lease: RecoveryLease) {
        var watcher: StartableNetworkWatcher? = null
        // A descriptor detached from Builder but not yet transferred to Go.
        var pendingTun: ParcelFileDescriptor? = null
        var tunResource: java.io.Closeable? = null
        var sinkDirty = false
        var nativeStopNeeded = false
        var nativeStarted = false
        var routesLimited = false
        var addresses = ""
        var allowedEndpoints = emptySet<String>()
        var details = VpnDetails()
    }

    fun observe(observer: (VpnState) -> Unit) {
        assertMain()
        if (state.phase == VpnState.Phase.STOPPED && requestedHost == null && !pendingService) {
            when (currentDesired().desired) {
                DesiredConnectionJournal.Desired.UNKNOWN -> {
                    journalUncertain = true
                    state = VpnState(VpnState.Phase.ERROR, "vpn_cleanup")
                }
                // An upgrade or process exit can leave ACTIVE before a sticky restart.
                // No service start has failed here. Leave any pending reconciliation in charge.
                DesiredConnectionJournal.Desired.ACTIVE -> if (endingDeadSession == null)
                    state = VpnState(VpnState.Phase.ERROR, "vpn_interrupted")
                else -> Unit
            }
        }
        observers += observer; observer(state)
    }
    fun removeObserver(observer: (VpnState) -> Unit) { assertMain(); observers -= observer }

    /**
     * Called when the app UI starts (bug 6). A force-stop kills the process
     * without onRevoke or onDestroy, cancels the sticky restart, and Android
     * does not run always-on again, so the ACTIVE record would outlive the
     * tunnel. When this process has not connected, stopped, edited or started
     * a Service session, an ACTIVE record belongs to a process that is gone.
     * Only if endedByUser says that process was force-stopped (see
     * PreviousProcessExit: API 30+ exit history, REASON_USER_REQUESTED) is the
     * end of that generation recorded (REVOKED) and "not connected" shown.
     * After any other or unknown exit the journal is left untouched: a
     * low-memory kill or crash keeps the sticky restart pending, and Android
     * runs it right after starting this Activity, so it must still find ACTIVE.
     * Reconnecting stays the user's choice, except that reconnectAllowed (see
     * DeadSessionReconnect: this app is the always-on VPN in lockdown and
     * consent is granted) starts one connect() with a new generation after the
     * end is recorded, if nothing else happened meanwhile; a failure of that
     * attempt is handled like any connect, never retried here. Not called from Application:
     * a process started for a sticky restart must still find ACTIVE. A
     * SERVICE_INTERFACE start accepted later is written after this end and
     * still connects; one accepted earlier makes this a no-op.
     */
    @JvmOverloads
    fun reconcileEndedSession(endedByUser: () -> Boolean, reconnectAllowed: () -> Boolean = { false }) {
        assertMain()
        if (endingDeadSession != null || !idleSinceProcessStart()) return
        val record = currentDesired()
        if (journalUncertain || record.desired != DesiredConnectionJournal.Desired.ACTIVE) return
        val expected = record.generation ?: return
        val forceStopped = try { endedByUser() } catch (_: Exception) { false } catch (_: LinkageError) { false }
        if (!forceStopped) return
        val reconnect = try { reconnectAllowed() } catch (_: Exception) { false } catch (_: LinkageError) { false }
        val version = stopJournalVersion
        endingDeadSession = expected
        try {
            journalExecutor.execute {
                val result = try { desiredJournal.endDeadSession(expected) }
                    catch (_: Exception) { DesiredConnectionJournal.Result.Uncertain }
                    catch (_: LinkageError) { DesiredConnectionJournal.Result.Uncertain }
                main.post {
                    endingDeadSession = null
                    when (result) {
                        // Any write queued after this one posts its own record later.
                        is DesiredConnectionJournal.Result.Applied -> {
                            desiredRecord = result.record
                            if (version == stopJournalVersion && idleSinceProcessStart()) {
                                // A start or stop accepted meanwhile owns the session instead.
                                if (reconnect) connect() else emit(VpnState(VpnState.Phase.ERROR, "vpn_ended"))
                            }
                        }
                        DesiredConnectionJournal.Result.Uncertain -> {
                            journalUncertain = true
                            desiredRecord = DesiredConnectionJournal.UNKNOWN
                            if (requestedHost == null && !pendingService) emit(VpnState(VpnState.Phase.ERROR, "vpn_cleanup"))
                        }
                        DesiredConnectionJournal.Result.Stale -> Unit
                    }
                }
            }
        } catch (_: Exception) {
            // Nothing was written; the record keeps its earlier meaning.
            endingDeadSession = null
        }
    }

    private fun idleSinceProcessStart(): Boolean =
        !sessionActivityInProcess && requestedHost == null && !pendingService && systemStartHost == null &&
            queuedSystemStart == null && editStart == null && !editingProfile && !deletionPending &&
            !stopJournalPending && !idleCleanup && !cleanupUncertain

    /** Called only after the Activity obtains the system's VPN consent. */
    fun connect() {
        assertMain()
        if (accessDenied) return
        sessionActivityInProcess = true
        if (currentDesired().desired == DesiredConnectionJournal.Desired.UNKNOWN) journalUncertain = true
        if (editingProfile || deletionPending || cleanupUncertain || journalUncertain || stopJournalPending ||
            finalizingStop || idleCleanup || pendingService || requestedHost != null ||
            state.phase !in setOf(VpnState.Phase.STOPPED, VpnState.Phase.ERROR)) return
        pendingService = true
        cancelPending = false
        foregroundRequested = false
        // A pending service launch is already a new attempt, even when it is
        // cancelled or fails permission checks before start(host) runs.
        requestNumber++
        userActionInProcess = true
        val command = AppStartCommand(commandProcess, requestNumber)
        pendingCommand = command
        issuedCommand = command
        userStopRequested = false
        try {
            journalExecutor.execute {
                val result = try { desiredJournal.explicitConnect() }
                    catch (_: Exception) { DesiredConnectionJournal.Result.Uncertain }
                    catch (_: LinkageError) { DesiredConnectionJournal.Result.Uncertain }
                main.post {
                    if (result is DesiredConnectionJournal.Result.Applied) desiredRecord = result.record
                    else journalUncertain = true
                    if (pendingCommand != command || !pendingService || userStopRequested || cancelPending) return@post
                    if (result !is DesiredConnectionJournal.Result.Applied) {
                        pendingService = false; pendingCommand = null
                        emit(VpnState(VpnState.Phase.ERROR, "vpn_cleanup"))
                        return@post
                    }
                    launchForeground(command)
                }
            }
        } catch (_: Exception) {
            pendingService = false; pendingCommand = null; journalUncertain = true
            emit(VpnState(VpnState.Phase.ERROR, "vpn_cleanup"))
            return
        }
        emit(VpnState(VpnState.Phase.STARTING, details = VpnDetails()))
    }

    private fun launchForeground(command: AppStartCommand) {
        if (!pendingService || pendingCommand != command || userStopRequested || cancelPending) return
        foregroundRequested = true
        try {
            context.startForegroundService(Intent(context, LwVpnService::class.java)
                .setAction(LwVpnService.ACTION_CONNECT)
                .putExtra(LwVpnService.EXTRA_PROCESS, command.process)
                .putExtra(LwVpnService.EXTRA_SEQUENCE, command.sequence))
        } catch (_: Exception) {
            val cancelled = cancelPending && userStopRequested
            pendingService = false
            pendingCommand = null
            foregroundRequested = false
            cancelPending = false
            if (cancelled) {
                afterStopRecord {
                    val notify = prepareWaiters(!cleanupUncertain)
                    emit(VpnState(VpnState.Phase.STOPPED)); notify()
                }
            } else {
                beginStopRecord(false)
                afterStopRecord {
                    val notify = prepareWaiters(!cleanupUncertain)
                    emit(VpnState(VpnState.Phase.ERROR, if (journalUncertain) "vpn_cleanup" else "vpn_foreground"))
                    notify()
                }
            }
        }
    }

    private fun currentDesired(): DesiredConnectionJournal.Record {
        val cached = desiredRecord
        if (cached != null) return cached
        val value = try { desiredJournal.read() }
            catch (_: Exception) { DesiredConnectionJournal.UNKNOWN }
            catch (_: LinkageError) { DesiredConnectionJournal.UNKNOWN }
        return value.also { desiredRecord = it }
    }

    /** Own both the in-process start barrier and the durable one. A busy or
     * uncertain VPN must never consume a save-only invite. No system consent,
     * foreground service or connection is requested here. */
    override fun prepareSaveOnly(onReady: (Boolean) -> Unit) {
        assertMain()
        if (systemStartHost != null || destroyedSystemStart != null || queuedSystemStart != null ||
            endingDeadSession != null || editStart != null || finalizingStop || filterSaving ||
            currentDesired().desired == DesiredConnectionJournal.Desired.ACTIVE || !beginProfileEdit()) {
            onReady(false)
            return
        }
        saveOnlyPending = true
        userActionInProcess = true
        fun finish(result: DesiredConnectionJournal.Result) {
            when (result) {
                is DesiredConnectionJournal.Result.Applied -> desiredRecord = result.record
                DesiredConnectionJournal.Result.Uncertain -> {
                    desiredRecord = DesiredConnectionJournal.UNKNOWN
                    journalUncertain = true
                }
                DesiredConnectionJournal.Result.Stale -> Unit
            }
            saveOnlyPending = false
            endProfileEdit()
            onReady(result is DesiredConnectionJournal.Result.Applied &&
                result.record.desired == DesiredConnectionJournal.Desired.SAVED_ONLY)
        }
        try {
            journalExecutor.execute {
                val result = try { desiredJournal.saveOnly() }
                    catch (_: Exception) { DesiredConnectionJournal.Result.Uncertain }
                    catch (_: LinkageError) { DesiredConnectionJournal.Result.Uncertain }
                main.post { finish(result) }
            }
        } catch (_: Exception) {
            finish(DesiredConnectionJournal.Result.Uncertain)
        }
    }

    private fun automaticStartBlocked(): Boolean =
        accessDenied || saveOnlyPending || currentDesired().desired == DesiredConnectionJournal.Desired.SAVED_ONLY

    /** STOP/REVOKED writes are serialized away from the UI; the memory fence is immediate. */
    private fun beginStopRecord(revoked: Boolean) {
        userStopRequested = true
        startCancellation?.set(true)
        stopJournalPending = true
        val version = ++stopJournalVersion
        try {
            journalExecutor.execute {
                val result = try {
                    if (revoked) desiredJournal.revokeCurrent() else desiredJournal.explicitStop()
                } catch (_: Exception) { DesiredConnectionJournal.Result.Uncertain }
                catch (_: LinkageError) { DesiredConnectionJournal.Result.Uncertain }
                main.post {
                    if (version != stopJournalVersion) return@post
                    stopJournalPending = false
                    journalUncertain = result !is DesiredConnectionJournal.Result.Applied
                    desiredRecord = (result as? DesiredConnectionJournal.Result.Applied)?.record
                        ?: DesiredConnectionJournal.UNKNOWN
                    val callbacks = afterJournal.toList(); afterJournal.clear()
                    callbacks.forEach { it() }
                }
            }
        } catch (_: Exception) {
            stopJournalPending = false; journalUncertain = true; desiredRecord = DesiredConnectionJournal.UNKNOWN
            val callbacks = afterJournal.toList(); afterJournal.clear(); callbacks.forEach { it() }
        }
    }

    private fun afterStopRecord(block: () -> Unit) {
        if (stopJournalPending) { afterJournal += { afterStopRecord(block) }; return }
        finalizingStop = true
        try { block() } finally { finalizingStop = false }
    }

    override fun beginProfileEdit(): Boolean {
        assertMain()
        if (editingProfile || deletionPending || cleanupUncertain || journalUncertain || stopJournalPending ||
            idleCleanup || pendingService || requestedHost != null || stoppingHost != null ||
            state.phase !in setOf(VpnState.Phase.STOPPED, VpnState.Phase.ERROR)) return false
        deleteReservation = false
        editingProfile = true
        sessionActivityInProcess = true
        return true
    }

    override fun endProfileEdit() {
        assertMain()
        editingProfile = false
        deleteReservation = false
        val retained = editStart ?: return
        if (userStopRequested || deletionPending || idleCleanup || cleanupUncertain ||
            requestNumber != retained.request || requestedHost != null || pendingService) {
            editStart = null
            retained.host.finish()
            return
        }
        val allowed = try { retained.host.isRecoveryAllowed() } catch (_: Exception) { false }
        if (!allowed) {
            if (retained.host.hasRecordedRevocation(retained.request) &&
                revokeRetainedIfOwned(retained.host, retained.request)) return
            editStart = null
            retained.host.finish()
            return
        }
        editStart = null
        // Preserve the pre-bound lease: binding a new one here could erase a
        // Binder revoke that arrived while storage work held the reservation.
        startReady(retained.host, retained.onBound, false, retained.request)
        if (requestedHost === retained.host && requestNumber == retained.request) {
            retained.host.notifyState(state)
        }
    }

    override fun beginFilterSave(): Boolean {
        assertMain()
        if (filterSaving || editingProfile || deletionPending || cleanupUncertain || journalUncertain ||
            stopJournalPending) return false
        filterSaving = true
        return true
    }

    override fun endFilterSave() {
        assertMain()
        filterSaving = false
    }

    override fun applySavedFilter(onApplied: (Boolean) -> Unit) {
        assertMain()
        val host = requestedHost as? FilterPolicyHost ?: run { onApplied(true); return }
        val request = requestNumber
        worker.execute {
            // A save can finish after openTun read the old rules but before it publishes the
            // descriptor. Reconcile on the same worker after that attempt has finished.
            val current = session
            var applied = true
            if (current != null && current.host === host && current.request == request && !current.cancelled.get()) {
                try {
                    if (!host.applySavedFilter()) {
                        reopenTun(current)
                        applied = current.cancelled.get() || session?.nativeStarted == true
                    }
                } catch (_: Exception) { terminate(current, "vpn_filter"); applied = false }
                catch (_: LinkageError) { terminate(current, "vpn_filter"); applied = false }
            }
            main.post { onApplied(applied) }
        }
    }

    override fun disconnectForDeletion(onReady: (Boolean) -> Unit) {
        assertMain()
        if (systemAlwaysOnConfirmed()) { onReady(false); return }
        if (editingProfile || deletionPending) { onReady(false); return }
        deletionPending = true
        afterStop += onReady
        if (!disconnectIfAllowed()) {
            afterStop.remove(onReady)
            deletionPending = false
            onReady(false)
        }
    }

    fun disconnect(onStopped: (() -> Unit)? = null) {
        disconnectIfAllowed(onStopped)
    }

    /** Called only for an authoritative refusal of the current device. This
     * must cancel pending starts too, even on a system-managed VPN. */
    fun authorizationDenied() {
        assertMain()
        if (accessDenied) return
        accessDenied = true
        accessRevision++
        disconnectIfAllowed()
    }

    /** A successful recheck releases the fence but never starts a VPN. */
    fun authorizationRestored() {
        assertMain()
        accessRevision++
        accessDenied = false
        if (state.errorCode == "device_unauthorized") emit(VpnState(VpnState.Phase.STOPPED))
    }

    private fun disconnectIfAllowed(onStopped: (() -> Unit)? = null): Boolean {
        assertMain()
        if (!accessDenied && systemAlwaysOnConfirmed()) return false
        userActionInProcess = true
        sessionActivityInProcess = true
        beginStopRecord(false)
        editStart?.let { retained -> editStart = null; retained.host.finish() }
        if (onStopped != null) afterStop += { clean -> if (clean) onStopped() }
        val host = requestedHost
        if (host != null) {
            preferUserStop(host)
            stop(host)
            discardDeferredStart(host)
        } else if (pendingService) {
            emit(state.copy(phase = VpnState.Phase.STOPPING, errorCode = null))
            // The service will reject the token once a device is denied.
            // Waiting for start(host) in that case would strand STOPPING.
            if (!foregroundRequested || accessDenied) {
                pendingService = false; pendingCommand = null; cancelPending = false
                foregroundRequested = false
                afterStopRecord {
                    val notify = prepareWaiters(!cleanupUncertain)
                    emit(state.copy(phase = VpnState.Phase.STOPPED, errorCode = null))
                    notify()
                }
            } else cancelPending = true
        } else if (idleCleanup) {
            // The in-flight cleanup owns all current waiters.
            return true
        } else if (cleanupUncertain) {
            idleCleanup = true
            emit(state.copy(phase = VpnState.Phase.STOPPING, errorCode = null))
            worker.execute {
                val failed = retryCleanup()
                main.post {
                    idleCleanup = false
                    cleanupUncertain = failed
                    afterStopRecord {
                        val notify = prepareWaiters(!failed)
                        emit(state.copy(phase = if (failed) VpnState.Phase.ERROR else VpnState.Phase.STOPPED,
                            errorCode = if (failed) "vpn_cleanup" else null))
                        notify()
                    }
                }
            }
        } else {
            emit(state.copy(phase = VpnState.Phase.STOPPING, errorCode = null))
            afterStopRecord {
                val notify = prepareWaiters(true)
                emit(state.copy(phase = VpnState.Phase.STOPPED, errorCode = null))
                notify()
            }
        }
        return true
    }

    /**
     * Called by the Service on main before acting on a start delivery. A token
     * identifies only our current-process request; no Android API proves that
     * an unmarked delivery originated in the system. Old-process requests and
     * legacy unmarked app commands remain compatible before a user action.
     */
    @JvmOverloads
    fun acceptsStartCommand(command: AppStartCommand?, appAction: Boolean, systemAlwaysOn: Boolean = false): Boolean {
        assertMain()
        if (automaticStartBlocked()) return false
        if (systemAlwaysOn) {
            // SERVICE_INTERFACE: the user chose always-on in system settings.
            // It overrides an earlier STOPPED/REVOKED (and a STOP write still
            // in flight, which startSystemAlwaysOn orders before its own
            // ACTIVE write). It never overrides UNKNOWN, a pending app command,
            // a deletion or uncertain cleanup.
            if (command != null || appAction) return false
            if (currentDesired().desired == DesiredConnectionJournal.Desired.UNKNOWN) journalUncertain = true
            return !(journalUncertain || pendingService || deletionPending || deleteReservation ||
                idleCleanup || cleanupUncertain)
        }
        if (command != null && command.process == commandProcess) {
            return pendingService && foregroundRequested && command == pendingCommand
        }
        // Android redelivers a pending ACTION_CONNECT to a new process when the
        // issuing process died before onStartCommand. Like a sticky restart it
        // is honoured only while ACTIVE is recorded and nothing in this process
        // (a user connect, stop, deletion or edit-delete) has superseded it.
        if (appAction && userActionInProcess) return false
        // While the app is recording that a dead process's session ended, a
        // sticky restart of that session is refused like one after a revoke.
        if (pendingService || stopJournalPending || journalUncertain || userStopRequested ||
            endingDeadSession != null) return false
        return currentDesired().desired == DesiredConnectionJournal.Desired.ACTIVE
    }

    /**
     * True when the desired-connection record is unreadable or a write to it
     * failed. A SERVICE_INTERFACE start rejected for this reason needs the
     * user to open the app; nothing else can restore the connection.
     */
    fun desiredStateUncertain(): Boolean { assertMain(); return journalUncertain }

    /** A rejected delivery must not finish the host awaiting a newer command. */
    fun awaitingAppStart(): Boolean { assertMain(); return pendingService }

    /** Only an ordinary settings edit may temporarily retain a compatible start. */
    fun canRetainEditStart(): Boolean {
        assertMain()
        return editingProfile && !deleteReservation && !deletionPending && !userStopRequested &&
            !cleanupUncertain && !idleCleanup && !pendingService && requestedHost == null
    }

    /** Foreground promotion failed for a compatible delivery accepted during an edit. */
    fun failRetainedEditForeground(host: VpnHost): Boolean {
        assertMain()
        if (!canRetainEditStart()) return false
        val retained = editStart
        // A failure from another host must not consume an existing delivery.
        if (retained != null && retained.host !== host) return false
        // The fence read is the decision point: a revoke already recorded for
        // this lease wins. A later overlapping revoke may instead leave the
        // foreground failure as the result of this failed delivery.
        if (retained != null && host.hasRecordedRevocation(retained.request) &&
            revokeRetainedIfOwned(host, retained.request)) return true
        editStart = null
        emit(VpnState(VpnState.Phase.ERROR, "vpn_foreground"))
        // Service's caller finishes this delivery with stopSelfResult, which
        // protects a newer platform delivery already registered by Android.
        return true
    }

    fun hasServiceHost(): Boolean { assertMain(); return requestedHost != null || editStart != null }

    fun isCurrentProcessCommand(command: AppStartCommand): Boolean {
        assertMain()
        return command.process == commandProcess
    }

    /** Preserve the active request's restart policy when ignoring a delivery. */
    fun keepStickyAfterRejectedStart(): Boolean {
        assertMain()
        return !cancelPending && !deletionPending && stoppingHost == null &&
            (pendingService || requestedHost != null || editStart != null)
    }

    /** A notification belongs to its Service host, not any replacement. */
    fun disconnectHost(host: VpnHost): Boolean {
        assertMain()
        if (requestedHost !== host) return false
        if (systemAlwaysOnConfirmed()) return false
        beginStopRecord(false)
        preferUserStop(host)
        stop(host)
        discardDeferredStart(host)
        return true
    }

    /** Old notification actions cannot disconnect a replacement on the same host. */
    fun ownsHostLease(host: VpnHost, lease: Long): Boolean {
        assertMain()
        return requestedHost === host && requestNumber == lease && stoppingHost == null
    }

    fun disconnectHostIfOwned(host: VpnHost, lease: Long): Boolean {
        assertMain()
        if (!ownsHostLease(host, lease) || systemAlwaysOnConfirmed()) return false
        return disconnectHost(host)
    }

    /**
     * Only true is authoritative; false includes unavailable or not-yet-established.
     * Every answer also reaches the host, so its notification never keeps a
     * Disconnect action that this rule would refuse (always-on can change
     * during an established session without any start command).
     */
    fun systemAlwaysOnConfirmed(): Boolean {
        assertMain()
        val host = requestedHost as? LwVpnService ?: return false
        return host.systemAlwaysOnConfirmed().also { host.alwaysOnChecked(it) }
    }

    private fun preferUserStop(host: VpnHost) {
        if (stoppingHost === host && revocationStopHost === host && requestNumber == revocationStopRequest) {
            userStoppedDuringRevocation = true
        }
    }

    /** Used only after disconnecting before deleting the local connection. */
    override fun clearSessionDetails() {
        assertMain()
        if (requestedHost == null && !pendingService && state.phase in setOf(VpnState.Phase.STOPPED, VpnState.Phase.ERROR)) {
            authorizationRestored()
            emit(state.copy(details = null))
        }
    }

    /** Main-thread entry from a foreground VpnService, including always-on. */
    @JvmOverloads
    fun start(host: VpnHost, onBound: ((Long) -> Unit)? = null, compatibleDelivery: Boolean = false) {
        assertMain()
        if (automaticStartBlocked()) { host.finish(); return }
        sessionActivityInProcess = true
        // A non-compatible start is the delivery of this process's app command
        // and is bound to the request that issued it. If that request was
        // withdrawn (user stop, deletion, or a failure that consumed its
        // cancellation) before any delivery bound it, a delayed delivery is
        // stale: it must not read a profile saved after the withdrawal.
        if (!compatibleDelivery && !pendingService && requestedHost !== host && editStart?.host !== host) {
            val issued = issuedCommand
            if (issued != null && issued != consumedCommand) { host.finish(); return }
        }
        startAccepted(host, onBound, compatibleDelivery)
    }

    /**
     * Main-thread entry for a SERVICE_INTERFACE start accepted with
     * systemAlwaysOn=true. The always-on choice is persisted as ACTIVE on the
     * journal executor, after any STOP/REVOKE write already queued, and only
     * then does the compatible start run. A user stop or platform revoke that
     * begins after acceptance is queued after this write and wins.
     */
    fun startSystemAlwaysOn(host: VpnHost, onBound: ((Long) -> Unit)? = null) {
        assertMain()
        if (automaticStartBlocked()) { host.finish(); return }
        sessionActivityInProcess = true
        val version = stopJournalVersion
        systemStartHost = host
        val fail = {
            journalUncertain = true
            if (systemStartHost === host) systemStartHost = null
            if (destroyedSystemStart === host) destroyedSystemStart = null
            emit(VpnState(VpnState.Phase.ERROR, "vpn_cleanup"))
            // Lockdown may now hold the phone offline; nothing retries this start.
            host.systemStartAbandoned()
            if (requestedHost !== host && stoppingHost !== host) host.finish()
        }
        try {
            journalExecutor.execute {
                val result = try { desiredJournal.systemAlwaysOnConnect() }
                    catch (_: Exception) { DesiredConnectionJournal.Result.Uncertain }
                    catch (_: LinkageError) { DesiredConnectionJournal.Result.Uncertain }
                main.post {
                    if (result !is DesiredConnectionJournal.Result.Applied) { fail(); return@post }
                    if (systemStartHost !== host) {
                        if (destroyedSystemStart === host) {
                            // Destroyed while the write was queued; a later STOP/REVOKE owns the journal.
                            destroyedSystemStart = null
                            if (version == stopJournalVersion && canAbandonDestroyedStart(host)) {
                                abandonSystemStart(host, result.record.generation)
                            }
                        }
                        // Otherwise superseded by a newer delivery to another host.
                        return@post
                    }
                    systemStartHost = null
                    if (version != stopJournalVersion) {
                        // The later STOP/REVOKE write owns the journal and the session.
                        if (requestedHost !== host && stoppingHost !== host && editStart?.host !== host) host.finish()
                        return@post
                    }
                    desiredRecord = result.record
                    // An app command issued meanwhile is delivered to this
                    // Service and drives the start itself.
                    if (pendingService) return@post
                    val previous = requestedHost
                    if (previous != null && (stoppingHost === previous || state.phase == VpnState.Phase.STOPPING)) {
                        // The old session's cleanup is still running, on another
                        // instance or on this one: Android delivers the next start
                        // to a Service instance that is still alive. Queue it:
                        // dropping it would leave ACTIVE recorded with no tunnel,
                        // and lockdown offline.
                        queuedSystemStart?.let { prior -> if (prior.host !== host) prior.host.finish() }
                        queuedSystemStart = QueuedSystemStart(host, onBound, version, result.record.generation)
                        return@post
                    }
                    if (previous == null && cleanupUncertain) {
                        // The old session's cleanup finished and failed first.
                        abandonSystemStart(host, result.record.generation)
                        return@post
                    }
                    userStopRequested = false
                    startAccepted(host, onBound, true)
                }
            }
        } catch (_: Exception) {
            fail()
        }
    }

    private fun startAccepted(host: VpnHost, onBound: ((Long) -> Unit)?, compatibleDelivery: Boolean) {
        if (compatibleDelivery && (stopJournalPending || journalUncertain || userStopRequested ||
                currentDesired().desired != DesiredConnectionJournal.Desired.ACTIVE)) {
            host.finish(); return
        }
        if (editingProfile) {
            if (!compatibleDelivery || !canRetainEditStart()) { host.finish(); return }
            val previous = editStart
            if (previous != null && previous.host === host) {
                onBound?.invoke(previous.request)
                return
            }
            if (previous != null) { editStart = null; previous.host.finish() }
            val retained = EditStart(host, ++requestNumber, onBound)
            editStart = retained
            onBound?.invoke(retained.request)
            return
        }
        if (idleCleanup || (deletionPending && !pendingService)) { host.finish(); return }
        startReady(host, onBound, compatibleDelivery, null)
    }

    private fun startReady(host: VpnHost, onBound: ((Long) -> Unit)?, compatibleDelivery: Boolean, retainedRequest: Long?) {
        if (compatibleDelivery && !pendingService && requestedHost === host && !userStopRequested && !deletionPending) {
            deferCompatibleStart(host, onBound)
            return
        }
        if (pendingService) consumedCommand = pendingCommand
        pendingService = false
        pendingCommand = null
        foregroundRequested = false
        if (cancelPending || state.phase == VpnState.Phase.STOPPING) {
            cancelPending = false
            if (requestedHost != null && requestedHost !== host) { host.finish(); return }
            if (requestedHost == null) requestedHost = host
            stop(host)
            return
        }
        if (requestedHost === host) { onBound?.invoke(requestNumber); return }
        requestedHost = host
        userStopRequested = false
        val request = retainedRequest ?: ++requestNumber
        revocationStopHost = null
        userStoppedDuringRevocation = false
        onBound?.invoke(request)
        startCancellation?.set(true)
        val cancelled = AtomicBoolean()
        startCancellation = cancelled
        emit(VpnState(VpnState.Phase.STARTING, details = VpnDetails()))
        worker.execute {
            // A reused Service object still represents a fresh request/session.
            lastCleaned = null
            var failedPrevious = false
            session?.let { previous ->
                failedPrevious = cleanup(previous)
                main.post { if (requestedHost !== previous.host) previous.host.finish() }
            }
            recovery?.takeIf { it.waiting != null }?.let { previous ->
                failedPrevious = closeWaiting(previous) || failedPrevious
                main.post { if (requestedHost !== previous.host) previous.host.finish() }
            }
            recovery = null
            // The previous operation can complete on the worker before its
            // failure is visible on main. Never create a replacement until
            // retained cleanup is confirmed, including for system starts.
            if (failedPrevious || retryCleanup()) {
                complete(host, request, VpnState(VpnState.Phase.ERROR, "vpn_cleanup"), true)
                return@execute
            }
            main.post {
                if (requestedHost === host && requestNumber == request) cleanupUncertain = false
            }
            // Even a cancelled replacement must release the preceding host.
            if (cancelled.get()) {
                finishReplaced(host)
                return@execute
            }
            val lease = RecoveryLease(host, request, cancelled)
            recovery = lease
            launchAttempt(lease, false)
        }
    }

    /** Worker-only: each attempt gets a new session and a new detached TUN. */
    private fun launchAttempt(lease: RecoveryLease, reuseWatcher: Boolean) {
            val host = lease.host
            val current = Session(host, lease.request, ++nextSession, lease.cancelled, lease)
            current.addresses = lease.addresses
            if (reuseWatcher) current.watcher = lease.watcher
            session = current
            try {
                val revision = accessRevision
                val profile = store.load() ?: throw VpnFailure("profile")
                if (profile.accessDenied) {
                    // A boot/sticky start can arrive before the application
                    // loads the saved connection. Never open a TUN first.
                    main.post {
                        if (current.cancelled.get() || requestedHost !== host || requestNumber != current.request) return@post
                        if (revision == accessRevision) {
                            authorizationDenied()
                        } else {
                            // A newer recheck won the race. Re-read its durable
                            // decision only for this still-owned start.
                            worker.execute {
                                if (session === current && !current.cancelled.get()) launchAttempt(lease, reuseWatcher)
                            }
                        }
                    }
                    return
                }
                val plan = TunPlan.fromProfile(profile.profileJson)
                current.routesLimited = plan.routesLimited
                // Android opens granted apps via the server. Sharing mode does
                // not change this transport. Keep catalog I/O off VPN recovery.
                val settings = JSONObject(profile.profileJson)
                val forceTLS = DebugPathForce.enabled || settings.optString("path").trim() == "relay-tls"
                val endpoints = settings.getJSONArray("endpoints")
                current.allowedEndpoints = (0 until endpoints.length()).map { endpoints.getString(it) }.toSet()
                // A remote PREPARE can execute even when its reply times out.
                if (backend is RemoteLifecycleBackend) current.nativeStopNeeded = true
                (backend as? DeathAwareBackend)?.setDeathListener {
                    worker.execute { recoverNativeWorkerDeath(current) }
                }
                backend.prepare()
                ensureActive(current)
                current.sinkDirty = true
                current.nativeStopNeeded = true
                backend.setSink { json -> worker.execute { status(current, json) } }
                if (reuseWatcher) {
                    if (current.watcher == null) throw VpnFailure("vpn_network")
                    if (lease.restoreNetwork) {
                        backend.networkChanged(lease.addresses)
                        lease.restoreNetwork = false
                    }
                } else {
                    // Reset only once for a new user request. During recovery a
                    // reset would create an artificial network revision.
                    backend.networkChanged("")
                    current.watcher = host.createNetworkWatcher { snapshot ->
                        worker.execute { network(lease, snapshot) }
                    }
                    lease.watcher = current.watcher
                    current.watcher?.start()
                }
                store.openSecrets().use { material ->
                    ensureActive(current)
                    val tun = try { host.openTun(plan) } finally {
                        // Even a failed handoff can leave a companion filter to drain.
                        current.tunResource = (host as? TunResourceOwner)?.takeTunResource()
                    } ?: throw VpnFailure("vpn_permission")
                    tun.use {
                        ensureActive(current)
                        val detached = it.detachFd()
                        current.pendingTun = ParcelFileDescriptor.adoptFd(detached)
                        // A revoke can arrive on a Binder thread before main
                        // processes it. Keep ownership until this check passes.
                        ensureActive(current)
                        val relaySecret = if (forceTLS) store.openRelaySecret() else null
                        try {
                            ensureActive(current)
                            val fd = current.pendingTun!!.detachFd()
                            current.pendingTun = null
                            // From this call on only the backend/Go closes the fd.
                            backend.start(
                                fd,
                                profile.profileJson,
                                material.privateKey,
                                material.presharedKey,
                                relaySecret,
                                forceTLS
                            )
                        } finally {
                            relaySecret?.fill(0)
                        }
                        current.nativeStarted = true
                        ensureActive(current)
                    }
                }
                publish(current, snapshot(current, VpnState.Phase.WAITING_NETWORK))
            } catch (_: CancelledStart) {
                // The queued stop/fail request publishes the final state.
                cleanup(current)
                if (recovery === lease) recovery = null
                finishReplaced(host)
            } catch (_: NativeWorkerDiedException) {
                recoverNativeWorkerDeath(current)
            } catch (error: Exception) {
                terminate(current, code(error))
            } catch (_: LinkageError) {
                terminate(current, "vpn_core")
            }
    }

    /** Handle only a retained edit delivery; safe to call during its binding. */
    fun revokeRetainedIfOwned(host: VpnHost, lease: Long): Boolean {
        assertMain()
        val retained = editStart
        if (retained != null && retained.host === host && retained.request == lease) {
            editStart = null
            beginStopRecord(true)
            retained.host.finish()
            afterStopRecord { emit(VpnState(VpnState.Phase.ERROR, "vpn_revoked")) }
            return true
        }
        return false
    }

    /** A delivered revoke can affect only the host and request it captured. */
    fun revokeIfOwned(host: VpnHost, lease: Long): Boolean {
        assertMain()
        if (revokeRetainedIfOwned(host, lease)) return true
        if (requestedHost !== host || requestNumber != lease || stoppingHost != null ||
            pendingService || cancelPending || editingProfile) return false
        beginStopRecord(true)
        discardDeferredStart(host)
        // A retained completion may have finished the lease while discarding.
        if (requestedHost !== host || requestNumber != lease || stoppingHost != null ||
            pendingService || cancelPending || editingProfile) return false
        // fail() advances requestNumber before emitting, so a reentrant user
        // disconnect can identify this cleanup and override its final state.
        revocationStopHost = host
        revocationStopRequest = requestNumber + 1
        userStoppedDuringRevocation = false
        fail(host, "vpn_revoked")
        return true
    }

    /** Android supplies no original lease; an unmatched revoke conservatively fences the current session. */
    fun platformRevoked(host: VpnHost, lease: Long?) {
        assertMain()
        if (lease != null && revokeIfOwned(host, lease)) return
        beginStopRecord(true)
        editStart?.let { retained -> editStart = null; retained.host.finish() }
        val current = requestedHost
        if (current != null) {
            fail(current, "vpn_revoked")
        } else if (pendingService && foregroundRequested) {
            fail(host, "vpn_revoked")
        } else {
            pendingService = false; pendingCommand = null; foregroundRequested = false; cancelPending = false
            emit(state.copy(phase = VpnState.Phase.STOPPING, errorCode = null))
            afterStopRecord {
                val notify = prepareWaiters(false)
                emit(VpnState(VpnState.Phase.ERROR, "vpn_revoked"))
                host.finish()
                notify()
            }
        }
    }

    /** Repeated revoke/destroy/notification-stop signals converge on one cleanup. */
    fun stop(host: VpnHost) {
        assertMain()
        // A destroyed instance never starts its pending system start, and the
        // ACTIVE that start recorded must not outlive it. Decided before this
        // host's own session (if any) is marked stopping: destroying a running
        // session keeps ACTIVE, as before.
        val dropsPending = canAbandonDestroyedStart(host)
        if (systemStartHost === host) {
            systemStartHost = null
            if (dropsPending) destroyedSystemStart = host
        }
        val queued = queuedSystemStart?.takeIf { it.host === host }
        if (queued != null) {
            queuedSystemStart = null
            if (dropsPending && queued.stopVersion == stopJournalVersion) {
                abandonSystemStart(host, queued.generation)
            }
        }
        if (requestedHost !== host) return
        if (stoppingHost === host) return
        stoppingHost = host
        startCancellation?.set(true)
        pendingService = false
        pendingCommand = null
        cancelPending = false
        val originRequest = requestNumber
        val request = ++requestNumber
        val explicitStop = userStopRequested
        emit(state.copy(phase = VpnState.Phase.STOPPING, errorCode = null))
        val pendingDetails = state.details
        worker.execute {
            val current = session?.takeIf { it.host === host }
            val waiting = recovery?.takeIf { it.host === host && it.waiting != null }
            val failed = current?.let { c -> cleanup(c).also { if (recovery === c.lease) recovery = null } }
                ?: waiting?.let { closeWaiting(it) } ?: (cleanupDebt != null)
            val phase = if (failed || !explicitStop) VpnState.Phase.ERROR else VpnState.Phase.STOPPED
            complete(host, request, finalSnapshot(current, host, originRequest, phase,
                if (failed) "vpn_cleanup" else if (!explicitStop) "vpn_foreground" else null, pendingDetails), failed)
        }
    }

    /** A service-side permission/foreground failure or system revocation. */
    fun fail(host: VpnHost, code: String) {
        assertMain()
        if (code == "vpn_revoked" && requestedHost === host) {
            userStopRequested = true
            discardDeferredStart(host)
        }
        if (editingProfile || idleCleanup || (deletionPending && !pendingService)) { host.finish(); return }
        if (requestedHost != null && requestedHost !== host) return
        if (stoppingHost === host) return
        // The user may cancel while Android is still delivering the service.
        // If that delivery then fails before start(host), finish the user's
        // pending stop instead of replacing it with a permission/FGS error.
        // This only applies to the two pre-start service failures; active
        // session errors and system revocations retain their error semantics.
        if (pendingService && cancelPending && requestedHost == null &&
            (code == "vpn_permission" || code == "vpn_foreground")) {
            requestedHost = host
            stop(host)
            return
        }
        // A system/always-on launch may fail before a native session exists.
        // Capture ownership before assigning requestedHost to this new host.
        val originRequest = if (requestedHost === host) requestNumber else null
        val pendingDetails = if (originRequest == null) VpnDetails() else state.details
        stoppingHost = host
        startCancellation?.set(true)
        requestedHost = host
        pendingService = false
        pendingCommand = null
        cancelPending = false
        val request = ++requestNumber
        emit(state.copy(phase = VpnState.Phase.STOPPING, errorCode = null, details = pendingDetails))
        worker.execute {
            val current = session?.takeIf { it.host === host }
            val waiting = recovery?.takeIf { it.host === host && it.waiting != null }
            val failed = current?.let { c -> cleanup(c).also { if (recovery === c.lease) recovery = null } }
                ?: waiting?.let { closeWaiting(it) } ?: (cleanupDebt != null)
            complete(host, request, finalSnapshot(current, host, originRequest, VpnState.Phase.ERROR,
                if (failed) "vpn_cleanup" else code, pendingDetails), failed)
        }
    }

    private fun network(lease: RecoveryLease, snapshot: NetworkSnapshot) {
        if (recovery !== lease || lease.cancelled.get()) return
        val current = session?.takeIf { it.lease === lease }
        if (current == null && lease.waiting == null) return
        try {
            // The old TUN is gone during recovery. Calling the service's
            // setUnderlyingNetworks on that closed interface can fail.
            val sameUnderlying = if (lease.underlying == null || snapshot.networks == null) {
                lease.underlying == null && snapshot.networks == null
            } else lease.underlying!!.contentEquals(snapshot.networks)
            if (!sameUnderlying) {
                // A changed explicit network cannot safely be applied to an
                // already-closed TUN. Production's watcher always uses null.
                if (current == null) { finishWaiting(lease, "vpn_network"); return }
                current.host.setUnderlying(snapshot.networks)
                lease.underlying = snapshot.networks?.copyOf()
            }
            // NetWatcher already suppresses duplicate snapshots, including the
            // ready physical network set. A replacement can keep the same IP;
            // deliver that event so a waiting endpoint lookup can retry.
            lease.addresses = snapshot.addresses
            if (current != null) current.addresses = snapshot.addresses
            // The remote backend may PREPARE a fresh epoch while waiting.
            // Retain its cleanup obligation even if NETWORK times out.
            if (current == null && backend is RemoteLifecycleBackend) lease.waiting?.nativeStopNeeded = true
            backend.networkChanged(snapshot.addresses)
            if (current == null) {
                if (snapshot.addresses.isNotEmpty()) {
                    val info = JSONObject(backend.status())
                    val revision = revision(info, "network_revision")
                    if (revision > lease.attemptRevision && revision > lease.consumedRevision &&
                        info.has("no_network") && !info.optBoolean("no_network")) resumeRecovery(lease, revision)
                }
            } else if (snapshot.addresses.isEmpty()) {
                publish(current, snapshot(current, VpnState.Phase.WAITING_NETWORK))
            }
        } catch (_: NativeWorkerDiedException) {
            if (current != null) recoverNativeWorkerDeath(current) else finishWaiting(lease, "vpn_core")
        } catch (_: Exception) {
            if (current != null) terminate(current, "vpn_network") else finishWaiting(lease, "vpn_network")
        } catch (_: LinkageError) {
            if (current != null) terminate(current, "vpn_core") else finishWaiting(lease, "vpn_core")
        }
    }

    private fun status(current: Session, json: String) {
        if (session !== current || current.cancelled.get()) return
        try {
            val value = JSONObject(json)
            val nativeState = value.getString("state")
            if (nativeState == "stopped") return // initial SetEventSink snapshot or our own Stop
            current.details = current.details.merge(value, current.allowedEndpoints)
            if (nativeState == "failed") {
                val error = value.optString("error_code").ifBlank { "start" }
                if (error == "start_network") recoverStartFailure(current) else terminate(current, error)
                return
            }
            val phase = when {
                current.addresses.isEmpty() || value.optBoolean("no_network") || nativeState == "waiting_network" -> VpnState.Phase.WAITING_NETWORK
                nativeState == "starting" -> VpnState.Phase.STARTING
                nativeState == "running" && value.optBoolean("connected") && !value.optBoolean("gave_up") -> VpnState.Phase.CONNECTED
                nativeState == "running" -> VpnState.Phase.CONNECTING
                else -> throw VpnFailure("vpn_core")
            }
            publish(current, snapshot(current, phase))
        } catch (_: NativeWorkerDiedException) { recoverNativeWorkerDeath(current) }
        catch (_: Exception) { terminate(current, "vpn_core") }
        catch (_: LinkageError) { terminate(current, "vpn_core") }
    }

    private fun revision(value: JSONObject, key: String): Long =
        if (value.has(key)) value.optLong(key, -1L) else -1L

    /** Worker-only: the dead process closed its native fd; reopen at most once. */
    private fun recoverNativeWorkerDeath(current: Session) {
        val lease = current.lease
        if (session !== current || recovery !== lease || current.cancelled.get()) return
        if (lease.nativeRestarts >= MAX_NATIVE_RECOVERIES) { terminate(current, "vpn_core"); return }
        lease.nativeRestarts++
        reopenTun(current)
    }

    /** Keep the active request and watcher when replacing this attempt's TUN. Worker only. */
    private fun reopenTun(current: Session) {
        val lease = current.lease
        publish(current, snapshot(current, VpnState.Phase.STARTING))
        val watcher = current.watcher ?: run { terminate(current, "vpn_network"); return }
        current.watcher = null
        val failed = cleanup(current)
        if (failed) {
            try { watcher.close(); lease.watcher = null }
            catch (_: Exception) { current.watcher = watcher }
            catch (_: LinkageError) { current.watcher = watcher }
            if (recovery === lease) recovery = null
            complete(current.host, current.request, snapshot(current, VpnState.Phase.ERROR, "vpn_cleanup"), true)
            return
        }
        lease.waiting = current
        if (lease.cancelled.get()) return
        val allowed = try { current.host.isRecoveryAllowed() } catch (_: Exception) { false }
        if (!allowed) { finishWaiting(lease, "vpn_revoked"); return }
        lease.waiting = null
        lease.restoreNetwork = true
        launchAttempt(lease, true)
    }

    /**
     * A recognized UDP startup failure has already consumed the TUN. Retain
     * the original watcher while Stop drains the failed attempt; a new TUN is
     * allowed only after a later distinct usable network revision.
     */
    private fun recoverStartFailure(current: Session) {
        val lease = current.lease
        if (session !== current || recovery !== lease || current.cancelled.get()) return
        val info = JSONObject(backend.status())
        val attempted = revision(info, "attempt_network_revision")
        val latest = revision(info, "network_revision")
        if (info.getString("state") != "failed" || info.optString("error_code") != "start_network" ||
            attempted < 0 || latest < attempted || !info.has("no_network")) {
            terminate(current, "start_network")
            return
        }
        val watcher = current.watcher ?: run { terminate(current, "vpn_network"); return }
        current.watcher = null // retained by lease; not part of this attempt's cleanup
        val failed = cleanup(current)
        if (failed) {
            // Preserve any watcher whose unregister could not be confirmed as
            // part of the same retained cleanup debt; do not start a new TUN.
            try { watcher.close(); lease.watcher = null }
            catch (_: Exception) { current.watcher = watcher }
            catch (_: LinkageError) { current.watcher = watcher }
            if (recovery === lease) recovery = null
            complete(current.host, current.request, snapshot(current, VpnState.Phase.ERROR, "vpn_cleanup"), true)
            return
        }
        lease.waiting = current
        lease.attemptRevision = attempted
        if (lease.cancelled.get()) return // the queued stop owns this lease
        if (lease.retries >= MAX_NETWORK_RECOVERIES) {
            finishWaiting(lease, "start_network")
        } else if (!info.optBoolean("no_network") && lease.addresses.isNotEmpty() &&
            latest > attempted && latest > lease.consumedRevision) {
            resumeRecovery(lease, latest)
        } else {
            publish(current, snapshot(current, VpnState.Phase.WAITING_NETWORK))
        }
    }

    private fun resumeRecovery(lease: RecoveryLease, currentRevision: Long) {
        if (recovery !== lease || lease.waiting == null || lease.cancelled.get()) return
        if (lease.retries >= MAX_NETWORK_RECOVERIES) { finishWaiting(lease, "start_network"); return }
        if (currentRevision <= lease.attemptRevision || currentRevision <= lease.consumedRevision || lease.addresses.isEmpty()) return
        lease.consumedRevision = currentRevision
        lease.retries++
        lease.waiting = null
        launchAttempt(lease, true)
    }

    /** Worker-only. Close the watcher held by a failed attempt waiting to retry. */
    private fun closeWaiting(lease: RecoveryLease): Boolean {
        val old = lease.waiting ?: return cleanupDebt != null
        lease.waiting = null
        old.watcher = lease.watcher
        lease.watcher = null
        if (recovery === lease) recovery = null
        session = old
        return cleanup(old)
    }

    private fun finishWaiting(lease: RecoveryLease, code: String) {
        val old = lease.waiting ?: return
        val failed = closeWaiting(lease)
        complete(old.host, old.request, snapshot(old, VpnState.Phase.ERROR,
            if (failed) "vpn_cleanup" else code), failed)
    }

    /** Only the worker tears down resources; late callbacks are invalidated first. */
    private fun cleanup(current: Session): Boolean {
        if (session !== current) return cleanupDebt != null
        session = null
        check(cleanupDebt == null)
        cleanupDebt = current
        val failed = retryCleanup()
        if (current.nativeStarted) {
            // Stop drains traffic and its pending coalescing window. Reading now
            // captures the final bytes even when queued events were invalidated.
            // Do not read a previous native session if Start rejected this one.
                try { current.details = current.details.merge(JSONObject(backend.status()), current.allowedEndpoints) }
                catch (_: Exception) { /* Preserve the last valid public snapshot. */ }
                catch (_: LinkageError) { /* Cleanup still succeeded; statistics are best effort. */ }
        }
        // A main-thread stop/revoke can supersede terminate's completion while
        // this worker drains native Stop. That successor must get these final
        // counts, but never a prior session that happened to reuse the same host.
        lastCleaned = CleanedSession(current.host, current.request, current.routesLimited, current.details, failed)
        return failed
    }

    /** Worker only. Clear each debt only after the relevant call returns. */
    private fun retryCleanup(): Boolean {
        val debt = cleanupDebt ?: return false
        debt.tunResource?.let { resource ->
            try { resource.close(); debt.tunResource = null } catch (_: Exception) { } catch (_: LinkageError) { }
        }
        debt.pendingTun?.let { tun ->
            try { tun.close(); debt.pendingTun = null } catch (_: Exception) { } catch (_: LinkageError) { }
        }
        debt.watcher?.let { watcher ->
            try { watcher.close(); debt.watcher = null } catch (_: Exception) { } catch (_: LinkageError) { }
        }
        if (debt.sinkDirty) {
            try { backend.setSink(null); debt.sinkDirty = false } catch (_: Exception) { } catch (_: LinkageError) { }
        }
        if (debt.nativeStopNeeded) {
            try {
                backend.stop()
                debt.nativeStopNeeded = false
                // Worker STOP acknowledges both native stop and sink removal.
                if (backend is RemoteLifecycleBackend) debt.sinkDirty = false
            } catch (_: Exception) { } catch (_: LinkageError) { }
        }
        val failed = debt.pendingTun != null || debt.tunResource != null || debt.watcher != null || debt.sinkDirty || debt.nativeStopNeeded
        if (!failed) cleanupDebt = null
        return failed
    }

    private fun terminate(current: Session, code: String) {
        if (session !== current) return
        val failed = cleanup(current)
        if (recovery === current.lease) recovery = null
        complete(current.host, current.request, snapshot(current, VpnState.Phase.ERROR,
            if (failed) "vpn_cleanup" else code), failed)
    }

    private fun snapshot(current: Session, phase: VpnState.Phase, error: String? = null) =
        VpnState(phase, error, current.routesLimited, current.details)

    private fun finalSnapshot(current: Session?, host: VpnHost, originRequest: Long?,
                              phase: VpnState.Phase, error: String?, pendingDetails: VpnDetails?): VpnState {
        if (current != null) return snapshot(current, phase, error)
        val cleaned = lastCleaned?.takeIf { originRequest != null && it.host === host && it.request == originRequest }
        return if (cleaned != null) VpnState(phase, error, cleaned.routesLimited, cleaned.details)
            else VpnState(phase, error, details = pendingDetails)
    }

    private fun publish(current: Session, next: VpnState) {
        main.post {
            if (requestedHost === current.host && requestNumber == current.request) {
                val statusChanged = !state.sameStatus(next)
                emit(next)
                if (statusChanged) current.host.notifyState(next)
            }
        }
    }

    /** A compatible delivery can race a worker-side termination not yet seen on main. */
    private fun deferCompatibleStart(host: VpnHost, onBound: ((Long) -> Unit)?) {
        val prior = deferredStart
        val delivery = DeferredStart(host, requestNumber, onBound)
        // A newer delivery supersedes only the delivery, not an already posted
        // cleanup result waiting for the worker barrier.
        if (prior?.host === host && prior.request == delivery.request) delivery.completion = prior.completion
        deferredStart = delivery
        worker.execute {
            val current = session
            val waiting = recovery?.takeIf { it.host === host && it.request == delivery.request && it.waiting != null }
            val running = (current != null && current.host === host && !current.cancelled.get()) ||
                (waiting != null && !waiting.cancelled.get())
            main.post {
                if (deferredStart !== delivery) return@post
                if (requestedHost !== host || requestNumber != delivery.request) {
                    deferredStart = null
                    delivery.completion?.let { finishCompletion(it) }
                    return@post
                }
                delivery.running = running
                if (running) {
                    deferredStart = null
                    onBound?.invoke(delivery.request)
                    delivery.completion?.let { finishCompletion(it) }
                } else {
                    delivery.completion?.let { finishCompletion(it) }
                }
            }
        }
    }

    /** onDestroy/revoke and explicit stop must never replay a retained delivery. */
    fun discardDeferredStart(host: VpnHost) {
        assertMain()
        if (editStart?.host === host) editStart = null
        val delivery = deferredStart?.takeIf { it.host === host } ?: return
        deferredStart = null
        delivery.completion?.let { finishCompletion(it) }
    }

    private fun complete(host: VpnHost, request: Long, next: VpnState, cleanupFailed: Boolean = false) {
        val completion = Completion(host, request, next, cleanupFailed)
        main.post { finishCompletion(completion) }
    }

    private fun finishCompletion(completion: Completion) {
        completeSession(completion)
        startQueuedSystemStart()
    }

    /**
     * Runs a system start queued behind a stopping session once that cleanup
     * has finished. Any STOP/REVOKE begun after its acceptance wins, as does a
     * failed cleanup; the journal gates in startAccepted still apply.
     */
    private fun startQueuedSystemStart() {
        val queued = queuedSystemStart ?: return
        if (requestedHost != null && (stoppingHost != null || state.phase == VpnState.Phase.STOPPING)) return
        queuedSystemStart = null
        // An app command issued meanwhile is delivered to this Service and drives the start itself.
        if (pendingService) return
        // Already running there again, e.g. started by an app command.
        if (requestedHost === queued.host) return
        // A later STOP/REVOKE owns the journal; another host owns the session.
        if (queued.stopVersion != stopJournalVersion || requestedHost != null) {
            queued.host.finish(); return
        }
        if (cleanupUncertain) { abandonSystemStart(queued.host, queued.generation); return }
        userStopRequested = false
        startAccepted(queued.host, queued.onBound, true)
    }

    /**
     * A destroyed host's pending system start is withdrawn only while nothing
     * else relies on its ACTIVE: no app command and no other system start
     * pending (a later delivery keeps the same generation), and no session
     * running other than one already stopping.
     */
    private fun canAbandonDestroyedStart(host: VpnHost): Boolean {
        if (pendingService) return false
        if (systemStartHost.let { it != null && it !== host }) return false
        if (queuedSystemStart.let { it != null && it.host !== host }) return false
        val current = requestedHost ?: return true
        return stoppingHost === current || state.phase == VpnState.Phase.STOPPING
    }

    /** A system start that is still waiting for its ACTIVE write or for the old cleanup owns its host. */
    private fun systemStartPending(host: VpnHost): Boolean =
        systemStartHost === host || queuedSystemStart?.host === host

    /**
     * Drops a system start whose ACTIVE write completed but which can no longer
     * run (the old cleanup failed). Its ACTIVE must not outlive the host, so it
     * is replaced by REVOKED unless a later write already superseded it, and the
     * user is notified that only the app can restore the connection.
     */
    private fun abandonSystemStart(host: VpnHost, generation: UUID?) {
        host.systemStartAbandoned()
        host.finish()
        val expected = generation ?: return
        val uncertain = {
            journalUncertain = true
            desiredRecord = DesiredConnectionJournal.UNKNOWN
            if (requestedHost == null) emit(VpnState(VpnState.Phase.ERROR, "vpn_cleanup"))
        }
        try {
            journalExecutor.execute {
                val result = try { desiredJournal.abandonSystemStart(expected) }
                    catch (_: Exception) { DesiredConnectionJournal.Result.Uncertain }
                    catch (_: LinkageError) { DesiredConnectionJournal.Result.Uncertain }
                main.post {
                    when (result) {
                        is DesiredConnectionJournal.Result.Applied -> desiredRecord = result.record
                        DesiredConnectionJournal.Result.Uncertain -> uncertain()
                        DesiredConnectionJournal.Result.Stale -> { }
                    }
                }
            }
        } catch (_: Exception) {
            uncertain()
        }
    }

    private fun completeSession(completion: Completion) {
        val host = completion.host
        val request = completion.request
        val next = completion.next
        val cleanupFailed = completion.failed
        if (userStopRequested && stopJournalPending && requestedHost === host && requestNumber == request) {
            afterStopRecord { finishCompletion(completion) }
            return
        }
        val delivery = deferredStart?.takeIf { it.host === host && it.request == request &&
            requestedHost === host && requestNumber == request }
        if (delivery != null) {
            delivery.completion = completion
            if (delivery.running == null) return
            deferredStart = null
            if (delivery.running == false && !cleanupFailed && !userStopRequested && !editingProfile && !deletionPending) {
                // Cleanup has finished. Keep the existing Service foreground and
                // consume the retained delivery once, under a fresh request.
                cleanupUncertain = false
                requestedHost = null
                stoppingHost = null
                revocationStopHost = null
                userStoppedDuringRevocation = false
                state = next
                // Internal replay of an already accepted compatible delivery.
                startAccepted(host, delivery.onBound, false)
                return
            }
        }
        cleanupUncertain = cleanupFailed
        if (requestedHost === host && requestNumber == request) {
            val stoppedByUser = revocationStopHost === host && revocationStopRequest == request && userStoppedDuringRevocation
            val result = if (!stoppedByUser) next else if (cleanupFailed) next.copy(phase = VpnState.Phase.ERROR, errorCode = "vpn_cleanup")
                else next.copy(phase = VpnState.Phase.STOPPED, errorCode = null)
            if (!cleanupFailed) (backend as? ReleasableBackend)?.releaseAfterStop()
            requestedHost = null
            stoppingHost = null
            revocationStopHost = null
            userStoppedDuringRevocation = false
            val notify = prepareWaiters(!cleanupFailed)
            emit(result)
            // A system start delivered to this same instance runs next.
            if (!systemStartPending(host)) host.finish()
            notify()
        } else if (requestedHost !== host && !systemStartPending(host)) {
            host.finish()
        }
    }

    private fun prepareWaiters(clean: Boolean): () -> Unit {
        val confirmed = clean && !journalUncertain && !stopJournalPending
        val callbacks = afterStop.toList()
        afterStop.clear()
        if (deletionPending) {
            deletionPending = false
            if (confirmed) { deleteReservation = true; editingProfile = true }
        }
        return { callbacks.forEach { it(confirmed) } }
    }

    private fun finishReplaced(host: VpnHost) {
        main.post { if (requestedHost !== host) host.finish() }
    }

    private fun code(error: Exception): String = when (error) {
        is StoreException -> "storage_" + error.code.name.lowercase(Locale.ROOT)
        is NativeWorkerException -> error.code
        is VpnPlanException -> error.code
        is VpnFailure -> error.code
        is SecurityException -> "vpn_permission"
        else -> Lwmobile.errorCode(error.message.orEmpty()).ifEmpty { "vpn_tun" }
    }

    private fun emit(next: VpnState) {
        val terminal = next.phase == VpnState.Phase.STOPPED || next.phase == VpnState.Phase.ERROR
        val safe = when {
            terminal && journalUncertain -> next.copy(phase = VpnState.Phase.ERROR, errorCode = "vpn_cleanup")
            terminal && accessDenied && next.errorCode != "vpn_cleanup" ->
                VpnState(VpnState.Phase.ERROR, "device_unauthorized")
            else -> next
        }
        if (state == safe) return
        state = safe
        observers.toList().forEach { it(safe) }
    }

    private fun assertMain() { check(Looper.myLooper() == Looper.getMainLooper()) }
    private fun ensureActive(current: Session) {
        if (current.cancelled.get()) throw CancelledStart()
        if (!current.host.isRecoveryAllowed()) throw VpnFailure("vpn_revoked")
    }

    private companion object {
        private const val TAG = "VpnController"
        const val MAX_NETWORK_RECOVERIES = 3
        const val MAX_NATIVE_RECOVERIES = 1
    }
    private class CancelledStart : Exception()
    private class VpnFailure(val code: String) : Exception(code)
}
