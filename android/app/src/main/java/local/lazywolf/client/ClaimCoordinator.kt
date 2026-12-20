package local.lazywolf.client

import android.os.Handler
import android.os.Looper
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.storage.StoreException
import local.lazywolf.client.storage.StoredProfile
import local.lazywolf.client.storage.ConnectionSettings
import local.lazywolf.client.storage.ProfileEditGate
import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONObject
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.ExecutorService

/** A successful callback reserves profile editing until endProfileEdit(). */
interface ProfileDeleteGate {
    fun disconnectForDeletion(onReady: (Boolean) -> Unit)
    fun endProfileEdit()
    fun clearSessionDetails()
}

/** Persist the user's no-start choice before consuming a one-time invite. */
fun interface SaveOnlyGate {
    fun prepareSaveOnly(onReady: (Boolean) -> Unit)
}

/** A single connection and a single in-flight claim. UI state never carries credentials. */
class ClaimCoordinator(private val store: ProfileStore, executor: ExecutorService? = null) {
    enum class Phase { LOADING, EMPTY, READY, CLAIMING, SAVED, ERROR }
    enum class Recovery { NONE, REENTER, RETRY_LOAD, RETRY_SAVE, CONFIRM_INTERRUPTED }
    data class State(
        val phase: Phase,
        val host: String? = null,
        val saved: StoredProfile? = null,
        val errorCode: String? = null,
        val recovery: Recovery = Recovery.NONE,
        val canDeleteLocal: Boolean = false,
        val updatingSettings: Boolean = false,
        val settingsError: String? = null,
        val deletingConnection: Boolean = false,
        val deleteBlocked: Boolean = false,
        val connectOnClaim: Boolean = false
    )

    private class Pending(
        val profile: String,
        val privateKey: ByteArray,
        val psk: ByteArray,
        val relaySecret: ByteArray,
        val connectOnClaim: Boolean
    ) {
        fun clear() {
            privateKey.fill(0)
            psk.fill(0)
            relaySecret.fill(0)
        }
    }

    private val main = Handler(Looper.getMainLooper())
    private val ownsWorker = executor == null
    private val worker = executor ?: Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-claim") }
    private val observers = linkedSetOf<(State) -> Unit>()
    private var state = State(Phase.LOADING)
    private var claimInput: String? = null
    private var pending: Pending? = null
    private var busy = false
    private var closed = false

    init { main.post { if (!closed) reload() } }

    fun observe(observer: (State) -> Unit) {
        assertMain()
        observers += observer
        observer(state)
    }

    fun removeObserver(observer: (State) -> Unit) { assertMain(); observers -= observer }

    fun preview(code: String) {
        assertMain()
        if (closed || busy || state.phase == Phase.SAVED || state.canDeleteLocal || pending != null ||
            state.recovery == Recovery.CONFIRM_INTERRUPTED) return
        claimInput = null
        val input = code.trim()
        if (input.isEmpty()) { emit(State(Phase.EMPTY)); return }
        try {
            require(input.length <= 512)
            val info = JSONObject(Lwmobile.resolveClaimInput(input, ""))
            claimInput = input
            emit(State(Phase.READY, host = info.getString("host")))
        } catch (_: Exception) {
            emit(State(Phase.ERROR, errorCode = "claim_input", recovery = Recovery.REENTER))
        }
    }

    fun clearPreview() {
        assertMain()
        claimInput = null
        if (!busy && pending == null && !state.canDeleteLocal && state.phase != Phase.SAVED &&
            state.recovery != Recovery.CONFIRM_INTERRUPTED) {
            emit(State(Phase.EMPTY))
        }
    }

    fun reload(verifyEmpty: Boolean = false) {
        assertMain()
        if (closed || busy) return
        if (pending != null) {
            emit(state.copy(phase = Phase.ERROR, recovery = Recovery.RETRY_SAVE, canDeleteLocal = true))
            return
        }
        claimInput = null
        busy = true
        emit(State(Phase.LOADING))
        worker.execute {
            try {
                val saved = store.load()
                val interrupted = saved == null && store.hasPendingClaim()
                if (saved != null) {
                    // A verified profile takes precedence. A stale marker is
                    // harmless until local deletion and may be retried later.
                    try { store.clearPendingClaimIfSaved() } catch (_: Exception) { }
                }
                // A retry after a local failure must exercise the same write/key
                // path again; an absent record alone does not prove it is usable.
                if (saved == null && !interrupted && verifyEmpty) store.preflight()
                main.post {
                    busy = false
                    if (!closed) emit(if (interrupted) interruptedState()
                        else if (saved == null) State(Phase.EMPTY)
                        else State(Phase.SAVED, saved = saved, canDeleteLocal = true))
                }
            } catch (error: Exception) {
                finishError(storageCode(error), Recovery.RETRY_LOAD, true)
            }
        }
    }

    fun claim() = claim(null)

    internal fun claim(saveOnly: SaveOnlyGate?) {
        assertMain()
        if (closed || busy || state.phase != Phase.READY || pending != null) return
        val code = claimInput ?: return
        claimInput = null
        val host = state.host
        busy = true
        emit(State(Phase.CLAIMING, host = host))
        if (saveOnly == null) {
            claimOnWorker(code, host, connectOnClaim = true)
            return
        }
        saveOnly.prepareSaveOnly { ready ->
            assertMain()
            if (!closed) {
                if (ready) claimOnWorker(code, host, connectOnClaim = false)
                else finishError("save_only_failed", Recovery.REENTER, false)
            }
        }
    }

    private fun claimOnWorker(code: String, host: String?, connectOnClaim: Boolean) {
        worker.execute {
            // Fail locally before consuming a one-time claim if storage/key access is broken.
            try { store.preflight(); store.beginClaim() } catch (error: Exception) {
                finishError(storageCode(error), Recovery.RETRY_LOAD, true)
                return@execute
            }
            val privateKey = ByteArray(32)
            val psk = ByteArray(32)
            val relaySecret = ByteArray(32)
            val material: Pending
            try {
                SecureRandom().nextBytes(privateKey)
                val profile = Lwmobile.claim(code, "", "home", privateKey, psk, relaySecret)
                // Claim clamps this Java array through JNI. Seal only AFTER it returns.
                material = Pending(profile, privateKey, psk, relaySecret, connectOnClaim)
            } catch (error: Exception) {
                privateKey.fill(0)
                psk.fill(0)
                relaySecret.fill(0)
                val errorCode = Lwmobile.errorCode(error.message.orEmpty()).ifEmpty { "claim" }
                // Only codes whose Go paths prove this attempt could not consume
                // the claim may clear the marker without explicit acknowledgement.
                val unused = errorCode in setOf("claim_unavailable", "claim_old_server", "claim_input", "pin_conflict",
                    "pin_mismatch", "name", "priv", "psk", "claim_gone", "claim_throttled")
                val cleared = if (unused) try { store.clearPendingClaim(); true } catch (_: Exception) { false } else false
                if (cleared) finishError(errorCode, Recovery.REENTER, false)
                else finishInterrupted()
                return@execute
            } catch (_: LinkageError) {
                privateKey.fill(0)
                psk.fill(0)
                relaySecret.fill(0)
                finishInterrupted()
                return@execute
            }
            saveOnWorker(material, host)
        }
    }

    private fun saveOnWorker(material: Pending, host: String?) {
        try {
            // Store consumes its copies, including on failure. Keep originals only while
            // a local save can be retried; never retry the network claim automatically.
            val relayCopy = if (material.relaySecret.any { it != 0.toByte() }) material.relaySecret.copyOf() else null
            val saved = store.save(material.profile, material.privateKey.copyOf(), material.psk.copyOf(), relayCopy)
            material.clear()
            try { store.clearPendingClaimIfSaved() } catch (_: Exception) { }
            main.post {
                pending = null
                busy = false
                if (!closed) emit(State(Phase.SAVED, saved = saved, canDeleteLocal = true,
                    connectOnClaim = material.connectOnClaim))
            }
        } catch (error: Exception) {
            main.post {
                busy = false
                if (closed) material.clear() else {
                    pending = material
                    emit(State(Phase.ERROR, host = host, errorCode = storageCode(error),
                        recovery = Recovery.RETRY_SAVE, canDeleteLocal = true))
                }
            }
        }
    }

    fun retry() {
        assertMain()
        if (closed || busy) return
        when (state.recovery) {
            Recovery.RETRY_SAVE -> {
                val material = pending ?: return
                val host = state.host
                busy = true
                emit(State(Phase.CLAIMING, host = host, recovery = Recovery.RETRY_SAVE))
                worker.execute { saveOnWorker(material, host) }
            }
            Recovery.RETRY_LOAD -> reload(verifyEmpty = true)
            Recovery.REENTER -> clearPreview()
            Recovery.CONFIRM_INTERRUPTED -> acknowledgeInterruptedClaim()
            Recovery.NONE -> Unit
        }
    }

    /** User explicitly confirms the administrator has checked the prior attempt. */
    private fun acknowledgeInterruptedClaim() {
        if (closed || busy || state.recovery != Recovery.CONFIRM_INTERRUPTED) return
        busy = true
        emit(State(Phase.LOADING))
        try {
            worker.execute {
                try {
                    // Do not erase evidence if a record appeared or cannot be read.
                    if (!store.acknowledgePendingClaim()) { main.post { busy = false; if (!closed) reload() }; return@execute }
                    main.post { busy = false; if (!closed) emit(State(Phase.EMPTY)) }
                } catch (_: Exception) {
                    main.post { busy = false; if (!closed) emit(interruptedState()) }
                }
            }
        } catch (_: Exception) {
            busy = false
            emit(interruptedState())
        }
    }

    /** Isolated test-store helper: production deletion uses the VPN reservation below. */
    internal fun deleteSaved() {
        assertMain()
        if (closed || busy || !state.canDeleteLocal) return
        claimInput = null
        busy = true
        emit(State(Phase.LOADING))
        worker.execute {
            try {
                store.delete()
                val interrupted = store.hasPendingClaim()
                main.post {
                    pending?.clear()
                    pending = null
                    busy = false
                    if (!closed) emit(if (interrupted) interruptedState() else State(Phase.EMPTY))
                }
            } catch (error: Exception) {
                finishError(storageCode(error), Recovery.RETRY_LOAD, true)
            }
        }
    }

    /**
     * Own the whole operation at Application scope, including Activity recreation.
     * A successful gate callback transfers its reservation to this coordinator.
     */
    fun deleteSavedAfterDisconnect(gate: ProfileDeleteGate) {
        assertMain()
        if (closed || busy || !state.canDeleteLocal) return
        val before = state
        busy = true
        emit(before.copy(deletingConnection = true, deleteBlocked = false))
        var delivered = false
        try {
            gate.disconnectForDeletion { reserved ->
                assertMain()
                if (delivered) return@disconnectForDeletion
                delivered = true
                if (!reserved) {
                    busy = false
                    if (!closed) emit(before.copy(deletingConnection = false, deleteBlocked = true))
                    return@disconnectForDeletion
                }
                // The gate remains reserved until the worker completes deletion or
                // refuses the task. In either case release it exactly once.
                try {
                    worker.execute {
                        var failure: String? = null
                        var interrupted = false
                        try { store.delete(); interrupted = store.hasPendingClaim() }
                        catch (error: Exception) { failure = storageCode(error) }
                        catch (_: LinkageError) { failure = "storage_io" }
                        main.post {
                            if (failure == null) {
                                // Deletion has already succeeded. A display/statistics
                                // observer must not strand the VPN reservation.
                                try { gate.clearSessionDetails() } catch (_: Exception) { }
                                catch (_: LinkageError) { }
                            }
                            gate.endProfileEdit()
                            busy = false
                            if (failure == null) {
                                pending?.clear()
                                pending = null
                                if (!closed) emit(if (interrupted) interruptedState() else State(Phase.EMPTY))
                            } else if (!closed) {
                                emit(State(Phase.ERROR, errorCode = failure,
                                    recovery = Recovery.RETRY_LOAD, canDeleteLocal = true))
                            }
                        }
                    }
                } catch (_: Exception) {
                    gate.endProfileEdit()
                    busy = false
                    if (!closed) emit(before.copy(deletingConnection = false, deleteBlocked = true))
                }
            }
        } catch (_: Exception) {
            // A gate that throws before resolving did not transfer a reservation.
            // A delivered callback owns and releases its own reservation above.
            if (!delivered) {
                busy = false
                if (!closed) emit(before.copy(deletingConnection = false, deleteBlocked = true))
            }
        }
    }

    fun clearDeleteBlocked() {
        assertMain()
        if (!closed && !busy && state.deleteBlocked) emit(state.copy(deleteBlocked = false))
    }

    fun clearSettingsError() {
        assertMain()
        if (!closed && !busy && state.settingsError != null) emit(state.copy(settingsError = null))
    }

    /** Saves public settings only, on the same queue as claim, storage and VPN. */
    fun updateSettings(expected: StoredProfile, settings: ConnectionSettings, gate: ProfileEditGate) {
        assertMain()
        if (closed || busy || state.phase != Phase.SAVED) return
        if (state.saved != expected) { emit(state.copy(settingsError = "storage_changed")); return }
        if (!gate.beginProfileEdit()) { emit(state.copy(settingsError = "vpn_active")); return }
        val snapshot = settings.copy(endpoints = settings.endpoints.toList())
        busy = true
        emit(state.copy(updatingSettings = true, settingsError = null))
        try {
            worker.execute {
                var updated: StoredProfile? = null
                var failure: String? = null
                try { updated = store.updateSettings(expected.profileJson, snapshot) }
                catch (error: Exception) { failure = storageCode(error) }
                catch (_: LinkageError) { failure = "storage_invalid_settings" }
                main.post {
                    gate.endProfileEdit()
                    busy = false
                    if (!closed) emit(State(Phase.SAVED, saved = updated ?: expected, canDeleteLocal = true,
                        settingsError = failure))
                }
            }
        } catch (_: Exception) {
            gate.endProfileEdit()
            busy = false
            emit(state.copy(updatingSettings = false, settingsError = "storage_io"))
        }
    }

    private fun finishError(code: String, recovery: Recovery, canDelete: Boolean) {
        main.post {
            busy = false
            if (!closed) emit(State(Phase.ERROR, errorCode = code, recovery = recovery, canDeleteLocal = canDelete))
        }
    }

    private fun interruptedState() = State(Phase.ERROR, errorCode = "claim_interrupted",
        recovery = Recovery.CONFIRM_INTERRUPTED)

    private fun finishInterrupted() {
        main.post { busy = false; if (!closed) emit(interruptedState()) }
    }

    private fun storageCode(error: Exception): String = if (error is StoreException) {
        "storage_" + error.code.name.lowercase(java.util.Locale.ROOT)
    } else "storage_io"

    private fun emit(value: State) {
        state = value
        observers.toList().forEach { it(value) }
    }

    private fun assertMain() { check(Looper.myLooper() == Looper.getMainLooper()) }

    /** Test Application owns an isolated store and closes only its idle coordinator. */
    internal fun close() {
        assertMain()
        check(!busy)
        closed = true
        claimInput = null
        pending?.clear()
        pending = null
        observers.clear()
        if (ownsWorker) worker.shutdown()
    }
}
