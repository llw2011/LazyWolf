package local.lazywolf.client

import java.util.concurrent.Executor

/**
 * A pinned catalog read, independent of the VPN worker and its live feed.
 * A valid snapshot (even with zero apps) permits access. Only an explicit
 * device refusal returns null. Transport and generic auth errors throw.
 * State, lifecycle events and observers are confined to the main thread.
 */
internal class DeviceAccessCoordinator(
    private val main: Executor,
    private val network: Executor,
    private val storage: Executor,
    private val verify: (String) -> String?,
    private val persist: (String, Boolean) -> Boolean,
    private val gate: (Boolean) -> Unit,
    private val snapshotReceiver: () -> (String) -> Unit
) {
    data class State(
        val denied: Boolean = false,
        val checking: Boolean = false,
        val unavailable: Boolean = false
    )

    var state = State()
        private set
    private val observers = linkedSetOf<(State) -> Unit>()
    private var profile: String? = null
    @Volatile private var generation = 0L
    private var suspended = false
    private var confirmAgain = false
    private var confirming = false
    private var freshCatalog = false
    private var onVerified: (() -> Unit)? = null

    fun observe(observer: (State) -> Unit) {
        observers += observer
        observer(state)
    }

    fun removeObserver(observer: (State) -> Unit) { observers -= observer }
    fun cancelConnect() { onVerified = null }

    // Claim metadata can predate the latest denial. Never lift the restriction
    // after a settings edit or a failed deletion. Only a verified response or
    // removing the old profile can clear it.
    fun bind(json: String?, denied: Boolean, editing: Boolean) {
        if (profile == json && suspended == editing) return
        generation++
        suspended = editing
        confirmAgain = false
        cancelConnect()
        val changed = profile != json
        profile = json
        if (changed) publish(State(denied = json != null && (denied || state.denied)))
        else publish(state.copy(checking = false))
    }

    fun catalogReceived() {
        freshCatalog = true
        if (!state.denied && state.unavailable) publish(State())
    }

    @JvmOverloads
    fun check(authSignal: Boolean = false, afterSuccess: (() -> Unit)? = null) {
        val json = profile ?: return
        if (suspended) return
        if (afterSuccess != null && !state.denied) onVerified = afterSuccess
        if (state.checking) {
            // Multiple live feeds can report one refusal. Verify it once
            // after an older foreground request, never once per callback.
            if (authSignal && !confirming && !state.denied) confirmAgain = true
            return
        }
        start(json, authSignal)
    }

    private fun start(json: String, signal: Boolean) {
        val current = generation
        confirming = signal
        freshCatalog = false
        val receive = snapshotReceiver()
        publish(state.copy(checking = true, unavailable = false))
        network.execute {
            if (current != generation) return@execute
            // Empty string is local failure, distinct from an empty JSON list.
            val snapshot = try { verify(json) } catch (_: Exception) { "" } catch (_: LinkageError) { "" }
            main.execute result@{
                if (current != generation) return@result
                when {
                    snapshot == null -> refused()
                    confirmAgain -> {
                        confirmAgain = false
                        start(json, true)
                    }
                    snapshot.isEmpty() -> {
                        cancelConnect()
                        publish(state.copy(checking = false, unavailable = state.denied || !freshCatalog))
                    }
                    state.denied -> save(json, false)
                    else -> {
                        receive(snapshot)
                        val proceed = onVerified
                        cancelConnect()
                        publish(State())
                        if (current == generation) proceed?.invoke()
                    }
                }
            }
        }
    }

    // A pinned HTTP or WebSocket handshake can itself prove the denial.
    // Retire every older positive result before the VPN is stopped.
    fun refused() {
        val json = profile ?: return
        if (suspended) return
        generation++
        cancelConnect()
        confirmAgain = false
        publish(State(denied = true, checking = true))
        save(json, true)
    }

    private fun save(json: String, denied: Boolean) {
        val current = generation
        storage.execute {
            val saved = try { persist(json, denied) } catch (_: Exception) { false }
            main.execute {
                if (current == generation) publish(State(denied = denied || !saved, unavailable = !saved))
            }
        }
    }

    private fun publish(value: State) {
        val previous = state
        if (previous == value) return
        state = value
        if (value.denied != previous.denied && profile != null) gate(value.denied)
        observers.toList().forEach { it(value) }
    }
}
