package local.lazywolf.client

import android.os.Handler
import android.os.Looper
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.storage.StoreException
import local.lazywolf.client.storage.StoredProfile
import local.lazywolf.go.lwmobile.HomeWindow
import local.lazywolf.go.lwmobile.Lwmobile
import local.lazywolf.go.lwmobile.ServiceFeed
import local.lazywolf.go.lwmobile.ServiceListener
import local.lazywolf.go.lwmobile.WindowListener
import org.json.JSONObject
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

internal typealias WindowOpener = (Int, Int, WindowListener, () -> Boolean) -> HomeWindow

/** A visible catalog owns a single initial load and a read-only subscription. */
class ServiceCatalogCoordinator internal constructor(
    private val store: ProfileStore,
    private val storageWorker: ExecutorService,
    private val fetch: ((String, ByteArray) -> String)? = null
) {
    enum class Phase { IDLE, LOADING, READY, ERROR }
    data class Service(
        val id: String, val name: String, val address: String, val port: Int, val protocol: String,
        val browser: Boolean = false, val dashboard: Boolean = false, val description: String = ""
    ) {
        init {
            // A dashboard is window-only, never a TCP or external-browser fallback.
            require(!dashboard || browser)
            require(!browser || protocol == "tcp" && port == 80)
        }
        val destination: String get() = if (browser) "" else "$address:$port"

        fun allowsInput(kind: String): Boolean = browser && when (kind) {
            "scroll" -> true
            "tap", "text", "backspace" -> !dashboard
            else -> false
        }
    }
    data class State(
        val phase: Phase,
        val services: List<Service> = emptyList(),
        val errorCode: String? = null,
        val purpose: String = "",
        val revision: Long = 0
    )

    private val main = Handler(Looper.getMainLooper())
    // Network waits must never delay the shared runtime's VPN stop or key deletion.
    private val networkWorker = Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-catalog") }
    private val observers = linkedSetOf<(State) -> Unit>()
    private var state = State(Phase.IDLE)
    private var profile: StoredProfile? = null
    @Volatile private var generation = 0L
    private var inFlight = false
    private var feed: ServiceFeed? = null
    private var closed = false

    fun observe(observer: (State) -> Unit) {
        assertMain()
        observers += observer
        observer(state)
    }

    fun removeObserver(observer: (State) -> Unit) { assertMain(); observers -= observer }

    internal fun belongsTo(saved: StoredProfile?): Boolean = saved != null && saved == profile

    /** A foreground check must not interrupt a working live subscription.
     * A newer push, another connection or closing the list wins over this GET. */
    internal fun snapshotReceiver(): (String) -> Unit {
        assertMain()
        val request = generation
        val before = state
        return receive@{ json ->
            if (closed || request != generation || state !== before || before.phase != Phase.READY) return@receive
            val updated = try { parse(json) } catch (_: Exception) { return@receive }
            if (updated != state) emit(updated)
        }
    }

    internal fun needsFeed(saved: StoredProfile): Boolean =
        profile != saved || state.phase != Phase.READY || state.errorCode != null

    internal fun resumeFeed(saved: StoredProfile) {
        if (profile != saved || state.phase == Phase.IDLE) open(saved)
        else if (state.phase != Phase.LOADING) reload()
    }

    fun open(saved: StoredProfile) {
        assertMain()
        if (closed || (profile == saved && state.phase != Phase.IDLE)) return
        retire()
        profile = saved
        if (saved.catalogVersion != 1) {
            emit(State(Phase.ERROR, errorCode = "catalog_unsupported"))
            return
        }
        emit(State(Phase.LOADING))
        launchIfIdle()
    }

    /** Keeps one stream open for the connected session. A transient network
     * failure is retried when the caller observes a new connection event. */
    fun ensureOpen(saved: StoredProfile) {
        assertMain()
        if (closed) return
        if (profile != saved || state.phase == Phase.IDLE) {
            open(saved)
            return
        }
        if (state.phase == Phase.ERROR && state.errorCode != "catalog_unsupported" &&
            state.errorCode != "catalog_auth" && state.errorCode != "device_unauthorized" && state.errorCode != "pin_mismatch") {
            retry()
        }
    }

    fun retry() {
        assertMain()
        if (closed || state.phase != Phase.ERROR || profile?.catalogVersion != 1) return
        reload()
    }

    fun refresh() {
        assertMain()
        if (!closed && state.phase == Phase.READY) reload()
    }

    // A reconnect can overtake a load from the old network. Retire its
    // generation even on success. complete() coalesces pending loads.
    internal fun recheckWindow() {
        assertMain()
        if (!closed && profile?.catalogVersion == 1 && BrowserRecovery.canRefresh(state.phase, state.errorCode)) {
            reload()
        }
    }

    /** Capture just the visible grant. The dialog calls the opener once on its
     * own worker; a retired catalog must not open with another saved device. */
    internal fun windowOpener(saved: StoredProfile, service: Service): WindowOpener? {
        assertMain()
        if (!service.browser || profile?.profileJson != saved.profileJson || service !in state.services ||
            state.errorCode != null || closed) return null
        val request = generation
        return { width, height, listener, visible ->
            BrowserRecovery.openIfCurrent(
                { visible() && request == generation },
                { store.openCatalogKey(saved.profileJson) }
            ) { key ->
                Lwmobile.openHomeWindow(saved.profileJson, key, service.id, width, height, listener)
            }
        }
    }

    /** Only a server reply may update the purpose. Closing a dialog retires queued
     * actions and stale callbacks, never resubmits or reverses a sent request. */
    internal fun requestPurpose(
        saved: StoredProfile, target: String, cancelID: String,
        complete: (ConnectionPurpose?, String?) -> Unit
    ): () -> Unit {
        assertMain()
        val retired = AtomicBoolean()
        fun finish(value: ConnectionPurpose?, error: String?) {
            main.post { if (!closed && !retired.get()) complete(value, error) }
        }
        if (saved.catalogVersion != 1) {
            finish(null, "catalog_unsupported")
        } else if (!closed) {
            networkWorker.execute {
                if (retired.get()) return@execute
                try {
                    val key = store.openCatalogKey(saved.profileJson)
                    val json = try {
                        if (retired.get()) return@execute
                        Lwmobile.connectionPurpose(saved.profileJson, key, target, cancelID)
                    } finally { key.fill(0) }
                    finish(ConnectionPurpose.parse(json), null)
                } catch (error: Exception) {
                    finish(null, code(error))
                } catch (_: LinkageError) {
                    finish(null, "catalog_unavailable")
                }
            }
        }
        return { retired.set(true) }
    }

    private fun retire() {
        generation++
        feed?.close()
        feed = null
    }

    private fun reload() {
        retire()
        emit(State(Phase.LOADING))
        launchIfIdle()
    }

    fun cancel() {
        assertMain()
        if (profile == null && state == State(Phase.IDLE)) return
        retire()
        profile = null
        emit(State(Phase.IDLE))
    }

    private fun launchIfIdle() {
        if (inFlight || closed || state.phase != Phase.LOADING) return
        val saved = profile ?: return
        val request = generation
        inFlight = true
        try {
            storageWorker.execute {
                var psk: ByteArray? = null
                try {
                    if (request != generation) { complete(request, null); return@execute }
                    psk = store.openCatalogKey(saved.profileJson)
                    if (request != generation) { complete(request, null); return@execute }
                    val key = checkNotNull(psk)
                    networkWorker.execute {
                        var result: State? = null
                        var next: ServiceFeed? = null
                        try {
                            if (request == generation) {
                                val json = fetch?.invoke(saved.profileJson, key) ?: run {
                                    val opened = Lwmobile.openServiceFeed(saved.profileJson, key)
                                    next = opened
                                    opened.initial()
                                }
                                result = parse(json)
                            }
                        } catch (error: Exception) {
                            result = State(Phase.ERROR, errorCode = code(error))
                        } catch (_: LinkageError) {
                            result = State(Phase.ERROR, errorCode = "catalog_unavailable")
                        } finally {
                            key.fill(0)
                            complete(request, result, next)
                        }
                    }
                    psk = null // The network task now owns and wipes this copy.
                } catch (error: Exception) {
                    complete(request, State(Phase.ERROR, errorCode = code(error)))
                } finally { psk?.fill(0) }
            }
        } catch (_: Exception) {
            complete(request, State(Phase.ERROR, errorCode = "catalog_unavailable"))
        }
    }

    private fun complete(request: Long, result: State?, next: ServiceFeed? = null) {
        main.post {
            inFlight = false
            if (!closed && request == generation && profile != null && result != null) {
                if (result.phase == Phase.READY && next != null) {
                    feed = next
                    next.start(object : ServiceListener {
                        override fun onCatalog(snapshot: String, code: String) {
                            if (request != generation) return
                            val update = try {
                                if (code.isEmpty()) parse(snapshot)
                                else State(Phase.ERROR, errorCode = code)
                            } catch (_: Exception) {
                                State(Phase.ERROR, errorCode = "catalog_reply")
                            }
                            main.post {
                                if (request == generation && feed === next) {
                                    val value = if (code == "offline" && state.phase == Phase.READY)
                                        state.copy(errorCode = "offline") else update
                                    if (state != value) emit(value)
                                }
                            }
                        }
                    })
                } else next?.close()
                emit(result)
            } else next?.close()
            // Reopening during an old native call retains only the latest intent,
            // never a queue of requests or decrypted credentials.
            if (request != generation) launchIfIdle()
        }
    }

    private fun code(error: Exception): String {
        if (error is StoreException) return "catalog_storage"
        return when (val code = Lwmobile.errorCode(error.message.orEmpty())) {
            "catalog_unsupported", "catalog_auth", "device_unauthorized", "catalog_reply", "catalog_throttled", "pin_mismatch" -> code
            "profile", "psk" -> "catalog_storage"
            else -> "catalog_unavailable"
        }
    }

    private fun parse(json: String): State {
        // Go validates network data and routing. Only these public fields reach UI state.
        require(json.length <= 256 * 1024)
        val root = JSONObject(json)
        require(root.getString("format") == "lazywolf-services/1")
        val rows = root.getJSONArray("services")
        require(rows.length() <= 256)
        val services = List(rows.length()) { index ->
            val row = rows.getJSONObject(index)
            val browser = if (row.has("browser")) row.get("browser") as Boolean else false
            val dashboard = if (row.has("dashboard")) row.get("dashboard") as Boolean else false
            val description = if (row.has("description") && !row.isNull("description")) row.getString("description") else ""
            Service(row.getString("id"), row.getString("name"), row.getString("virtual_ip"),
                row.getInt("port"), row.getString("proto"), browser, dashboard, description)
        }
        return State(Phase.READY, services, purpose = root.optString("purpose"), revision = root.optLong("revision"))
    }

    private fun emit(next: State) {
        state = next
        observers.toList().forEach { if (state === next) it(next) }
    }

    private fun assertMain() { check(Looper.myLooper() == Looper.getMainLooper()) }

    internal fun close() {
        assertMain()
        cancel()
        closed = true
        observers.clear()
        networkWorker.shutdown() // An already running call still wipes its key in finally.
    }
}
