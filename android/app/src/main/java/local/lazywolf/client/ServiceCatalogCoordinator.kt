package local.lazywolf.client

import android.os.Handler
import android.os.Looper
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.storage.StoreException
import local.lazywolf.client.storage.StoredProfile
import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONObject
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/** A visible catalog owns one bounded request; closing it discards its result and list. */
class ServiceCatalogCoordinator internal constructor(
    private val store: ProfileStore,
    private val storageWorker: ExecutorService,
    private val fetch: (String, ByteArray) -> String = { profile, psk -> Lwmobile.fetchServices(profile, psk) }
) {
    enum class Phase { IDLE, LOADING, READY, ERROR }
    data class Service(val id: String, val name: String, val address: String, val port: Int, val protocol: String) {
        val destination: String get() = "$address:$port"
    }
    data class State(val phase: Phase, val services: List<Service> = emptyList(), val errorCode: String? = null)

    private val main = Handler(Looper.getMainLooper())
    // Network waits must never delay the shared runtime's VPN stop or key deletion.
    private val networkWorker = Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-catalog") }
    private val observers = linkedSetOf<(State) -> Unit>()
    private var state = State(Phase.IDLE)
    private var profile: StoredProfile? = null
    @Volatile private var generation = 0L
    private var inFlight = false
    private var closed = false

    fun observe(observer: (State) -> Unit) {
        assertMain()
        observers += observer
        observer(state)
    }

    fun removeObserver(observer: (State) -> Unit) { assertMain(); observers -= observer }

    fun open(saved: StoredProfile) {
        assertMain()
        if (closed || (profile == saved && state.phase != Phase.IDLE)) return
        generation++
        profile = saved
        if (saved.catalogVersion != 1) {
            emit(State(Phase.ERROR, errorCode = "catalog_unsupported"))
            return
        }
        emit(State(Phase.LOADING))
        launchIfIdle()
    }

    fun retry() {
        assertMain()
        if (closed || state.phase != Phase.ERROR || profile?.catalogVersion != 1) return
        generation++
        emit(State(Phase.LOADING))
        launchIfIdle()
    }

    fun cancel() {
        assertMain()
        generation++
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
                        try {
                            if (request == generation) result = State(Phase.READY, parse(fetch(saved.profileJson, key)))
                        } catch (error: Exception) {
                            result = State(Phase.ERROR, errorCode = code(error))
                        } catch (_: LinkageError) {
                            result = State(Phase.ERROR, errorCode = "catalog_unavailable")
                        } finally {
                            key.fill(0)
                            complete(request, result)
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

    private fun complete(request: Long, result: State?) {
        main.post {
            inFlight = false
            if (closed) return@post
            if (request == generation && profile != null && result != null) emit(result)
            // Reopening during an old native call retains only the latest intent,
            // never a queue of requests or decrypted credentials.
            if (request != generation) launchIfIdle()
        }
    }

    private fun code(error: Exception): String {
        if (error is StoreException) return "catalog_storage"
        return when (val code = Lwmobile.errorCode(error.message.orEmpty())) {
            "catalog_unsupported", "catalog_auth", "catalog_reply", "catalog_throttled", "pin_mismatch" -> code
            "profile", "psk" -> "catalog_storage"
            else -> "catalog_unavailable"
        }
    }

    private fun parse(json: String): List<Service> {
        // Go validates network data and routing. Only these public fields reach UI state.
        require(json.length <= 256 * 1024)
        val root = JSONObject(json)
        require(root.getString("format") == "lazywolf-services/1")
        val rows = root.getJSONArray("services")
        require(rows.length() <= 256)
        return List(rows.length()) { index ->
            val row = rows.getJSONObject(index)
            Service(row.getString("id"), row.getString("name"), row.getString("virtual_ip"),
                row.getInt("port"), row.getString("proto"))
        }
    }

    private fun emit(next: State) {
        state = next
        observers.toList().forEach { it(next) }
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
