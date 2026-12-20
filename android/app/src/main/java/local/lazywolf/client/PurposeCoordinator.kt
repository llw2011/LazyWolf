package local.lazywolf.client

import android.os.Handler
import android.os.Looper
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.storage.StoreException
import local.lazywolf.client.storage.StoredProfile
import local.lazywolf.go.lwmobile.Lwmobile
import local.lazywolf.go.lwmobile.PurposeFeed
import local.lazywolf.go.lwmobile.PurposeListener
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Application-owned live purpose subscription for the connected session.
 * The server pushes the latest decision over the authenticated purpose
 * WebSocket, so a pending request leaves the dialog as soon as it is
 * approved, rejected, cancelled or expired. It keeps no PSK and never
 * replays a submission.
 */
internal class PurposeCoordinator(
    private val store: ProfileStore,
    private val storageWorker: ExecutorService
) {
    data class State(
        val saved: StoredProfile? = null,
        val purpose: ConnectionPurpose? = null,
        val errorCode: String? = null
    )

    private val main = Handler(Looper.getMainLooper())
    private val networkWorker = Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-purpose") }
    private val observers = linkedSetOf<(State) -> Unit>()
    private var state = State()
    private var profile: StoredProfile? = null
    @Volatile private var generation = 0L
    private var feed: PurposeFeed? = null
    private var inFlight = false
    private var closed = false

    fun observe(observer: (State) -> Unit) {
        assertMain()
        observers += observer
        observer(state)
    }

    fun removeObserver(observer: (State) -> Unit) { assertMain(); observers -= observer }

    /** Keeps one live purpose stream open while the caller's session is
     * connected. Repeated calls are idempotent. */
    fun ensureOpen(saved: StoredProfile) {
        assertMain()
        if (closed) return
        if (profile == saved) {
            if (feed != null || inFlight) return
            when (state.errorCode) {
                "catalog_unsupported", "catalog_auth", "pin_mismatch" -> return
            }
        }
        open(saved)
    }

    fun open(saved: StoredProfile) {
        assertMain()
        if (closed) return
        retire()
        profile = saved
        if (saved.catalogVersion != 1) {
            emit(State(saved, null, "catalog_unsupported"))
            return
        }
        val request = generation
        inFlight = true
        try {
            storageWorker.execute {
                var psk: ByteArray? = null
                try {
                    if (request != generation) { complete(request, null, null); return@execute }
                    psk = store.openCatalogKey(saved.profileJson)
                    if (request != generation) { complete(request, null, null); return@execute }
                    val key = checkNotNull(psk)
                    networkWorker.execute {
                        var result: State? = null
                        var next: PurposeFeed? = null
                        try {
                            if (request == generation) {
                                val opened = Lwmobile.openPurposeFeed(saved.profileJson, key)
                                next = opened
                                result = State(saved, ConnectionPurpose.parse(opened.initial()), null)
                            }
                        } catch (error: Exception) {
                            result = State(saved, null, code(error))
                        } catch (_: LinkageError) {
                            result = State(saved, null, "catalog_unavailable")
                        } finally {
                            key.fill(0)
                            complete(request, result, next)
                        }
                    }
                    psk = null // The network task now owns and wipes this copy.
                } catch (error: Exception) {
                    complete(request, State(saved, null, code(error)), null)
                } finally { psk?.fill(0) }
            }
        } catch (_: Exception) {
            complete(request, State(saved, null, "catalog_unavailable"), null)
        }
    }

    fun cancel() {
        assertMain()
        val had = profile != null || feed != null || inFlight
        retire()
        profile = null
        if (had || state != State()) emit(State())
    }

    private fun retire() {
        generation++
        feed?.close()
        feed = null
        inFlight = false
    }

    private fun complete(request: Long, result: State?, next: PurposeFeed?) {
        main.post {
            if (!closed && request == generation && profile != null && result != null) {
                inFlight = false
                if (next != null) {
                    feed = next
                    emit(result)
                    next.start(object : PurposeListener {
                        override fun onPurpose(stateJson: String, code: String) {
                            if (request != generation) return
                            val update = try {
                                if (code.isEmpty()) State(result.saved, ConnectionPurpose.parse(stateJson), null)
                                else State(result.saved, null, code)
                            } catch (_: Exception) {
                                State(result.saved, null, "catalog_reply")
                            }
                            main.post {
                                if (request == generation && feed === next && !closed) {
                                    if (code.isNotEmpty()) {
                                        // The stream ended on an error; drop it so a
                                        // later connection event can open a fresh one.
                                        feed = null
                                        next.close()
                                    }
                                    if (state != update) emit(update)
                                }
                            }
                        }
                    })
                } else {
                    next?.close()
                    emit(result)
                }
            } else {
                next?.close()
            }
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

    private fun emit(next: State) {
        state = next
        observers.toList().forEach { it(next) }
    }

    private fun assertMain() { check(Looper.myLooper() == Looper.getMainLooper()) }

    fun close() {
        assertMain()
        cancel()
        closed = true
        observers.clear()
        networkWorker.shutdown()
    }
}
