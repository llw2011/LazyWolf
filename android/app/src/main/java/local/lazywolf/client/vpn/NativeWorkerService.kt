package local.lazywolf.client.vpn

import android.net.VpnService
import android.app.Application
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import java.util.concurrent.atomic.AtomicBoolean
import local.lazywolf.go.lwmobile.EventSink
import local.lazywolf.go.lwmobile.Lwmobile

/** Isolated native runtime. No service start or VPN preparation is performed here. */
class NativeWorkerService : VpnService() {
    private lateinit var handler: Handler
    private lateinit var endpoint: Messenger
    private var owner: IBinder? = null
    @Volatile private var activeEpoch = 0L
    private val retiredEpochs = mutableMapOf<Long, String>()
    private var started = false
    @Volatile private var stopping = false
    private val ownerDead = AtomicBoolean()
    private val cleanupRequested = AtomicBoolean()
    private val cleanupComplete = AtomicBoolean()
    private val ownerDeath = IBinder.DeathRecipient {
        ownerDead.set(true)
        scheduleOwnerCleanup()
    }

    override fun onCreate() {
        super.onCreate()
        handler = Handler(nativeThread.looper) { message -> handle(message); true }
        endpoint = Messenger(handler)
    }

    override fun onBind(intent: Intent?): IBinder = endpoint.binder

    private fun handle(message: Message) {
        val reply = message.replyTo
        val data = message.data
        if (reply == null || message.sendingUid != Process.myUid() || ownerDead.get()) { discard(data); return }
        val id = data.getLong(NativeWorkerProtocol.ID, -1)
        val epoch = data.getLong(NativeWorkerProtocol.EPOCH, -1)
        if (id <= 0 || epoch <= 0) { discard(data); return }
        val sender = reply.binder
        if (owner == null) {
            if (message.what != NativeWorkerProtocol.PREPARE) { discard(data); respond(reply, id, epoch, "command"); return }
            try { sender.linkToDeath(ownerDeath, 0); owner = sender }
            catch (_: Exception) { discard(data); return }
        }
        if (owner != sender) { discard(data); respond(reply, id, epoch, "owner"); return }
        if (message.what == NativeWorkerProtocol.PREPARE && !runtimeOwnership.acquire(this) { previous ->
                // All native calls share this handler thread. Fence the previous
                // instance before draining its global runtime, even if its
                // onDestroy cleanup is queued behind this PREPARE.
                previous.ownerDead.set(true)
                previous.scheduleOwnerCleanup()
                val clean = previous.closeRuntime()
                previous.cleanupComplete.set(clean)
                clean
            }) {
            discard(data); respond(reply, id, epoch, "cleanup"); return
        }
        if (ownerDead.get()) { discard(data); return }
        if (epoch in retiredEpochs && message.what == NativeWorkerProtocol.STOP) {
            discard(data); respond(reply, id, epoch, value = retiredEpochs[epoch].orEmpty()); return
        }
        if (!NativeWorkerGate.accepts(!ownerDead.get(), activeEpoch, epoch in retiredEpochs,
                started, stopping, epoch, message.what)) {
            discard(data); respond(reply, id, epoch, "stale"); return
        }
        if (message.what != NativeWorkerProtocol.START &&
            (data.containsKey(NativeWorkerProtocol.TUN) || data.containsKey(NativeWorkerProtocol.KEY) || data.containsKey(NativeWorkerProtocol.PSK))) {
            discard(data); respond(reply, id, epoch, "command"); return
        }
        try {
            when (message.what) {
                NativeWorkerProtocol.PREPARE -> { Lwmobile.version(); started = false; activeEpoch = epoch; respond(reply, id, epoch) }
                NativeWorkerProtocol.SINK -> {
                    if (data.getBoolean(NativeWorkerProtocol.ENABLED)) {
                        Lwmobile.setEventSink(object : EventSink {
                            override fun onStatus(statusJSON: String) {
                                if (activeEpoch != epoch || stopping || ownerDead.get()) return
                                val event = Message.obtain(null, NativeWorkerProtocol.EVENT)
                                event.data = Bundle().apply {
                                    putLong(NativeWorkerProtocol.EPOCH, epoch)
                                    putString(NativeWorkerProtocol.VALUE, statusJSON)
                                }
                                try { reply.send(event) } catch (_: Exception) { }
                            }
                        })
                    } else Lwmobile.setEventSink(null)
                    respond(reply, id, epoch)
                }
                NativeWorkerProtocol.NETWORK -> {
                    Lwmobile.networkChanged(data.getString(NativeWorkerProtocol.VALUE).orEmpty())
                    respond(reply, id, epoch)
                }
                NativeWorkerProtocol.START -> { started = true; startNative(reply, id, epoch, data) }
                NativeWorkerProtocol.STOP -> {
                    stopping = true
                    var clean = true
                    try { Lwmobile.setEventSink(null) } catch (_: Exception) { clean = false } catch (_: LinkageError) { clean = false }
                    // Even a sink-removal failure must not skip fd/native cleanup.
                    try { Lwmobile.stop() } catch (_: Exception) { clean = false } catch (_: LinkageError) { clean = false }
                    if (!clean) { respond(reply, id, epoch, "cleanup"); return }
                    val status = try { Lwmobile.status() } catch (_: Exception) { "" } catch (_: LinkageError) { "" }
                    retiredEpochs[epoch] = status
                    activeEpoch = 0L
                    stopping = false
                    respond(reply, id, epoch, value = status)
                }
                NativeWorkerProtocol.STATUS -> respond(reply, id, epoch, value = Lwmobile.status())
                else -> respond(reply, id, epoch, "command")
            }
        } catch (error: Exception) {
            val code = try { NativeWorkerErrorCodes.sanitize(Lwmobile.errorCode(error.message.orEmpty())) }
                catch (_: Exception) { "" } catch (_: LinkageError) { "" }
            respond(reply, id, epoch, if (code.isEmpty()) "runtime" else "native:$code")
        }
        catch (_: LinkageError) { respond(reply, id, epoch, "runtime") }
    }

    @Suppress("DEPRECATION")
    private fun discard(data: Bundle) {
        try { data.getParcelable<ParcelFileDescriptor>(NativeWorkerProtocol.TUN)?.close() } catch (_: Exception) { }
        try { data.getByteArray(NativeWorkerProtocol.KEY)?.fill(0) } catch (_: Exception) { }
        try { data.getByteArray(NativeWorkerProtocol.PSK)?.fill(0) } catch (_: Exception) { }
        try { data.getByteArray(NativeWorkerProtocol.RELAY)?.fill(0) } catch (_: Exception) { }
    }

    @Suppress("DEPRECATION")
    private fun startNative(reply: Messenger, id: Long, epoch: Long, data: Bundle) {
        val pfd = data.getParcelable<ParcelFileDescriptor>(NativeWorkerProtocol.TUN)
        val key = data.getByteArray(NativeWorkerProtocol.KEY)
        val psk = data.getByteArray(NativeWorkerProtocol.PSK)
        val relay = data.getByteArray(NativeWorkerProtocol.RELAY)
        val forceRelayTLS = data.getBoolean(NativeWorkerProtocol.FORCE_RELAY_TLS, false)
        var detached = -1
        try {
            require(pfd != null && key != null && psk != null)
            val profile = data.getString(NativeWorkerProtocol.PROFILE) ?: error("profile")
            detached = pfd.detachFd()
            check(!ownerDead.get())
            val transferred = detached
            detached = -1
            // This private service never calls prepare/establish. The worker
            // shares the VPN owner's UID and protects its own outgoing fds.
            val guard = WorkerSocketGuard(this) { activeEpoch == epoch && !ownerDead.get() && !stopping }
            try {
                if (forceRelayTLS) {
                    val secret = relay ?: ByteArray(0)
                    Lwmobile.startWithSocketGuardRelayTLS(transferred.toLong(), profile, key, psk, secret, guard)
                } else {
                    Lwmobile.startWithSocketGuard(transferred.toLong(), profile, key, psk, guard)
                }
            } catch (error: LinkageError) { detached = transferred; throw error }
            check(!ownerDead.get())
            respond(reply, id, epoch)
        } finally {
            key?.fill(0)
            psk?.fill(0)
            relay?.fill(0)
            try { pfd?.close() } catch (_: Exception) { }
            if (detached >= 0) try { ParcelFileDescriptor.adoptFd(detached).close() } catch (_: Exception) { }
        }
    }

    private fun respond(reply: Messenger, id: Long, epoch: Long, error: String? = null, value: String? = null) {
        val response = Message.obtain(null, NativeWorkerProtocol.REPLY)
        response.data = Bundle().apply {
            putLong(NativeWorkerProtocol.ID, id)
            putLong(NativeWorkerProtocol.EPOCH, epoch)
            if (error != null) putString(NativeWorkerProtocol.ERROR, error)
            if (value != null) putString(NativeWorkerProtocol.VALUE, value)
        }
        try { reply.send(response) } catch (_: Exception) { }
    }

    private fun closeRuntime(): Boolean {
        activeEpoch = 0
        var clean = true
        try { Lwmobile.setEventSink(null) } catch (_: Exception) { clean = false } catch (_: LinkageError) { clean = false }
        try { Lwmobile.stop() } catch (_: Exception) { clean = false } catch (_: LinkageError) { clean = false }
        return clean
    }

    private fun scheduleOwnerCleanup() {
        if (!cleanupRequested.compareAndSet(false, true)) return
        // Only this named worker may terminate itself if native cleanup blocks.
        Handler(Looper.getMainLooper()).postDelayed({
            if (!cleanupComplete.get() && Application.getProcessName() == "$packageName:nativeworker" &&
                runtimeOwnership.poisonIfOwner(this)) {
                Process.killProcess(Process.myPid())
            }
        }, OWNER_CLEANUP_TIMEOUT_MS)
        handler.post {
            cleanupComplete.set(runtimeOwnership.retire(this) { closeRuntime() })
            stopSelf()
        }
    }

    override fun onDestroy() {
        ownerDead.set(true)
        try { owner?.unlinkToDeath(ownerDeath, 0) } catch (_: Exception) { }
        scheduleOwnerCleanup()
        super.onDestroy()
    }

    private companion object {
        const val OWNER_CLEANUP_TIMEOUT_MS = 3000L
        val nativeThread = HandlerThread("lazywolf-native-ipc").also { it.start() }
        val runtimeOwnership = NativeRuntimeOwnership<NativeWorkerService>()
    }
}
