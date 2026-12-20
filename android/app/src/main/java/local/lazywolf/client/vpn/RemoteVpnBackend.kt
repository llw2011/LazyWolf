package local.lazywolf.client.vpn

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.Process
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/** A death signal is correlated to the exact bound worker, never to a later binding. */
internal interface DeathAwareBackend { fun setDeathListener(listener: (() -> Unit)?) }
internal interface ReleasableBackend { fun releaseAfterStop() }
internal interface RemoteLifecycleBackend : VpnBackend, DeathAwareBackend, ReleasableBackend
internal class NativeWorkerDiedException : IOException("native worker died")
internal class NativeWorkerException(val code: String) : IOException("native worker error")

/** Synchronous calls run only on VpnController's serial worker, never the main thread. */
internal class RemoteVpnBackend(context: Context) : RemoteLifecycleBackend {
    private val app = context.applicationContext
    private val lock = Any()
    private val ids = AtomicLong()
    private val epochs = AtomicLong()
    private val pending = ConcurrentHashMap<Long, Pending>()
    private val replyThread = HandlerThread("lazywolf-native-replies").also { it.start() }
    private val replies = Messenger(Handler(replyThread.looper) { message -> receive(message); true })
    private var current: Connection? = null
    private var listener: ((String) -> Unit)? = null
    private var deathListener: (() -> Unit)? = null
    private var stoppedStatus = ""

    private class Pending(val epoch: Long) {
        val ready = CountDownLatch(1)
        @Volatile var data: Bundle? = null
        @Volatile var dead = false
    }
    private inner class Connection(@Volatile var epoch: Long) : ServiceConnection {
        val ready = CountDownLatch(1)
        @Volatile var binder: IBinder? = null
        @Volatile var remote: Messenger? = null
        @Volatile var dead = false
        @Volatile var registered = false
        @Volatile var prepared = false
        @Volatile var attempted = false
        @Volatile var retired = false
        @Volatile var started = false
        @Volatile var uncertain = false
        override fun onServiceConnected(name: ComponentName, service: IBinder) {
            synchronized(lock) {
                if (current !== this || dead) return
                val old = binder
                if (old != null) {
                    // A framework reconnect has no session authority. The
                    // controller will explicitly rebind after the old death.
                    if (old !== service && !old.isBinderAlive) markDead(this, old)
                    return
                }
                binder = service
                remote = Messenger(service)
                try { service.linkToDeath({ markDead(this, service) }, 0) }
                catch (_: Exception) { markDead(this, service); return }
                ready.countDown()
            }
        }
        override fun onServiceDisconnected(name: ComponentName) {
            // This callback has no binder identity; linkToDeath owns the fence.
        }
        override fun onBindingDied(name: ComponentName) {
            if (binder == null) ready.countDown()
        }
        override fun onNullBinding(name: ComponentName) { ready.countDown() }
    }

    override fun setDeathListener(listener: (() -> Unit)?) { synchronized(lock) { deathListener = listener } }

    private fun markDead(connection: Connection, binder: IBinder) {
        val callback: (() -> Unit)?
        synchronized(lock) {
            if (current !== connection || connection.binder !== binder || connection.dead) return
            connection.dead = true
            connection.ready.countDown()
            pending.values.filter { it.epoch == connection.epoch }.forEach { it.dead = true; it.ready.countDown() }
            callback = deathListener
        }
        try { callback?.invoke() } catch (_: Exception) { }
    }

    private fun bind(): Connection {
        synchronized(lock) { current?.let { if (!it.dead && it.remote != null) return it } }
        synchronized(lock) { current }?.let { release(it) }
        val c = Connection(epochs.incrementAndGet())
        synchronized(lock) { current = c }
        c.registered = try { app.bindService(Intent(app, NativeWorkerService::class.java), c, Context.BIND_AUTO_CREATE) }
        catch (_: Exception) { false }
        if (!c.registered || !c.ready.await(TIMEOUT_SECONDS, TimeUnit.SECONDS) || c.remote == null || c.dead) {
            release(c)
            if (c.dead) throw NativeWorkerDiedException()
            throw IOException("native worker unavailable")
        }
        return c
    }

    private fun release(connection: Connection) {
        synchronized(lock) { if (current === connection) current = null }
        if (connection.registered) {
            connection.registered = false
            try { app.unbindService(connection) } catch (_: Exception) { }
        }
    }

    private fun receive(message: Message) {
        if (message.sendingUid != Process.myUid()) return
        val data = message.data
        val epoch = data.getLong(NativeWorkerProtocol.EPOCH, -1)
        val c = synchronized(lock) { current }
        if (c == null || c.epoch != epoch || c.dead) return
        if (message.what == NativeWorkerProtocol.EVENT) {
            val value = data.getString(NativeWorkerProtocol.VALUE) ?: return
            synchronized(lock) { listener }?.invoke(value)
        } else if (message.what == NativeWorkerProtocol.REPLY) {
            val p = pending.remove(data.getLong(NativeWorkerProtocol.ID, -1)) ?: return
            if (p.epoch != epoch) return
            p.data = Bundle(data)
            p.ready.countDown()
        }
    }

    private fun call(c: Connection, command: Int, payload: Bundle = Bundle()): String {
        if (c.dead) throw NativeWorkerDiedException()
        val remote = c.remote ?: throw IOException("native worker unavailable")
        val id = ids.incrementAndGet()
        val p = Pending(c.epoch)
        pending[id] = p
        val message = Message.obtain(null, command).apply {
            replyTo = replies
            data = payload.apply {
                putLong(NativeWorkerProtocol.ID, id)
                putLong(NativeWorkerProtocol.EPOCH, c.epoch)
            }
        }
        try {
            remote.send(message)
            if (!p.ready.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                c.uncertain = true
                throw IOException("native worker result unconfirmed")
            }
            if (p.dead || c.dead) throw NativeWorkerDiedException()
            val response = p.data ?: throw IOException("native worker result missing")
            val error = response.getString(NativeWorkerProtocol.ERROR)
            if (error != null) {
                c.uncertain = true
                if (error.startsWith("native:")) {
                    val code = NativeWorkerErrorCodes.sanitize(error.removePrefix("native:"))
                    if (code.isNotEmpty()) throw NativeWorkerException(code)
                }
                throw IOException("native worker operation failed")
            }
            return response.getString(NativeWorkerProtocol.VALUE).orEmpty()
        } catch (error: android.os.DeadObjectException) {
            c.binder?.let { markDead(c, it) }
            throw NativeWorkerDiedException()
        } catch (error: android.os.RemoteException) {
            c.uncertain = true
            throw IOException("native worker result unconfirmed", error)
        } catch (error: InterruptedException) {
            c.uncertain = true
            Thread.currentThread().interrupt()
            throw IOException("native worker result unconfirmed", error)
        } finally { pending.remove(id) }
    }

    override fun prepare() {
        val c = bind()
        prepare(c)
    }

    private fun prepare(c: Connection) {
        if (c.prepared) return
        if (c.uncertain || c.attempted) throw IOException("native worker cleanup unconfirmed")
        if (c.retired) { c.epoch = epochs.incrementAndGet(); c.retired = false }
        // An unknown PREPARE outcome retains this binding until STOP or death.
        c.attempted = true
        call(c, NativeWorkerProtocol.PREPARE)
        c.prepared = true
    }

    override fun setSink(listener: ((String) -> Unit)?) {
        synchronized(lock) { this.listener = listener }
        val c = synchronized(lock) { current }
        if (c == null || c.dead) {
            if (listener == null) return
            throw NativeWorkerDiedException()
        }
        if (listener == null && c.retired && !c.prepared && !c.uncertain) return
        try {
            call(c, NativeWorkerProtocol.SINK, Bundle().apply { putBoolean(NativeWorkerProtocol.ENABLED, listener != null) })
        } catch (error: NativeWorkerDiedException) {
            if (listener != null) throw error
            release(c)
        }
    }

    override fun networkChanged(addresses: String) {
        val c = synchronized(lock) { current } ?: throw IOException("native worker unavailable")
        if (!c.prepared) prepare(c)
        call(c, NativeWorkerProtocol.NETWORK, Bundle().apply { putString(NativeWorkerProtocol.VALUE, addresses) })
    }

    override fun start(fd: Int, profile: String, privateKey: ByteArray, psk: ByteArray, relaySecret: ByteArray?, forceRelayTLS: Boolean) {
        val keyCopy = privateKey.copyOf()
        val pskCopy = psk.copyOf()
        val relayCopy = relaySecret?.copyOf()
        try {
            ParcelFileDescriptor.adoptFd(fd).use { descriptor ->
                val c = synchronized(lock) { current } ?: throw IOException("native worker unavailable")
                c.started = true
                call(c, NativeWorkerProtocol.START, Bundle().apply {
                    putParcelable(NativeWorkerProtocol.TUN, descriptor)
                    putString(NativeWorkerProtocol.PROFILE, profile)
                    putByteArray(NativeWorkerProtocol.KEY, keyCopy)
                    putByteArray(NativeWorkerProtocol.PSK, pskCopy)
                    if (relayCopy != null) putByteArray(NativeWorkerProtocol.RELAY, relayCopy)
                    putBoolean(NativeWorkerProtocol.FORCE_RELAY_TLS, forceRelayTLS)
                })
            }
        } finally {
            keyCopy.fill(0); pskCopy.fill(0); relayCopy?.fill(0)
            privateKey.fill(0); psk.fill(0); relaySecret?.fill(0)
        }
    }

    override fun stop() {
        val c = synchronized(lock) { current } ?: return
        if (c.dead) { release(c); stoppedStatus = ""; return }
        // A timeout is not proof of cleanup. Keep the binding for a retry.
        try {
            stoppedStatus = call(c, NativeWorkerProtocol.STOP)
            c.prepared = false; c.attempted = false; c.retired = true
            c.started = false; c.uncertain = false
        } catch (_: NativeWorkerDiedException) {
            stoppedStatus = ""
            release(c)
        }
    }

    override fun status(): String {
        val c = synchronized(lock) { current } ?: return stoppedStatus
        if (c.dead) throw NativeWorkerDiedException()
        if (!c.prepared) return stoppedStatus
        return call(c, NativeWorkerProtocol.STATUS)
    }

    override fun releaseAfterStop() {
        val c = synchronized(lock) { current } ?: return
        // No uncertain call or outstanding START may be discarded as cleaned.
        if (c.dead || (!c.uncertain && !c.started)) release(c)
    }

    private companion object { const val TIMEOUT_SECONDS = 10L }
}
