package local.lazywolf.client.vpn

import android.os.ParcelFileDescriptor
import local.lazywolf.go.lwmobile.EventSink
import local.lazywolf.go.lwmobile.Lwmobile

/** All calls are serialized off the UI thread; callbacks may arrive on any thread. */
interface VpnBackend {
    fun prepare()
    fun setSink(listener: ((String) -> Unit)?)
    fun networkChanged(addresses: String)
    /** Owns fd on every exit, including a synchronous failure. */
    fun start(fd: Int, profile: String, privateKey: ByteArray, psk: ByteArray)
    fun stop()
    /** Snapshot after Stop includes final counters; call only on the serial worker. */
    fun status(): String
}

internal class NativeVpnBackend : VpnBackend {
    override fun prepare() { Lwmobile.version() }
    override fun setSink(listener: ((String) -> Unit)?) {
        Lwmobile.setEventSink(if (listener == null) null else object : EventSink {
            override fun onStatus(statusJSON: String) { listener(statusJSON) }
        })
    }
    override fun networkChanged(addresses: String) { Lwmobile.networkChanged(addresses) }
    override fun start(fd: Int, profile: String, privateKey: ByteArray, psk: ByteArray) {
        try {
            // JNI/Go owns the detached fd even if Start rejects the profile.
            Lwmobile.start(fd.toLong(), profile, privateKey, psk)
        } catch (error: LinkageError) {
            // A missing JNI entry point never reached Go and therefore cannot
            // have taken ownership. prepare() normally catches this earlier.
            ParcelFileDescriptor.adoptFd(fd).close()
            throw error
        } finally {
            privateKey.fill(0)
            psk.fill(0)
        }
    }
    override fun stop() { Lwmobile.stop() }
    override fun status(): String = Lwmobile.status()
}
