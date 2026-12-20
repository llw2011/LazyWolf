package local.lazywolf.client.vpn

/** All calls are serialized off the UI thread; callbacks may arrive on any thread. */
interface VpnBackend {
    fun prepare()
    fun setSink(listener: ((String) -> Unit)?)
    fun networkChanged(addresses: String)
    /** Owns fd on every exit, including a synchronous failure. */
    fun start(fd: Int, profile: String, privateKey: ByteArray, psk: ByteArray, relaySecret: ByteArray? = null, forceRelayTLS: Boolean = false)
    fun stop()
    /** Snapshot after Stop includes final counters; call only on the serial worker. */
    fun status(): String
}
