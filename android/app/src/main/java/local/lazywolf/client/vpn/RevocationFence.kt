package local.lazywolf.client.vpn

/** Associates a delivered revoke with the lease visible when it arrived. */
internal class RevocationFence {
    private val gate = Any()
    private var current: Long? = null
    private var revoked: Long? = null
    private var revokedBeforeBind = false
    // Any delivered revoke blocks recovery on this instance, even one whose
    // lease is unknown, until an accepted platform start or Connect re-arms it.
    private var hostRevoked = false

    fun bind(lease: Long) = synchronized(gate) {
        if (current != lease) {
            current = lease
            // Binder may revoke before the main thread binds the first lease.
            // Preserve that event instead of making a retained startup appear safe.
            revoked = if (revokedBeforeBind) lease else null
            revokedBeforeBind = false
        }
    }

    /** Called synchronously on the Binder thread, before posting to main. */
    fun capture(): Long? = synchronized(gate) {
        hostRevoked = true
        current?.also { revoked = it } ?: run { revokedBeforeBind = true; null }
    }

    fun recorded(): Long? = synchronized(gate) { revoked }

    /** Any thread. False after a revoke until a re-armed instance binds a new lease. */
    fun allowsRecovery(): Boolean = synchronized(gate) { !hostRevoked && revoked == null }

    /**
     * Main thread, only for an accepted SERVICE_INTERFACE delivery (Android
     * prepares this package again before it sends one) or an accepted ACTION_CONNECT
     * carrying this process's current command (the Activity ran prepare() for
     * that Connect). Either may reach this still-live instance. Earlier revokes stop blocking the instance, but
     * the recorded lease keeps fencing the old session until the new start binds
     * its own lease. A revoke captured after this point latches again.
     */
    fun rearm() = synchronized(gate) {
        hostRevoked = false
        revokedBeforeBind = false
    }
}
