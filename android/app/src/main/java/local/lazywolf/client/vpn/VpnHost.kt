package local.lazywolf.client.vpn

import android.net.Network
import android.os.ParcelFileDescriptor
import java.io.Closeable

/** Created without registering; the controller owns it before starting it. */
interface StartableNetworkWatcher : Closeable {
    fun start()
}

/** Companion resources for the descriptor just returned by openTun, owned by the same attempt. */
internal interface TunResourceOwner {
    fun takeTunResource(): Closeable?
}

/** Worker thread, serialized with openTun. False means this lease needs a new TUN topology. */
internal interface FilterPolicyHost {
    fun applySavedFilter(): Boolean
}

/** Platform operations owned by one Service instance, with explicit thread boundaries. */
interface VpnHost {
    /** Worker thread. False once this host has synchronously recorded revoke. */
    fun isRecoveryAllowed(): Boolean = true
    /** Thread-safe ownership check for a recorded system revoke. */
    fun hasRecordedRevocation(lease: Long): Boolean = false
    /** Worker thread. The caller owns the returned descriptor until handing it to Go. */
    fun openTun(plan: TunPlan): ParcelFileDescriptor?

    /** Worker thread. Create without registering or delivering callbacks. */
    fun createNetworkWatcher(listener: (NetworkSnapshot) -> Unit): StartableNetworkWatcher

    /** Worker thread. Updates both the next Builder and an already established interface. */
    fun setUnderlying(networks: Array<Network>?)

    /** Main thread. Only public state, never addresses, keys, or claim input. */
    fun notifyState(state: VpnState)

    /** Main thread, after native cleanup. Remove the notification and stop this host. */
    fun finish()

    /**
     * Main thread, just before finish(). A system always-on start delivered to
     * this host was dropped without a tunnel; only the user can now restore the
     * connection, so tell them even though the app is not open.
     */
    fun systemStartAbandoned() { }
}
