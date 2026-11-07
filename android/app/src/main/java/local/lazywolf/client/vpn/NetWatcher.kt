package local.lazywolf.client.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import java.net.Inet4Address
import java.net.InetAddress

/** null follows platform routing; an explicit array is for explicitly bound sockets. */
data class NetworkSnapshot(val networks: Array<Network>?, val addresses: String)

/**
 * Passively watches available non-VPN IPv4 networks, without selecting a route.
 * Android 10's default callback can report our own VPN even when we exclude our
 * package from its routes. An explicit NOT_VPN listen avoids that feedback loop.
 * The listener runs on our worker and must only enqueue work, not wait for it.
 */
class NetWatcher internal constructor(
    private val source: AvailableNetworkSource,
    private val listener: (NetworkSnapshot) -> Unit
) : StartableNetworkWatcher {
    constructor(context: Context, listener: (NetworkSnapshot) -> Unit) :
        this(AndroidAvailableNetworkSource(context.applicationContext), listener)

    private val gate = Any()
    private val reducer = AvailableNetworkState<Network>()
    private var thread: HandlerThread? = null
    private var started = false
    private var closed = false
    private var registrationAttempted = false

    /** Idempotent. Registration errors are synchronous so the caller can stop. */
    override fun start() = synchronized(gate) {
        if (closed || started) return@synchronized
        started = true
        val worker = HandlerThread("lazywolf-network").also { thread = it; it.start() }
        val handler = Handler(worker.looper)
        // Queue first, before registration can queue the initial network callbacks.
        handler.post { dispatch { initial() } }
        try {
            registrationAttempted = true
            source.register(object : AvailableNetworkEvents {
                override fun available(network: Network) = dispatch { available(network) }
                override fun capabilities(network: Network, isVpn: Boolean) = dispatch { capabilities(network, isVpn) }
                override fun addresses(network: Network, addresses: List<InetAddress>) = dispatch { addresses(network, addresses) }
                override fun linkProperties(network: Network, addresses: List<InetAddress>, dns: List<InetAddress>,
                                            routes: Set<DefaultRouteHint>) =
                    dispatch { linkProperties(network, addresses, dns, routes) }
                override fun lost(network: Network) = dispatch { lost(network) }
            }, handler)
        } catch (error: RuntimeException) {
            closed = true
            try { unregister() } catch (_: RuntimeException) { /* Preserve the registration error. */ }
            worker.quitSafely()
            throw error
        }
    }

    private fun dispatch(event: AvailableNetworkState<Network>.() -> AvailableNetworkUpdate<Network>?) = synchronized(gate) {
        if (closed) return@synchronized
        val update = reducer.event() ?: return@synchronized
        // Holding the gate makes close wait for an already-running listener;
        // callbacks queued before close cannot notify after it returns.
        // Go's UDP sockets are not bound to particular Networks. Per VpnService's
        // contract, null follows the system default; available candidates are not
        // a declaration that we carry traffic over every listed physical network.
        listener(NetworkSnapshot(null, update.addresses))
    }

    override fun close() {
        val worker = synchronized(gate) {
            closed = true
            try { unregister() } finally { thread?.quitSafely() }
            thread
        }
        if (worker != null && Thread.currentThread() !== worker) {
            try { worker.join(1000) } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
        }
    }

    private fun unregister() {
        if (!registrationAttempted) return
        try {
            source.unregister()
            registrationAttempted = false
        } catch (_: IllegalArgumentException) {
            // Registration might have failed before the system accepted it.
            registrationAttempted = false
        }
    }
}

/** Small injectable system boundary; tests never register with the real device. */
internal interface AvailableNetworkEvents {
    fun available(network: Network)
    fun capabilities(network: Network, isVpn: Boolean)
    fun addresses(network: Network, addresses: List<InetAddress>)
    fun linkProperties(network: Network, addresses: List<InetAddress>, dns: List<InetAddress>,
                       routes: Set<DefaultRouteHint>)
    fun lost(network: Network)
}

internal interface AvailableNetworkSource {
    /** Every event must run on handler. */
    fun register(events: AvailableNetworkEvents, handler: Handler)
    fun unregister()
}

private class AndroidAvailableNetworkSource(context: Context) : AvailableNetworkSource {
    private val manager = context.getSystemService(ConnectivityManager::class.java)
        ?: throw IllegalStateException("Network service unavailable")
    private var callback: ConnectivityManager.NetworkCallback? = null

    override fun register(events: AvailableNetworkEvents, handler: Handler) {
        val receiver = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = events.available(network)
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) =
                events.capabilities(network, capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) =
                events.linkProperties(network, properties.linkAddresses.map { it.address }, properties.dnsServers,
                    properties.routes.mapNotNull {
                        ipv4DefaultRouteHint(it.destination.address, it.destination.prefixLength,
                            it.gateway?.hostAddress, it.`interface`, if (Build.VERSION.SDK_INT >= 33) it.type else null)
                    }.toSet())
            override fun onLost(network: Network) = events.lost(network)
        }
        callback = receiver
        // API 26+: capabilities and link properties follow onAvailable. Querying
        // getLinkProperties/getNetworkCapabilities here would race those events.
        // This is a passive listen, not requestNetwork: it neither brings up nor
        // keeps an otherwise unused network alive. Socket routing stays with OS.
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        manager.registerNetworkCallback(request, receiver, handler)
    }

    override fun unregister() {
        val receiver = callback ?: return
        manager.unregisterNetworkCallback(receiver)
        callback = null
    }
}

internal data class AvailableNetworkUpdate<T>(val networks: List<T>, val addresses: String)

/** Internal comparison only; never export or render gateway and interface values. */
internal class DefaultRouteHint(private val gateway: String?, private val interfaceName: String?, private val type: Int?) {
    override fun equals(other: Any?): Boolean = other is DefaultRouteHint &&
        gateway == other.gateway && interfaceName == other.interfaceName && type == other.type
    override fun hashCode(): Int = listOf(gateway, interfaceName, type).hashCode()
    override fun toString(): String = "DefaultRouteHint(redacted)"
}

internal fun ipv4DefaultRouteHint(destination: InetAddress, prefixLength: Int, gateway: String?,
                                  interfaceName: String?, type: Int?): DefaultRouteHint? =
    if (destination is Inet4Address && prefixLength == 0) DefaultRouteHint(gateway, interfaceName, type) else null

private data class NetworkHints(val dns: List<String?>, val routes: Set<DefaultRouteHint>) {
    override fun toString(): String = "NetworkHints(redacted)"
}

private data class NetworkSignature<T>(val update: AvailableNetworkUpdate<T>, val hints: Map<T, NetworkHints>) {
    override fun toString(): String = "NetworkSignature(redacted)"
}

/** Pure event reducer: each network owns its metadata; loss removes only itself. */
internal class AvailableNetworkState<T : Any> {
    private class Metadata {
        var isVpn: Boolean? = null
        var addresses: List<InetAddress>? = null
        var hints = NetworkHints(emptyList(), emptySet())
    }
    private val available = linkedMapOf<T, Metadata>()
    private var last: NetworkSignature<T>? = null

    fun initial(): AvailableNetworkUpdate<T>? = changed()

    fun available(network: T): AvailableNetworkUpdate<T>? {
        if (available.containsKey(network)) return null
        available[network] = Metadata()
        return changed()
    }

    fun capabilities(network: T, vpn: Boolean): AvailableNetworkUpdate<T>? {
        val metadata = available[network] ?: return null
        metadata.isVpn = vpn
        return changed()
    }

    fun addresses(network: T, values: List<InetAddress>): AvailableNetworkUpdate<T>? {
        val metadata = available[network] ?: return null
        metadata.addresses = values.toList()
        return changed()
    }

    /** One callback changes addresses and routing hints together, before publishing. */
    fun linkProperties(network: T, values: List<InetAddress>, dns: List<InetAddress>,
                       routes: Set<DefaultRouteHint>): AvailableNetworkUpdate<T>? {
        val metadata = available[network] ?: return null
        metadata.addresses = values.toList()
        // DNS order is meaningful; remove only exact duplicates. hostAddress
        // retains an IPv6 zone when present. Hints never leave this reducer.
        metadata.hints = NetworkHints(dns.map { it.hostAddress }.distinct(), routes.toSet())
        return changed()
    }

    fun lost(network: T): AvailableNetworkUpdate<T>? {
        if (available.remove(network) == null) return null
        return changed()
    }

    private fun changed(): AvailableNetworkUpdate<T>? {
        // Pending metadata or a VPN must not displace a ready physical network.
        // This client has only IPv4 endpoints, so IPv6-only links are not usable.
        val ready = available.filterValues {
            it.isVpn == false && it.addresses?.let { values -> normalize(values).isNotEmpty() } == true
        }
        val next = AvailableNetworkUpdate(ready.keys.toList(), normalize(ready.values.flatMap { it.addresses.orEmpty() }))
        val signature = NetworkSignature(next, ready.mapValues { it.value.hints })
        if (signature == last) return null
        last = signature
        return next
    }

    companion object {
        internal fun normalize(values: List<InetAddress>): String = values.asSequence()
            .filterIsInstance<Inet4Address>()
            .filter { !it.isAnyLocalAddress && !it.isLoopbackAddress && !it.isLinkLocalAddress && !it.isMulticastAddress }
            .map { address -> address.address.fold(0L) { value, octet -> (value shl 8) or (octet.toInt() and 255).toLong() } }
            .distinct().sorted()
            .joinToString(",") { value -> (3 downTo 0).joinToString(".") { shift -> ((value ushr (shift * 8)) and 255).toString() } }
    }
}
