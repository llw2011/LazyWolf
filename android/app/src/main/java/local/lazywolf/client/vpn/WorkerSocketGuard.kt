package local.lazywolf.client.vpn

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import local.lazywolf.go.lwmobile.SocketGuard
import java.net.Inet4Address
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Owns no fd. The Go worker calls this only for the app-filter packet transport. */
internal class WorkerSocketGuard(
    private val service: VpnService,
    private val current: () -> Boolean
) : SocketGuard {
    override fun protectSocket(fd: Long): Boolean = try {
        fd in 0..Int.MAX_VALUE.toLong() && current() && service.protect(fd.toInt()) && current()
    } catch (_: RuntimeException) { false }

    override fun lookupPhysicalIPv4(host: String): String {
        if (!current()) return ""
        val task = try {
            dns.submit<Pair<Network, String>?> {
                if (!current()) return@submit null
                val network = physicalNetwork() ?: return@submit null
                val address = network.getAllByName(host).filterIsInstance<Inet4Address>().firstOrNull()?.hostAddress
                address?.let { network to it }
            }
        } catch (_: RuntimeException) { return "" }
        return try {
            val answer = task.get(4, TimeUnit.SECONDS) ?: return ""
            // A handover can finish while netd is resolving a split-horizon
            // name. Never give the next socket an answer from the old network.
            if (current() && physicalNetwork() == answer.first && current()) answer.second else ""
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            ""
        } catch (_: Exception) {
            ""
        } finally { task.cancel(true) }
    }

    @Suppress("DEPRECATION")
    private fun physicalNetwork(): Network? {
        val manager = service.getSystemService(ConnectivityManager::class.java)
        val active = manager.activeNetwork
        // The owner's active network may be its own VPN. Restrict DNS to an
        // available physical IPv4 network on every resolution, including
        // after network replacement. Never fall back to default VPN DNS.
        return manager.allNetworks.mapNotNull { net ->
            val caps = manager.getNetworkCapabilities(net) ?: return@mapNotNull null
            val link = manager.getLinkProperties(net) ?: return@mapNotNull null
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                link.linkAddresses.none { it.address is Inet4Address }) return@mapNotNull null
            net to when {
                net == active -> 3
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) -> 2
                else -> 1
            }
        }.maxByOrNull { it.second }?.first
    }

    private companion object {
        // getAllByName is blocking on API 28. Bound both how long Stop can wait
        // and how much work an unresponsive resolver can leave behind.
        val dns = ThreadPoolExecutor(0, 1, 30, TimeUnit.SECONDS, SynchronousQueue<Runnable>()) { task ->
            Thread(task, "lazywolf-worker-dns").apply { isDaemon = true }
        }
    }
}
