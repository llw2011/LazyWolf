package local.lazywolf.client.vpn.filter

import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import local.lazywolf.client.vpn.TunPlan
import java.io.Closeable
import java.io.IOException

/** Owns the system TUN. Only the packet-preserving worker end crosses into Go. */
class FilterSession private constructor(private val engine: FilterEngine) : Closeable {
    fun takeWorkerFd(): ParcelFileDescriptor = engine.takeWorkerFd()
    fun summary(): String = engine.summary()
    fun applyPolicy(domains: Set<String>) = engine.applyPolicy(domains)
    override fun close() = engine.close()

    companion object {
        const val DNS_ADDRESS = "192.0.2.53"

        @JvmStatic
        fun start(
            service: VpnService,
            realTun: ParcelFileDescriptor,
            plan: TunPlan,
            allowed: (Int) -> Boolean,
            allowResolverDns: Boolean,
            privacyAllowed: ((Int) -> Boolean)? = null,
            blockedDomains: Set<String> = emptySet(),
            observation: FlowObservation? = null,
            outboundAdmission: ((Int, Boolean) -> Boolean)? = null,
            onFailure: () -> Unit = {}
        ): FilterSession {
            if (Build.VERSION.SDK_INT < 29) {
                realTun.close()
                throw IOException("filter_version")
            }
            val homeGate = privacyAllowed?.let { predicate -> java.util.function.IntPredicate { predicate(it) } }
            val outbound = outboundAdmission?.let { FilterEngine.OutboundAdmission(it) }
            return FilterSession(FilterEngine.start(service, realTun, plan, { allowed(it) }, allowResolverDns,
                homeGate, blockedDomains, observation, outbound, { onFailure() }))
        }
    }
}
