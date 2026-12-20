package local.lazywolf.client.vpn

import org.json.JSONObject
import java.time.Instant

/** One session's safe, read-only metadata. Counters measure IP bytes at the TUN. */
data class VpnDetails(
    val rxBytes: Long = 0,
    val txBytes: Long = 0,
    val endpoint: String? = null,
    val lastHandshakeEpochMillis: Long? = null
) {
    internal fun merge(value: JSONObject, allowedEndpoints: Set<String>): VpnDetails {
        val reportedEndpoint = (value.opt("endpoint") as? String)?.takeIf { it in allowedEndpoints }
        val handshake = (value.opt("last_handshake") as? String)?.takeIf { it.length <= 40 }?.let {
            try { Instant.parse(it).toEpochMilli().takeIf { millis -> millis > 0 } }
            catch (_: RuntimeException) { null }
        }
        return copy(
            rxBytes = maxOf(rxBytes, counter(value.opt("rx_bytes")) ?: rxBytes),
            txBytes = maxOf(txBytes, counter(value.opt("tx_bytes")) ?: txBytes),
            endpoint = reportedEndpoint ?: endpoint,
            lastHandshakeEpochMillis = handshake ?: lastHandshakeEpochMillis
        )
    }

    private fun counter(value: Any?): Long? = when (value) {
        is Int -> value.toLong().takeIf { it >= 0 }
        is Long -> value.takeIf { it >= 0 }
        else -> null // Reject strings, fractions and overflow; never coerce or wrap.
    }
}
