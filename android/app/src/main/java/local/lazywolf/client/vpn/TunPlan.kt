package local.lazywolf.client.vpn

import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONObject

/** Validated, split-route platform settings. Deliberately has no DNS or secret fields. */
data class TunPlan(
    val address: String,
    val prefixLength: Int,
    val mtu: Int,
    val routes: List<Route>,
    val routesLimited: Boolean
) {
    data class Route(val address: String, val prefixLength: Int)

    companion object {
        private val allowedRanges = listOf(Prefix.parse("10.66.66.0/24"), Prefix.parse("10.66.67.0/24"))
        // These two adjacent /24s form precisely one /23. This is used only to
        // tell whether anything was clipped, never to add a broader VPN route.
        private val allowedUnion = Prefix.parse("10.66.66.0/23")

        fun fromProfile(profileJson: String): TunPlan {
            try {
                Lwmobile.validateProfile(profileJson)
                val profile = JSONObject(profileJson)
                val address = Prefix.parse(profile.getString("address"))
                val mtu = profile.getInt("mtu")
                if (address.bits != 32 || mtu !in 1280..1500 ||
                    !allowedRanges[0].contains(address) || (address.base and 255L) !in 1L..254L) {
                    // Builder.addAddress also creates a local route. Keep that
                    // implicit route inside our fixed device-address range.
                    throw VpnPlanException("profile")
                }
                val requested = profile.getJSONArray("allowed_ips")
                val prefixes = (0 until requested.length()).map { Prefix.parse(requested.getString(it)) }
                val intersections = prefixes.flatMap { route ->
                    allowedRanges.mapNotNull { limit ->
                        when {
                            route.contains(limit) -> limit
                            limit.contains(route) -> route
                            else -> null
                        }
                    }
                }.distinct().sortedWith(compareBy<Prefix> { it.bits }.thenBy { it.base })
                val selected = mutableListOf<Prefix>()
                intersections.forEach { candidate ->
                    if (selected.none { it.contains(candidate) }) selected += candidate
                }
                if (selected.isEmpty()) throw VpnPlanException("route")
                return TunPlan(address.text(), address.bits, mtu,
                    selected.sortedWith(compareBy<Prefix> { it.base }.thenBy { it.bits })
                        .map { Route(it.text(), it.bits) },
                    prefixes.any { !allowedUnion.contains(it) })
            } catch (error: VpnPlanException) {
                throw error
            } catch (_: Exception) {
                throw VpnPlanException("profile")
            }
        }
    }
}

/** Fixed, non-sensitive codes; never retain a JSON or platform exception as a cause. */
class VpnPlanException(val code: String) : Exception("Invalid VPN settings")

/** Numeric-only IPv4 parsing: constructing a TUN plan must never perform DNS. */
private data class Prefix(val base: Long, val bits: Int) {
    private val mask: Long get() = if (bits == 0) 0 else (0xffffffffL shl (32 - bits)) and 0xffffffffL

    fun contains(other: Prefix): Boolean = bits <= other.bits && (other.base and mask) == base

    fun text(): String = listOf(24, 16, 8, 0).joinToString(".") { ((base ushr it) and 255).toString() }

    companion object {
        fun parse(value: String): Prefix {
            val parts = value.split('/')
            require(parts.size == 2)
            val bits = parts[1].toInt()
            require(bits in 0..32)
            val octets = parts[0].split('.')
            require(octets.size == 4)
            var address = 0L
            octets.forEach { octet ->
                require(octet.isNotEmpty() && octet.all { it in '0'..'9' })
                val number = octet.toInt()
                require(number in 0..255)
                address = (address shl 8) or number.toLong()
            }
            val mask = if (bits == 0) 0L else (0xffffffffL shl (32 - bits)) and 0xffffffffL
            require((address and mask) == address)
            return Prefix(address, bits)
        }
    }
}
