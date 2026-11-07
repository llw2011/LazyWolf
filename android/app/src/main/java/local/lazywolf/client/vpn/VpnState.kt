package local.lazywolf.client.vpn

/** Public presentation state. No connection codes, tokens or key material. */
data class VpnState(
    val phase: Phase,
    val errorCode: String? = null,
    val routesLimited: Boolean = false,
    val details: VpnDetails? = null
) {
    enum class Phase { STOPPED, STARTING, WAITING_NETWORK, CONNECTING, CONNECTED, STOPPING, ERROR }

    /** Traffic changes must not rebuild the page or repost an unchanged notification. */
    fun sameStatus(other: VpnState): Boolean =
        phase == other.phase && errorCode == other.errorCode && routesLimited == other.routesLimited
}
