package local.lazywolf.client

import local.lazywolf.client.ServiceCatalogCoordinator.Phase

/** Only controls a foreground hint. Reopening always takes a fresh tap and grant. */
internal object BrowserRecovery {
    // The owner or its catalog may be retired while Android opens the key.
    fun <T> openIfCurrent(current: () -> Boolean, loadKey: () -> ByteArray, open: (ByteArray) -> T): T {
        check(current())
        val key = loadKey()
        try {
            check(current())
            return open(key)
        } finally {
            key.fill(0)
        }
    }

    fun offerReopen(reopening: Boolean, reason: String?): Boolean = when (reason) {
        "disconnected" -> true
        "first_frame", "busy", "unavailable" -> reopening
        else -> false
    }

    fun canRefresh(phase: Phase, error: String?): Boolean = when (phase) {
        Phase.LOADING -> true
        Phase.READY -> error == null || error == "offline"
        Phase.ERROR -> error == "catalog_unavailable"
        Phase.IDLE -> false
    }
}
