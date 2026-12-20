package local.lazywolf.client

/** Catalog addresses only: never accept an arbitrary URI, hostname or Intent from a server. */
internal object ServiceLaunchPolicy {
    enum class Action { HTTP, HTTPS, CHOOSE_WEB, COPY }

    fun action(protocol: String, port: Int): Action = when {
        protocol != "tcp" || port !in 1..65535 -> Action.COPY
        port == 80 -> Action.HTTP
        port == 443 -> Action.HTTPS
        port == 22 || port == 3389 -> Action.COPY
        else -> Action.CHOOSE_WEB
    }

    fun webUrl(address: String, port: Int, protocol: String, secure: Boolean): String? {
        if (action(protocol, port) == Action.COPY) return null
        val parts = address.split('.')
        if (parts.size != 4 || parts.take(3) != listOf("10", "66", "67")) return null
        val host = parts[3].toIntOrNull() ?: return null
        if (host !in 1..254 || parts[3] != host.toString()) return null
        val scheme = if (secure) "https" else "http"
        return "$scheme://$address:$port/"
    }
}
