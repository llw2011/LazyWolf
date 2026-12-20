package local.lazywolf.client.vpn

/** Internal messages never carry claim codes or log profile/key contents. */
internal object NativeWorkerProtocol {
    const val PREPARE = 1
    const val SINK = 2
    const val NETWORK = 3
    const val START = 4
    const val STOP = 5
    const val STATUS = 6
    const val REPLY = 100
    const val EVENT = 101
    const val ID = "id"
    const val EPOCH = "epoch"
    const val ERROR = "error"
    const val VALUE = "value"
    const val ENABLED = "enabled"
    const val PROFILE = "profile"
    const val KEY = "key"
    const val PSK = "psk"
    const val RELAY = "relay"
    const val FORCE_RELAY_TLS = "force_relay_tls"
    const val TUN = "tun"
}

/** Only documented native tunnel codes may cross the process boundary. */
internal object NativeWorkerErrorCodes {
    private val allowed = setOf("running", "fd", "priv", "psk", "psk_mismatch", "profile",
        "name", "loop", "no_endpoint", "tun", "start", "start_network", "endpoint", "network")
    fun sanitize(code: String): String = if (code in allowed) code else ""
}

/** This is an identity/ordering gate, not proof of Android resource cleanup. */
internal object NativeWorkerGate {
    fun accepts(ownerAlive: Boolean, activeEpoch: Long, retired: Boolean, started: Boolean,
                stopping: Boolean, epoch: Long, command: Int): Boolean {
        if (!ownerAlive || epoch <= 0 || retired) return false
        if (activeEpoch == 0L && command != NativeWorkerProtocol.PREPARE) return false
        if (activeEpoch != 0L && activeEpoch != epoch) return false
        if (command == NativeWorkerProtocol.PREPARE && activeEpoch != 0L) return false
        if (command == NativeWorkerProtocol.START && started) return false
        if (stopping && command != NativeWorkerProtocol.STOP) return false
        return command in setOf(NativeWorkerProtocol.PREPARE, NativeWorkerProtocol.SINK,
            NativeWorkerProtocol.NETWORK, NativeWorkerProtocol.START, NativeWorkerProtocol.STOP,
            NativeWorkerProtocol.STATUS)
    }
}
