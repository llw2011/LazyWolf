package local.lazywolf.client.vpn

/** Standalone JVM contract; Android Binder and fd behavior require separate tests. */
object NativeWorkerGateCheck {
    @JvmStatic fun main(args: Array<String>) {
        var count = 0
        fun expect(value: Boolean) { count++; check(value) { "worker gate assertion $count" } }
        fun gate(active: Long, retired: Boolean, started: Boolean, stopping: Boolean,
                 epoch: Long, command: Int, alive: Boolean = true) =
            NativeWorkerGate.accepts(alive, active, retired, started, stopping, epoch, command)
        val p = NativeWorkerProtocol.PREPARE
        val s = NativeWorkerProtocol.START
        val x = NativeWorkerProtocol.STOP
        expect(gate(0, false, false, false, 1, p))
        expect(!gate(0, false, false, false, 1, s))
        expect(!gate(0, false, false, false, 1, x))
        expect(!gate(0, false, false, false, 0, p))
        expect(!gate(0, false, false, false, 1, p, false))
        // PREPARE(A), START(A), duplicate START, STOP(A).
        expect(!gate(1, false, false, false, 1, p))
        expect(gate(1, false, false, false, 1, s))
        expect(!gate(1, false, true, false, 1, s))
        expect(gate(1, false, true, false, 1, x))
        // Failed STOP keeps epoch fenced; only same-epoch STOP may retry.
        expect(!gate(1, false, true, true, 1, s))
        expect(!gate(1, false, true, true, 2, p))
        expect(gate(1, false, true, true, 1, x))
        // Successful STOP retires A; PREPARE(B) is now allowed.
        expect(!gate(0, true, false, false, 1, p))
        expect(!gate(0, true, false, false, 1, s))
        expect(gate(0, false, false, false, 2, p))
        expect(gate(2, false, false, false, 2, s))
        expect(!gate(2, false, true, false, 1, x))
        expect(!gate(2, false, false, false, 2, 999))
        expect(NativeWorkerErrorCodes.sanitize("start_network") == "start_network")
        expect(NativeWorkerErrorCodes.sanitize("endpoint/secret").isEmpty())
        println("PASS NativeWorkerGateCheck: $count assertions")
    }
}
