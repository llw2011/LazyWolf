package local.lazywolf.client.vpn

/** Only the shared native worker queue may acquire or retire; watchdogs may poison concurrently. */
internal class NativeRuntimeOwnership<T : Any> {
    private val lock = Any()
    private var owner: T? = null
    private var poisoned = false

    fun acquire(candidate: T, cleanupPrevious: (T) -> Boolean): Boolean {
        val previous = synchronized(lock) {
            if (poisoned) return false
            if (owner === candidate) return true
            if (owner == null) { owner = candidate; return true }
            owner!!
        }
        val clean = cleanupPrevious(previous)
        return synchronized(lock) {
            if (!clean) poisoned = true
            if (!clean || poisoned || owner !== previous) false
            else { owner = candidate; true }
        }
    }

    fun retire(candidate: T, cleanup: () -> Boolean): Boolean {
        synchronized(lock) { if (owner !== candidate) return true }
        val clean = cleanup()
        return synchronized(lock) {
            if (!clean) poisoned = true
            if (!clean || poisoned || owner !== candidate) false
            else { owner = null; true }
        }
    }

    /** Atomically stop later acquisitions before a stuck owner's process is terminated. */
    fun poisonIfOwner(candidate: T): Boolean = synchronized(lock) {
        if (owner !== candidate) false else { poisoned = true; true }
    }
}
