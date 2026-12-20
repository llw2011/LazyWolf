package local.lazywolf.client.filter

internal enum class PrivacyBlockStatus { INACTIVE, WAITING, BLOCKED }

/** A single bit per restricted UID group. Neither endpoints nor packet contents are passed here. */
internal object PrivacyBlockHits {
    private var active: Session? = null
    private val observers = mutableSetOf<() -> Unit>()

    fun observe(changed: () -> Unit): () -> Unit {
        synchronized(this) { observers.add(changed) }
        return { synchronized(this) { observers.remove(changed) } }
    }

    fun status(uid: Int, packages: Set<String>): PrivacyBlockStatus {
        val revision = synchronized(this) { active?.revision } ?: return PrivacyBlockStatus.INACTIVE
        if (!revision.policy.tracksCurrentGroup(uid, packages)) return PrivacyBlockStatus.INACTIVE
        return synchronized(this) {
            when {
                revision !== active?.revision -> PrivacyBlockStatus.INACTIVE
                revision.hits[uid] == packages -> PrivacyBlockStatus.BLOCKED
                else -> PrivacyBlockStatus.WAITING
            }
        }
    }

    // Subscribers re-read current status. Never call UI code under the state lock.
    private inline fun change(block: () -> Boolean) {
        val notify = synchronized(this) { if (!block()) return else observers.toList() }
        for (callback in notify) try { callback() } catch (_: RuntimeException) { }
    }

    internal class Revision(val policy: AppFilterPolicy, val hits: MutableMap<Int, Set<String>> = mutableMapOf()) {
        val denied: (Int, Array<out String>) -> Unit = { uid, names ->
            change {
                if (active?.revision !== this) return@change false
                val previous = hits[uid]
                if (previous != null && names.size == previous.size && names.all(previous::contains)) return@change false
                val group = names.toSet()
                if (!policy.tracks(uid, group)) return@change false
                hits[uid] = group
                true
            }
        }
    }

    internal class Session(policy: AppFilterPolicy) {
        @Volatile var revision = Revision(policy)
            private set
        private var closed = false
        private var started = false
        val policy get() = revision.policy

        fun activate() = change {
            if (closed || started) return@change false
            started = true
            active?.revision?.hits?.clear()
            active = this
            true
        }

        fun admitsOutbound(uid: Int, home: Boolean): Boolean {
            val current = revision
            return current.policy.admits(uid, home, current.denied)
        }

        fun replace(policy: AppFilterPolicy) = change {
            revision = Revision(policy)
            active === this
        }

        // A reinstall may reuse the same UID and name. Invalidate observations
        // that began before the package broadcast, including outstanding lookups.
        fun packageChanged(uid: Int, name: String?) = change {
            if (active !== this) return@change false
            val before = revision.hits
            val retained = if (uid < 0 && name == null) mutableMapOf()
                else before.filter { (id, group) -> id != uid && name !in group }.toMutableMap()
            revision = Revision(policy, retained)
            true
        }

        fun close() = change {
            closed = true
            revision.hits.clear()
            if (active !== this) return@change false
            active = null
            true
        }
    }
}
