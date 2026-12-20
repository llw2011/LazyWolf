package local.lazywolf.client.vpn

import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Standalone JVM policy test; never constructs Android storage or starts VPN. */
object DesiredConnectionJournalPolicyCheck {
    private var count = 0
    private fun checkIt(condition: Boolean, message: String) {
        count++
        check(condition) { message }
    }

    private class Fake : DesiredConnectionJournal.Storage {
        var value = DesiredConnectionJournal.FIRST_INSTALL
        var failRead = false
        var failWrite = false
        var partialWrite = false
        var corruptAfterWrite = false
        var ambiguous = false
        var loseAmbiguityOnFailure = false
        override fun read(): DesiredConnectionJournal.Record {
            if (failRead) throw IllegalStateException("synthetic")
            if (ambiguous) return DesiredConnectionJournal.UNKNOWN
            return value
        }
        override fun write(record: DesiredConnectionJournal.Record): Boolean {
            if (partialWrite) { value = record; return false }
            if (failWrite) {
                if (loseAmbiguityOnFailure) ambiguous = false
                return false
            }
            if (ambiguous && record.desired == DesiredConnectionJournal.Desired.ACTIVE) return false
            ambiguous = false
            value = if (corruptAfterWrite) DesiredConnectionJournal.UNKNOWN else record
            return true
        }
    }

    private fun applied(result: DesiredConnectionJournal.Result): DesiredConnectionJournal.Record =
        (result as? DesiredConnectionJournal.Result.Applied)?.record ?: error("expected applied")

    /** Bug 6: a fresh process ends only the ACTIVE generation it read; anything newer stands. */
    private fun deadSessionAfterProcessDeath() {
        val dead = UUID.randomUUID()
        val store = Fake().apply { value = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, dead) }
        val journal = DesiredConnectionJournal(store)
        val ended = applied(journal.endDeadSession(dead))
        checkIt(ended.desired == DesiredConnectionJournal.Desired.REVOKED && ended.generation != dead, "dead session ended as REVOKED")
        checkIt(store.value == ended, "dead session end persisted")
        checkIt(journal.endDeadSession(dead) == DesiredConnectionJournal.Result.Stale, "repeated end is stale")
        val system = applied(journal.systemAlwaysOnConnect())
        checkIt(system.desired == DesiredConnectionJournal.Desired.ACTIVE && system.generation != dead,
            "system start after the end records a new ACTIVE")
        checkIt(journal.endDeadSession(dead) == DesiredConnectionJournal.Result.Stale && store.value == system,
            "late end cannot fence a newer ACTIVE")
        for (initial in listOf(DesiredConnectionJournal.Desired.STOPPED, DesiredConnectionJournal.Desired.REVOKED)) {
            val record = DesiredConnectionJournal.Record(initial, UUID.randomUUID())
            val untouched = Fake().apply { value = record }
            checkIt(DesiredConnectionJournal(untouched).endDeadSession(record.generation!!) == DesiredConnectionJournal.Result.Stale &&
                untouched.value == record, "$initial is left untouched")
        }
        val unreadable = Fake().apply { failRead = true }
        checkIt(DesiredConnectionJournal(unreadable).endDeadSession(dead) == DesiredConnectionJournal.Result.Uncertain &&
            unreadable.value == DesiredConnectionJournal.FIRST_INSTALL, "UNKNOWN is never rewritten")
        val failing = Fake().apply { value = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, dead); failWrite = true }
        checkIt(DesiredConnectionJournal(failing).endDeadSession(dead) == DesiredConnectionJournal.Result.Uncertain,
            "failed end write is uncertain")
    }

    private fun savedOnlySurvivesSystemDeliveries() {
        val storage = Fake()
        val saved = applied(DesiredConnectionJournal(storage).saveOnly())
        checkIt(saved.desired == DesiredConnectionJournal.Desired.SAVED_ONLY, "saved without connection")
        val cold = DesiredConnectionJournal(storage)
        checkIt(cold.systemAlwaysOnConnect() == DesiredConnectionJournal.Result.Stale, "boot cannot override save only")
        checkIt(applied(cold.explicitStop()) == saved, "delete reservation must not clear save only")
        checkIt(applied(cold.revokeCurrent()) == saved, "late revoke preserves save only")
        checkIt(cold.endDeadSession(saved.generation!!) == DesiredConnectionJournal.Result.Stale, "no dead active session")
        val active = applied(cold.explicitConnect())
        checkIt(active.desired == DesiredConnectionJournal.Desired.ACTIVE, "manual connect releases save only")
        checkIt(cold.saveOnly() == DesiredConnectionJournal.Result.Stale, "never interrupt an active tunnel")
        checkIt(cold.read() == active, "active generation unchanged")
        val broken = Fake().apply { failWrite = true }
        checkIt(DesiredConnectionJournal(broken).saveOnly() == DesiredConnectionJournal.Result.Uncertain, "failed save must block claim")
    }

    @JvmStatic fun main(args: Array<String>) {
        savedOnlySurvivesSystemDeliveries()
        val store = Fake()
        val journal = DesiredConnectionJournal(store)
        checkIt(journal.read() == DesiredConnectionJournal.FIRST_INSTALL, "initial state")
        val first = applied(journal.explicitConnect())
        checkIt(first.desired == DesiredConnectionJournal.Desired.ACTIVE && first.generation != null, "first connect")
        val stopped = applied(journal.explicitStop())
        checkIt(stopped.desired == DesiredConnectionJournal.Desired.STOPPED && stopped.generation != first.generation, "stop")
        checkIt(journal.stopIfCurrent(first.generation!!) == DesiredConnectionJournal.Result.Stale, "stale stop")
        checkIt(journal.read() == stopped, "stale stop did not mutate")
        val second = applied(journal.explicitConnect())
        checkIt(second.desired == DesiredConnectionJournal.Desired.ACTIVE && second.generation != stopped.generation, "explicit reconnect")
        checkIt(journal.stopIfCurrent(first.generation) == DesiredConnectionJournal.Result.Stale, "old notification cannot stop new connect")
        val revoked = applied(journal.revokeCurrent())
        checkIt(revoked.desired == DesiredConnectionJournal.Desired.REVOKED && revoked.generation != second.generation, "revoke")
        checkIt(journal.stopIfCurrent(second.generation!!) == DesiredConnectionJournal.Result.Stale, "revoked old notification")
        val third = applied(journal.explicitConnect())
        checkIt(third.desired == DesiredConnectionJournal.Desired.ACTIVE && third.generation != revoked.generation, "explicit reauthorization")
        checkIt(applied(journal.stopIfCurrent(third.generation!!)).desired == DesiredConnectionJournal.Desired.STOPPED, "owned stop")

        val system = Fake()
        val systemJournal = DesiredConnectionJournal(system)
        val boot = applied(systemJournal.systemAlwaysOnConnect())
        checkIt(boot.desired == DesiredConnectionJournal.Desired.ACTIVE && boot.generation != null, "system always-on from first install")
        checkIt(applied(systemJournal.systemAlwaysOnConnect()) == boot, "system always-on keeps current ACTIVE generation")
        val userStop = applied(systemJournal.explicitStop())
        val afterStop = applied(systemJournal.systemAlwaysOnConnect())
        checkIt(afterStop.desired == DesiredConnectionJournal.Desired.ACTIVE && afterStop.generation != userStop.generation, "system always-on after STOPPED")
        checkIt(systemJournal.stopIfCurrent(boot.generation!!) == DesiredConnectionJournal.Result.Stale, "pre-stop action cannot stop system session")
        val sysRevoked = applied(systemJournal.revokeCurrent())
        checkIt(applied(systemJournal.systemAlwaysOnConnect()).generation != sysRevoked.generation, "system always-on after REVOKED")
        system.ambiguous = true
        checkIt(systemJournal.systemAlwaysOnConnect() == DesiredConnectionJournal.Result.Uncertain, "system always-on never overrides UNKNOWN")
        system.ambiguous = false
        val sysFail = Fake().apply { failWrite = true }
        checkIt(DesiredConnectionJournal(sysFail).systemAlwaysOnConnect() == DesiredConnectionJournal.Result.Uncertain, "failed system ACTIVE write uncertain")

        val failed = Fake()
        val failureJournal = DesiredConnectionJournal(failed)
        val old = applied(failureJournal.explicitConnect())
        failed.failWrite = true
        checkIt(failureJournal.explicitStop() == DesiredConnectionJournal.Result.Uncertain, "failed STOP")
        checkIt(failureJournal.read().desired == DesiredConnectionJournal.Desired.UNKNOWN, "failed STOP fences reads")
        checkIt(failureJournal.explicitConnect() == DesiredConnectionJournal.Result.Uncertain, "failed STOP fences connect")
        checkIt(failed.value == old, "failed STOP can leave old ACTIVE on disk")
        val cold = DesiredConnectionJournal(failed)
        checkIt(cold.read() == old, "cold process cannot infer failed prior STOP")
        failed.failWrite = false
        checkIt(applied(failureJournal.explicitStop()).desired == DesiredConnectionJournal.Desired.STOPPED, "explicit stop retries")
        checkIt(applied(failureJournal.explicitConnect()).desired == DesiredConnectionJournal.Desired.ACTIVE, "reconnect after verified stop")

        val partial = Fake()
        val partialJournal = DesiredConnectionJournal(partial)
        partial.partialWrite = true
        checkIt(partialJournal.explicitConnect() == DesiredConnectionJournal.Result.Uncertain, "partially committed ACTIVE is uncertain")
        checkIt(partialJournal.read().desired == DesiredConnectionJournal.Desired.UNKNOWN, "partial write fences")
        checkIt(partialJournal.explicitConnect() == DesiredConnectionJournal.Result.Uncertain, "no automatic retry")
        partial.partialWrite = false
        checkIt(applied(partialJournal.explicitStop()).desired == DesiredConnectionJournal.Desired.STOPPED, "repair to stopped")

        val corrupted = Fake()
        corrupted.value = DesiredConnectionJournal.UNKNOWN
        val bad = DesiredConnectionJournal(corrupted)
        checkIt(bad.read().desired == DesiredConnectionJournal.Desired.UNKNOWN, "corrupt read")
        checkIt(bad.explicitConnect() == DesiredConnectionJournal.Result.Uncertain, "corrupt blocks start")
        checkIt(applied(bad.revokeCurrent()).desired == DesiredConnectionJournal.Desired.REVOKED, "verified revoke can fail closed")
        val unreadable = Fake().apply { failRead = true }
        val io = DesiredConnectionJournal(unreadable)
        checkIt(io.read().desired == DesiredConnectionJournal.Desired.UNKNOWN, "IO error")
        checkIt(io.explicitConnect() == DesiredConnectionJournal.Result.Uncertain, "IO error blocks start")
        unreadable.failRead = false
        checkIt(applied(io.explicitStop()).desired == DesiredConnectionJournal.Desired.STOPPED, "IO repair requires stop")

        val ambiguity = Fake().apply {
            value = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID())
            ambiguous = true
        }
        val repaired = DesiredConnectionJournal(ambiguity)
        checkIt(repaired.read().desired == DesiredConnectionJournal.Desired.UNKNOWN, "sidecar state is unknown")
        checkIt(repaired.explicitConnect() == DesiredConnectionJournal.Result.Uncertain, "sidecar rejects ACTIVE")
        checkIt(applied(repaired.explicitStop()).desired == DesiredConnectionJournal.Desired.STOPPED, "explicit STOP repairs")
        checkIt(!ambiguity.ambiguous && repaired.read().desired == DesiredConnectionJournal.Desired.STOPPED, "repaired STOP verified")
        ambiguity.ambiguous = true
        checkIt(applied(repaired.revokeCurrent()).desired == DesiredConnectionJournal.Desired.REVOKED, "trusted revoke repairs")
        val unsafeCold = Fake().apply {
            value = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID())
            ambiguous = true; failWrite = true; loseAmbiguityOnFailure = true
        }
        val beforeDeath = DesiredConnectionJournal(unsafeCold)
        checkIt(beforeDeath.explicitStop() == DesiredConnectionJournal.Result.Uncertain, "failed repair unconfirmed")
        checkIt(beforeDeath.read().desired == DesiredConnectionJournal.Desired.UNKNOWN, "live process remains fenced")
        checkIt(DesiredConnectionJournal(unsafeCold).read().desired == DesiredConnectionJournal.Desired.ACTIVE,
            "failed repair may leave old ACTIVE after restart; no UNKNOWN guarantee")

        val mismatch = Fake().apply { corruptAfterWrite = true }
        val verify = DesiredConnectionJournal(mismatch)
        checkIt(verify.explicitConnect() == DesiredConnectionJournal.Result.Uncertain, "readback mismatch")
        checkIt(verify.read().desired == DesiredConnectionJournal.Desired.UNKNOWN, "mismatch remains fenced")
        val repeated = UUID.fromString("c0888574-d5b1-4022-b89b-812300000000")
        val collision = DesiredConnectionJournal(Fake()) { repeated }
        applied(collision.explicitConnect())
        checkIt(collision.explicitStop() == DesiredConnectionJournal.Result.Uncertain, "reused generation rejected")
        val coldCollisionStore = Fake().apply {
            value = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, repeated)
        }
        val coldCollision = DesiredConnectionJournal(coldCollisionStore) { repeated }
        checkIt(coldCollision.explicitStop() == DesiredConnectionJournal.Result.Uncertain, "cold stop reusing disk generation rejected")
        checkIt(coldCollisionStore.value.desired == DesiredConnectionJournal.Desired.ACTIVE, "collision never overwrites")

        val concurrentStore = Fake()
        val concurrent = DesiredConnectionJournal(concurrentStore)
        val original = applied(concurrent.explicitConnect())
        val entered = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        val stop = AtomicReference<DesiredConnectionJournal.Result>()
        val stale = AtomicReference<DesiredConnectionJournal.Result>()
        try {
            val one = pool.submit { entered.await(); stop.set(concurrent.explicitStop()) }
            val two = pool.submit { entered.await(); stale.set(concurrent.stopIfCurrent(original.generation!!)) }
            entered.countDown()
            one.get(5, TimeUnit.SECONDS); two.get(5, TimeUnit.SECONDS)
            checkIt(stop.get() is DesiredConnectionJournal.Result.Applied, "explicit stop serialized")
            checkIt(stale.get() is DesiredConnectionJournal.Result.Applied || stale.get() == DesiredConnectionJournal.Result.Stale, "stale event serialized")
            checkIt(concurrent.read().desired == DesiredConnectionJournal.Desired.STOPPED, "interleaved stops stay stopped")
        } finally { pool.shutdownNow() }
        deadSessionAfterProcessDeath()
        println("PASS DesiredConnectionJournalPolicyCheck: $count assertions")
    }
}
