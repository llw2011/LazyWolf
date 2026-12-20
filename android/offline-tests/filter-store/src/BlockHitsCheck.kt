package local.lazywolf.client.filter

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

internal fun checkBlockHits() {
    val target = setOf("example.target")
    val group = setOf("example.group", "example.shared")
    val uid = 10200
    val sharedUid = uid + 1
    val ordinary = uid + 2
    val policy = AppFilterSettings(enabled = true, privacyBlock = target + group)
    val groups = mutableMapOf(uid to target, sharedUid to group, ordinary to setOf("example.ordinary"))
    val current = AppFilterPolicy(policy) { groups[it]?.toTypedArray() }
    var changes = 0
    val unsubscribe = PrivacyBlockHits.observe { changes++ }
    fun status(id: Int, pkgs: Set<String>) = PrivacyBlockHits.status(id, pkgs)
    val waiting = PrivacyBlockStatus.WAITING
    val hit = PrivacyBlockStatus.BLOCKED
    val off = PrivacyBlockStatus.INACTIVE
    check(status(uid, target) == off)
    val session = PrivacyBlockHits.Session(current)
    check(status(uid, target) == off && changes == 0)
    session.activate()
    check(status(uid, target) == waiting && changes == 1)
    check(!current.allows(uid) && !current.privacyAllows(uid) && status(uid, target) == waiting)
    check(!session.admitsOutbound(ordinary, false) && status(ordinary, groups.getValue(ordinary)) == off)
    check(!session.admitsOutbound(-1, false) && !session.admitsOutbound(999, true) && changes == 1)
    check(!session.admitsOutbound(uid + 3, true) && changes == 1)
    check(!session.admitsOutbound(uid, false) && status(uid, target) == hit && changes == 2)
    check(!session.admitsOutbound(uid, true) && changes == 2)
    check(!session.admitsOutbound(sharedUid, true) && status(sharedUid, group) == hit)
    check(status(sharedUid, target) != hit && status(uid, group) != hit)
    session.packageChanged(uid, target.single())
    check(status(uid, target) == waiting && status(sharedUid, group) == hit)
    groups[uid] = target + "example.later"
    check(!session.admitsOutbound(uid, false) && status(uid, target) == off)
    groups[uid] = target
    session.replace(AppFilterPolicy(policy) { throw SecurityException() })
    check(!session.admitsOutbound(uid, true) && status(uid, target) == off && status(sharedUid, group) == off)
    val entered = CountDownLatch(1)
    val release = CountDownLatch(1)
    session.replace(AppFilterPolicy(policy) {
        entered.countDown()
        check(release.await(5, TimeUnit.SECONDS))
        target.toTypedArray()
    })
    val oldLookup = thread { session.admitsOutbound(uid, false) }
    try {
        check(entered.await(5, TimeUnit.SECONDS))
        session.replace(current)
    } finally {
        release.countDown()
        oldLookup.join(5000)
    }
    check(!oldLookup.isAlive && status(uid, target) == waiting)
    val replacement = PrivacyBlockHits.Session(current)
    replacement.activate()
    session.close()
    check(!session.admitsOutbound(uid, false) && status(uid, target) == waiting)
    check(!replacement.admitsOutbound(uid, false) && status(uid, target) == hit)
    val count = changes
    unsubscribe()
    replacement.close()
    check(status(uid, target) == off && changes == count)
    val unsupported = PrivacyBlockHits.Session(current)
    check(!unsupported.admitsOutbound(uid, false) && status(uid, target) == off)
    unsupported.close()
    unsupported.activate()
    check(status(uid, target) == off)
    println("Explicit privacy block feedback passed: outbound attribution, group identity, lifecycle, stale lookup, observer")
}
