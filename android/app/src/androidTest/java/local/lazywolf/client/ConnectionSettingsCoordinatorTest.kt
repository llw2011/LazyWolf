@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.test.InstrumentationTestCase
import local.lazywolf.client.storage.ConnectionSettings
import local.lazywolf.client.storage.ProfileEditGate
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.storage.StoredProfile
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Real private storage and serial queue, with a synthetic main-thread VPN gate. */
class ConnectionSettingsCoordinatorTest : InstrumentationTestCase() {
    private lateinit var store: ProfileStore
    private lateinit var saved: StoredProfile
    private lateinit var coordinator: ClaimCoordinator
    private val worker = Executors.newSingleThreadExecutor()
    private val releases = mutableListOf<CountDownLatch>()
    private val gate = Gate()

    override fun setUp() {
        super.setUp()
        store = ProfileStore(instrumentation.targetContext, "test-edit-${UUID.randomUUID()}")
        val private = ByteArray(32) { (it + 17).toByte() }.apply {
            this[0] = (this[0].toInt() and 248).toByte()
            this[31] = (this[31].toInt() and 127 or 64).toByte()
        }
        val json = JSONObject().apply {
            put("schema", 1); put("name", "home"); put("device_name", "Test phone")
            put("address", "10.66.66.4/32"); put("mtu", 1420)
            put("server_public_key", Base64.getEncoder().encodeToString(ByteArray(32) { 7 }))
            put("preshared_key", true); put("allowed_ips", JSONArray().put("10.66.67.0/24"))
            put("persistent_keepalive", 25); put("endpoints", JSONArray().put("127.0.0.1:51888"))
        }.toString()
        saved = store.save(json, private, ByteArray(32) { (it + 93).toByte() })
        onMain { coordinator = ClaimCoordinator(store, worker) }
        awaitState { it.phase == ClaimCoordinator.Phase.SAVED }
    }

    override fun tearDown() {
        try {
            releases.forEach { it.countDown() }
            if (::coordinator.isInitialized) {
                awaitState { !it.updatingSettings && it.phase != ClaimCoordinator.Phase.LOADING }
                onMain { coordinator.close() }
            }
            worker.shutdown()
            assertTrue(worker.awaitTermination(10, TimeUnit.SECONDS))
            if (::store.isInitialized) store.delete()
        } finally { super.tearDown() }
    }

    fun testSaveIsSingleFlightAndCannotBeDeletedWhilePending() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1).also { releases += it }
        worker.execute { entered.countDown(); check(release.await(10, TimeUnit.SECONDS)) }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        val settings = ConnectionSettings(listOf("192.0.2.1:51888"), "192.0.2.53:53")
        onMain {
            repeat(12) { coordinator.updateSettings(saved, settings, gate) }
            coordinator.deleteSaved()
        }
        assertTrue(awaitState { true }.updatingSettings)
        assertEquals(1, gate.acquires)
        assertEquals(0, gate.releases)
        release.countDown()
        val next = awaitState { !it.updatingSettings && it.saved?.endpoint == "192.0.2.1:51888" }
        assertNull(next.settingsError)
        assertEquals(next.saved, store.load())
        assertEquals(1, gate.releases)
    }

    fun testActiveVpnRejectsSaveWithoutTouchingStorage() {
        gate.allowed = false
        val original = store.recordFile.readBytes()
        val result = awaitState(action = {
            coordinator.updateSettings(saved, ConnectionSettings(listOf("192.0.2.1:51888"), ""), gate)
        }) { it.settingsError == "vpn_active" }
        assertFalse(result.updatingSettings)
        assertEquals(saved, result.saved)
        assertTrue(original.contentEquals(store.recordFile.readBytes()))
        assertEquals(0, gate.releases)
    }

    fun testFailedValidationReleasesEditGateAndLeavesConnectionUsable() {
        val original = store.recordFile.readBytes()
        val rejected = awaitState(action = {
            coordinator.updateSettings(saved, ConnectionSettings(emptyList(), ""), gate)
        }) { !it.updatingSettings && it.settingsError != null }
        assertEquals("storage_invalid_settings", rejected.settingsError)
        assertEquals(saved, rejected.saved)
        assertTrue(original.contentEquals(store.recordFile.readBytes()))
        assertEquals(1, gate.releases)
        val next = awaitState(action = {
            coordinator.updateSettings(saved, ConnectionSettings(listOf("192.0.2.2:51888"), ""), gate)
        }) { !it.updatingSettings && it.saved?.endpoint == "192.0.2.2:51888" }
        assertNull(next.settingsError)
        assertEquals(2, gate.releases)
    }

    fun testDeletionKeepsProfileWhenStopIsNotConfirmed() {
        val deleteGate = DeleteGate()
        val original = store.recordFile.readBytes()
        onMain {
            coordinator.deleteSavedAfterDisconnect(deleteGate)
            coordinator.deleteSavedAfterDisconnect(deleteGate)
        }
        assertEquals(1, deleteGate.requests)
        assertTrue(awaitState { it.deletingConnection }.deletingConnection)
        assertTrue(original.contentEquals(store.recordFile.readBytes()))
        val blocked = awaitState(action = { deleteGate.deliver(false) }) { it.deleteBlocked }
        assertFalse(blocked.deletingConnection)
        assertEquals(saved, blocked.saved)
        assertEquals(0, deleteGate.releases)
        assertTrue(original.contentEquals(store.recordFile.readBytes()))
    }

    fun testDeletionHoldsReservationUntilStorageCompletes() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1).also { releases += it }
        worker.execute { entered.countDown(); check(release.await(10, TimeUnit.SECONDS)) }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        val deleteGate = DeleteGate()
        onMain { coordinator.deleteSavedAfterDisconnect(deleteGate); deleteGate.deliver(true) }
        assertTrue(awaitState { it.deletingConnection }.deletingConnection)
        assertEquals(0, deleteGate.releases)
        assertNotNull(store.load())
        release.countDown()
        awaitState { it.phase == ClaimCoordinator.Phase.EMPTY }
        assertEquals(1, deleteGate.releases)
        assertEquals(1, deleteGate.clears)
        assertNull(store.load())
    }

    fun testDeletionReleasesReservationWhenWorkerRejects() {
        worker.shutdown()
        assertTrue(worker.awaitTermination(10, TimeUnit.SECONDS))
        val deleteGate = DeleteGate()
        val blocked = awaitState(action = {
            coordinator.deleteSavedAfterDisconnect(deleteGate)
            deleteGate.deliver(true)
        }) { it.deleteBlocked }
        assertFalse(blocked.deletingConnection)
        assertEquals(1, deleteGate.releases)
        assertEquals(0, deleteGate.clears)
        assertNotNull(store.load())
    }

    private fun awaitState(action: () -> Unit = {}, ready: (ClaimCoordinator.State) -> Boolean): ClaimCoordinator.State {
        val signal = CountDownLatch(1)
        val result = AtomicReference<ClaimCoordinator.State?>()
        val observer: (ClaimCoordinator.State) -> Unit = { if (ready(it)) { result.compareAndSet(null, it); signal.countDown() } }
        try {
            onMain { action(); coordinator.observe(observer) }
            assertTrue("settings coordinator did not settle", signal.await(10, TimeUnit.SECONDS))
            onMain { }
            return result.get() ?: throw AssertionError("settings state is missing")
        } finally { onMain { coordinator.removeObserver(observer) } }
    }

    private fun onMain(action: () -> Unit) {
        var failure: Throwable? = null
        instrumentation.runOnMainSync { try { action() } catch (error: Throwable) { failure = error } }
        failure?.let { throw it }
    }

    private class Gate : ProfileEditGate {
        var allowed = true
        var acquires = 0
        var releases = 0
        override fun beginProfileEdit(): Boolean { acquires++; return allowed }
        override fun endProfileEdit() { releases++ }
    }

    private class DeleteGate : ProfileDeleteGate {
        var requests = 0
        var releases = 0
        var clears = 0
        private var callback: ((Boolean) -> Unit)? = null
        override fun disconnectForDeletion(onReady: (Boolean) -> Unit) { requests++; callback = onReady }
        fun deliver(success: Boolean) { val ready = checkNotNull(callback); callback = null; ready(success) }
        override fun endProfileEdit() { releases++ }
        override fun clearSessionDetails() { clears++ }
    }
}
