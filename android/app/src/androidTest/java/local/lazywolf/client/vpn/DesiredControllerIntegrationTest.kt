@file:Suppress("DEPRECATION")

package local.lazywolf.client.vpn

import android.content.ComponentName
import android.content.ContextWrapper
import android.content.Intent
import android.net.Network
import android.os.ParcelFileDescriptor
import android.test.InstrumentationTestCase
import local.lazywolf.client.storage.ProfileStore
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64
import java.util.Collections
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Actual VpnController with injected intent storage and fake service, host and
 * backend. It never starts a system VpnService or connects to a network.
 */
class DesiredControllerIntegrationTest : InstrumentationTestCase() {
    private lateinit var profileStore: ProfileStore
    private lateinit var worker: ExecutorService
    private lateinit var journalWorker: ExecutorService
    private lateinit var storage: FakeStorage
    private lateinit var backend: FakeBackend
    private lateinit var controller: VpnController
    private val requests = Collections.synchronizedList(mutableListOf<Intent>())
    private val hosts = mutableListOf<FakeHost>()
    private val extraJournalWorkers = mutableListOf<ExecutorService>()
    private lateinit var fakeContext: ContextWrapper

    override fun setUp() {
        super.setUp()
        profileStore = ProfileStore(instrumentation.targetContext, "desired-test-${UUID.randomUUID()}")
        profileStore.save(profile(), privateKey(), ByteArray(32) { (it + 93).toByte() })
        worker = Executors.newSingleThreadExecutor()
        journalWorker = Executors.newSingleThreadExecutor()
        storage = FakeStorage()
        backend = FakeBackend()
        fakeContext = object : ContextWrapper(instrumentation.targetContext) {
            override fun startForegroundService(service: Intent): ComponentName {
                requests += Intent(service)
                return ComponentName(this, LwVpnService::class.java)
            }
        }
        controller = newController(storage, journalWorker)
    }

    override fun tearDown() {
        try {
            if (::storage.isInitialized) { storage.failStop = false; storage.releaseActive.countDown() }
            if (::controller.isInitialized) {
                val stopped = CountDownLatch(1)
                onMain { controller.disconnect { stopped.countDown() } }
                // Some assertions deliberately leave a pending modelled service delivery.
                // Never wait indefinitely or claim cleanup when no callback arrives.
                stopped.await(5, TimeUnit.SECONDS)
            }
        } finally {
            if (::journalWorker.isInitialized) stopExecutor(journalWorker)
            extraJournalWorkers.forEach(::stopExecutor)
            if (::worker.isInitialized) stopExecutor(worker)
            hosts.forEach { it.closeFixtures() }
            if (::backend.isInitialized) backend.closeOwned()
            if (::profileStore.isInitialized) profileStore.delete()
            super.tearDown()
        }
    }

    fun testSaveOnlyBlocksColdSystemAndStickyStartsUntilExplicitConnect() {
        val saved = CountDownLatch(1)
        onMain {
            controller.prepareSaveOnly { if (it) saved.countDown() }
            assertFalse(controller.acceptsStartCommand(null, false, systemAlwaysOn = true))
        }
        assertTrue("save-only was not recorded", saved.await(5, TimeUnit.SECONDS))
        assertEquals(DesiredConnectionJournal.Desired.SAVED_ONLY, storage.value.desired)
        controller = newController(storage, journalWorker)
        onMain {
            controller.reconcileEndedSession({ true }, { true })
            assertFalse(controller.acceptsStartCommand(null, false))
            assertFalse(controller.acceptsStartCommand(null, false, systemAlwaysOn = true))
            assertFalse(controller.acceptsStartCommand(AppStartCommand("old", 1), true))
            controller.startSystemAlwaysOn(newHost())
            controller.start(newHost(), compatibleDelivery = true)
        }
        assertEquals(0, requests.size)
        assertEquals(0, backend.starts.get())
        startCurrentSession()
    }

    fun testServerDenialStopsOnceAndBlocksRecoveryUntilSuccessfulRecheck() {
        startCurrentSession()
        val original = command(requests.single())
        awaitDenied {
            controller.authorizationDenied()
            controller.authorizationDenied()
            assertFalse(controller.acceptsStartCommand(null, false, systemAlwaysOn = true))
            assertFalse(controller.acceptsStartCommand(null, false))
        }
        assertEquals(1, backend.stops.get())
        assertEquals(DesiredConnectionJournal.Desired.STOPPED, storage.value.desired)
        onMain {
            assertFalse(controller.acceptsStartCommand(original, true))
            assertFalse(controller.acceptsStartCommand(null, false, systemAlwaysOn = true))
            controller.connect()
            assertFalse(controller.awaitingAppStart())
            controller.authorizationRestored()
            assertFalse("recheck connected without consent", controller.awaitingAppStart())
            controller.connect()
        }
        assertTrue(waitForRequests(2))
        onMain {
            assertFalse(controller.acceptsStartCommand(original, true))
            assertTrue(controller.acceptsStartCommand(command(requests[1]), true))
            controller.start(newHost())
        }
        assertTrue(backend.secondStarted.await(5, TimeUnit.SECONDS))
    }

    fun testServerDenialWithdrawsUndeliveredForegroundRequest() {
        onMain { controller.connect() }
        assertTrue(waitForRequests(1))
        val issued = command(requests.single())
        awaitDenied { controller.authorizationDenied() }
        onMain {
            assertFalse(controller.awaitingAppStart())
            assertFalse(controller.keepStickyAfterRejectedStart())
            assertFalse(controller.acceptsStartCommand(issued, true))
            controller.authorizationRestored()
            assertFalse(controller.acceptsStartCommand(issued, true))
        }
        assertEquals(0, backend.starts.get())
    }

    fun testColdSystemStartSeesDurableDenialBeforeTunAndAllowsLocalDeletion() {
        val saved = requireNotNull(profileStore.load())
        assertTrue(profileStore.setAccessDenied(saved.profileJson, true))
        val host = newHost()
        awaitDenied { controller.startSystemAlwaysOn(host) }
        assertEquals(0, host.tunOpens.get())
        assertEquals(0, backend.starts.get())
        assertEquals(DesiredConnectionJournal.Desired.STOPPED, storage.value.desired)
        val reserved = CountDownLatch(1)
        onMain { controller.disconnectForDeletion { if (it) reserved.countDown() } }
        assertTrue("denial prevented local removal", reserved.await(5, TimeUnit.SECONDS))
        profileStore.delete()
        onMain { controller.clearSessionDetails(); controller.endProfileEdit() }
        profileStore.save(profile(), privateKey(), ByteArray(32) { (it + 93).toByte() })
        startCurrentSession()
    }

    private fun awaitDenied(action: () -> Unit) {
        val terminal = CountDownLatch(1)
        val observer: (VpnState) -> Unit = {
            if (it.phase == VpnState.Phase.ERROR && it.errorCode == "device_unauthorized") terminal.countDown()
        }
        try {
            onMain { controller.observe(observer); action() }
            assertTrue("server denial never completed", terminal.await(5, TimeUnit.SECONDS))
        } finally {
            onMain { controller.removeObserver(observer) }
        }
    }

    fun testStopFencesBlockedActiveCommitBeforeAnyServiceLaunch() {
        storage.blockActive = true
        val stopped = CountDownLatch(1)
        onMain { controller.connect() }
        assertTrue("ACTIVE write did not begin", storage.enteredActive.await(5, TimeUnit.SECONDS))
        onMain {
            controller.disconnect { stopped.countDown() }
            assertFalse("unmarked delivery bypassed immediate stop fence", controller.acceptsStartCommand(null, false))
        }
        assertEquals(0, requests.size)
        assertEquals("stop completed before journal write", 1L, stopped.count)
        storage.releaseActive.countDown()
        assertTrue("STOP did not complete", stopped.await(5, TimeUnit.SECONDS))
        assertEquals(DesiredConnectionJournal.Desired.STOPPED, storage.value.desired)
        assertEquals("cancelled connect launched service", 0, requests.size)
    }

    fun testStopWriteFailureCleansBackendButNeverReportsSuccess() {
        startCurrentSession()
        storage.failStop = true
        val stopped = CountDownLatch(1)
        val failed = CountDownLatch(1)
        val observer: (VpnState) -> Unit = {
            if (it.phase == VpnState.Phase.ERROR && it.errorCode == "vpn_cleanup") failed.countDown()
        }
        try {
            onMain { controller.observe(observer); controller.disconnect { stopped.countDown() } }
            assertTrue("backend cleanup did not run", backend.stopped.await(5, TimeUnit.SECONDS))
            assertTrue("journal failure was not surfaced", failed.await(5, TimeUnit.SECONDS))
            assertEquals("failed STOP was reported as completed", 1L, stopped.count)
            assertEquals(1, backend.stops.get())
            onMain { assertFalse(controller.acceptsStartCommand(null, false)) }
        } finally { onMain { controller.removeObserver(observer) } }
    }

    fun testColdStoppedActiveAndUnknownAreDistinct() {
        val active = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID())
        val records = listOf(DesiredConnectionJournal.FIRST_INSTALL, active, DesiredConnectionJournal.UNKNOWN)
        val observed = mutableListOf<VpnState>()
        val accepted = mutableListOf<Boolean>()
        for (record in records) {
            val executor = Executors.newSingleThreadExecutor().also { extraJournalWorkers += it }
            val cold = newController(FakeStorage(record), executor)
            onMain {
                cold.observe { observed += it }
                accepted += cold.acceptsStartCommand(null, false)
            }
        }
        assertEquals(listOf(
            VpnState(VpnState.Phase.STOPPED),
            VpnState(VpnState.Phase.ERROR, "vpn_interrupted"),
            VpnState(VpnState.Phase.ERROR, "vpn_cleanup")
        ), observed)
        assertEquals(listOf(false, true, false), accepted)
        assertEquals("cold gate alone requested a service", 0, requests.size)
        // This is only the controller gate. No actual Android owner or VPN authorization was checked.
    }

    fun testOldTokenRejectedAfterStopAndNewExplicitConnect() {
        startCurrentSession()
        val old = command(requests[0])
        val stopped = CountDownLatch(1)
        onMain { controller.disconnect { stopped.countDown() } }
        assertTrue("first session did not stop", stopped.await(5, TimeUnit.SECONDS))
        onMain {
            assertFalse(controller.acceptsStartCommand(old, true))
            assertFalse(controller.acceptsStartCommand(null, false))
            controller.connect()
        }
        assertTrue("new explicit connect did not request service", waitForRequests(2))
        val fresh = command(requests[1])
        onMain {
            assertFalse("old process token became valid", controller.acceptsStartCommand(old, true))
            assertTrue("new explicit token was rejected", controller.acceptsStartCommand(fresh, true))
            controller.start(newHost())
        }
        assertTrue("new backend start not reached", backend.secondStarted.await(5, TimeUnit.SECONDS))
    }

    private fun startCurrentSession() {
        onMain { controller.connect() }
        assertTrue("explicit connect did not request service", waitForRequests(1))
        val command = command(requests[0])
        onMain {
            assertTrue(controller.acceptsStartCommand(command, true))
            controller.start(newHost())
        }
        assertTrue("fake backend did not start", backend.firstStarted.await(5, TimeUnit.SECONDS))
    }

    private fun waitForRequests(count: Int): Boolean {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < deadline) {
            if (requests.size >= count) return true
            Thread.sleep(10)
        }
        return false
    }

    private fun command(intent: Intent) = AppStartCommand(
        requireNotNull(intent.getStringExtra(LwVpnService.EXTRA_PROCESS)),
        intent.getLongExtra(LwVpnService.EXTRA_SEQUENCE, -1)
    )

    private fun newController(source: FakeStorage, executor: ExecutorService): VpnController =
        VpnController(fakeContext, profileStore, worker, backend).also {
            it.journalOverride = DesiredConnectionJournal(source)
            it.journalExecutor.shutdown()
            it.journalExecutor = executor
        }

    private fun newHost(): FakeHost = FakeHost().also { hosts += it }
    private fun onMain(block: () -> Unit) {
        val error = AtomicReference<Throwable?>()
        instrumentation.runOnMainSync { try { block() } catch (t: Throwable) { error.set(t) } }
        error.get()?.let { throw it }
    }
    private fun stopExecutor(executor: ExecutorService) {
        executor.shutdown()
        if (!executor.awaitTermination(5, TimeUnit.SECONDS)) executor.shutdownNow()
    }

    private class FakeStorage(initial: DesiredConnectionJournal.Record = DesiredConnectionJournal.FIRST_INSTALL) :
        DesiredConnectionJournal.Storage {
        @Volatile var value = initial
        @Volatile var blockActive = false
        @Volatile var failStop = false
        val enteredActive = CountDownLatch(1)
        val releaseActive = CountDownLatch(1)
        override fun read() = value
        override fun write(record: DesiredConnectionJournal.Record): Boolean {
            if (record.desired == DesiredConnectionJournal.Desired.ACTIVE && blockActive) {
                enteredActive.countDown()
                if (!releaseActive.await(8, TimeUnit.SECONDS)) return false
            }
            if (record.desired == DesiredConnectionJournal.Desired.STOPPED && failStop) return false
            value = record
            return true
        }
    }

    private class FakeBackend : VpnBackend {
        val starts = AtomicInteger()
        val stops = AtomicInteger()
        val firstStarted = CountDownLatch(1)
        val secondStarted = CountDownLatch(1)
        val stopped = CountDownLatch(1)
        @Volatile private var owned: ParcelFileDescriptor? = null
        override fun prepare() = Unit
        override fun setSink(listener: ((String) -> Unit)?) = Unit
        override fun networkChanged(addresses: String) = Unit
        override fun start(fd: Int, profile: String, privateKey: ByteArray, psk: ByteArray, relaySecret: ByteArray?, forceRelayTLS: Boolean) {
            owned = ParcelFileDescriptor.adoptFd(fd)
            privateKey.fill(0); psk.fill(0); relaySecret?.fill(0)
            if (starts.incrementAndGet() == 1) firstStarted.countDown() else secondStarted.countDown()
        }
        override fun stop() { stops.incrementAndGet(); closeOwned(); stopped.countDown() }
        override fun status() = """{"state":"stopped","rx_bytes":0,"tx_bytes":0}"""
        fun closeOwned() { try { owned?.close() } catch (_: Exception) { }; owned = null }
    }

    private class FakeHost : VpnHost {
        private val pipes = Collections.synchronizedList(mutableListOf<ParcelFileDescriptor>())
        val tunOpens = AtomicInteger()
        override fun openTun(plan: TunPlan): ParcelFileDescriptor {
            tunOpens.incrementAndGet()
            val pair = ParcelFileDescriptor.createPipe()
            pipes += pair[0]; pipes += pair[1]
            return pair[0]
        }
        override fun createNetworkWatcher(listener: (NetworkSnapshot) -> Unit) = object : StartableNetworkWatcher {
            override fun start() { listener(NetworkSnapshot(null, "192.0.2.1")) }
            override fun close() = Unit
        }
        override fun setUnderlying(networks: Array<Network>?) = Unit
        override fun notifyState(state: VpnState) = Unit
        override fun finish() = Unit
        fun closeFixtures() { pipes.forEach { try { it.close() } catch (_: Exception) { } }; pipes.clear() }
    }

    private fun privateKey() = ByteArray(32) { (it + 17).toByte() }.apply {
        this[0] = (this[0].toInt() and 248).toByte()
        this[31] = (this[31].toInt() and 127 or 64).toByte()
    }
    private fun profile() = JSONObject().apply {
        put("schema", 1); put("name", "home"); put("device_name", "VPN test phone")
        put("device_id", "dev_vpn_test"); put("address", "10.66.66.4/32")
        put("dns", JSONArray().put("10.66.66.1")); put("mtu", 1420)
        put("server_public_key", Base64.getEncoder().encodeToString(ByteArray(32) { 7 }))
        put("preshared_key", true); put("allowed_ips", JSONArray().put("10.66.66.1/32").put("10.66.67.0/24"))
        put("persistent_keepalive", 25); put("endpoints", JSONArray().put("127.0.0.1:51888"))
        put("console_spki_sha256", "ab".repeat(32))
    }.toString()
}
