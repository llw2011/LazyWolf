@file:Suppress("DEPRECATION")

package local.lazywolf.client.vpn

import android.net.Network
import android.content.ComponentName
import android.content.ContextWrapper
import android.content.Intent
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.test.InstrumentationTestCase
import local.lazywolf.client.ClaimTlsServer
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileDescriptor
import java.util.Base64
import java.util.Collections
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/** Real isolated storage, synthetic status/events and pipe fds; no system VPN. */
class VpnControllerTest : InstrumentationTestCase() {
    private lateinit var store: ProfileStore
    private lateinit var worker: ExecutorService
    private lateinit var backend: FakeBackend
    private lateinit var controller: VpnController
    private val hosts = mutableListOf<FakeHost>()
    private val releases = mutableListOf<CountDownLatch>()
    private val serviceRequests = AtomicInteger()

    override fun setUp() {
        super.setUp()
        store = ProfileStore(instrumentation.targetContext, "test-vpn-${UUID.randomUUID()}")
        store.save(profile(), privateKey(), ByteArray(32) { (it + 93).toByte() })
        worker = Executors.newSingleThreadExecutor()
        backend = FakeBackend()
        val context = object : ContextWrapper(instrumentation.targetContext) {
            override fun startForegroundService(service: Intent): ComponentName {
                // Model delivery separately; default tests never start a real VPN service.
                serviceRequests.incrementAndGet()
                return ComponentName(this, LwVpnService::class.java)
            }
        }
        controller = VpnController(context, store, worker, backend)
    }

    override fun tearDown() {
        try {
            releases.forEach { it.countDown() }
            if (::backend.isInitialized) backend.releaseStop.countDown()
            if (::controller.isInitialized) {
                val stopped = CountDownLatch(1)
                onMain { controller.disconnect { stopped.countDown() } }
                assertTrue("test controller did not finish cleanup", stopped.await(8, TimeUnit.SECONDS))
                flushWorker()
            }
        } finally {
            if (::worker.isInitialized) {
                worker.shutdown()
                if (!worker.awaitTermination(5, TimeUnit.SECONDS)) worker.shutdownNow()
            }
            hosts.forEach { it.closeFixtures() }
            if (::backend.isInitialized) backend.closeOwned()
            if (::store.isInitialized) store.delete()
            super.tearDown()
        }
    }

    fun testRepeatedStartWaitsForHandshakeBeforeConnected() {
        val host = newHost()
        awaitState(action = { repeat(8) { controller.start(host) } }) { it.phase == VpnState.Phase.CONNECTING }
        assertEquals("duplicate start reached the backend", 1, backend.starts.get())
        assertEquals(1, host.opens.get())
        assertTrue("backend did not receive keys", backend.receivedNonzeroKeys)
        assertClearedKeys()
        assertEquals("native start was mislabeled connected", VpnState.Phase.CONNECTING, currentState().phase)
        awaitState(action = { backend.emit(connected = true) }) { it.phase == VpnState.Phase.CONNECTED }
        awaitState(action = { backend.emit(connected = true, gaveUp = true) }) { it.phase == VpnState.Phase.CONNECTING }
        assertFalse("backend work ran on the UI thread", backend.usedMainThread.get())
        assertFalse("host method crossed the wrong thread", host.wrongThread.get())
    }

    fun testSavedRelayPathStartsWithoutOpeningTheAppCatalog() {
        ClaimTlsServer(instrumentation.context, catalog = ClaimTlsServer.CatalogMode.SUCCESS).use { server ->
            val key = privateKey()
            val psk = ByteArray(32)
            val relay = ByteArray(32)
            try {
                val claimed = Lwmobile.claim(server.claimUri(), "", "home", key, psk, relay)
                val profile = JSONObject(claimed).apply {
                    put("path", "relay-tls")
                    put("relay_url", "127.0.0.1:51820")
                    put("relay_spki_sha256", getString("console_spki_sha256"))
                }
                store.delete() // Replace this test's isolated default record.
                relay.fill(1)
                assertEquals(1, store.save(profile.toString(), key, psk, relay).catalogVersion)
            } finally {
                key.fill(0); psk.fill(0); relay.fill(0)
            }
            begin()
            assertTrue("saved TLS transport was lost", backend.receivedRelay)
            assertEquals("VPN startup fetched the app list", 0, server.catalogCount)
            assertFalse(server.protocolFailed)
            assertClearedKeys()
        }
    }

    fun testProfileEditReservationBlocksConnectAndSystemStartUntilReleased() {
        val host = newHost()
        onMain {
            assertTrue(controller.beginProfileEdit())
            assertFalse("overlapping edit reservation", controller.beginProfileEdit())
            controller.connect()
            controller.start(host) // Always-on/system launch must also obey the gate.
        }
        flushWorker()
        assertEquals(0, serviceRequests.get())
        assertEquals(0, backend.starts.get())
        assertEquals(1, host.finishes.get())
        assertEquals(VpnState.Phase.STOPPED, currentState().phase)
        onMain { controller.endProfileEdit() }
        awaitState(action = { controller.start(host) }) { it.phase == VpnState.Phase.CONNECTING }
        assertEquals(1, backend.starts.get())
    }

    fun testProfileEditRejectedUntilActiveTunnelCleanupCompletes() {
        val host = begin()
        onMain { assertFalse(controller.beginProfileEdit()) }
        backend.blockStop = true
        onMain { controller.stop(host) }
        assertTrue(backend.enteredStop.await(5, TimeUnit.SECONDS))
        onMain { assertFalse("edit raced native Stop", controller.beginProfileEdit()) }
        backend.releaseStop.countDown()
        awaitState { it.phase == VpnState.Phase.STOPPED }
        onMain { assertTrue(controller.beginProfileEdit()); controller.endProfileEdit() }
    }

    fun testNetworkLossRecoveryAndSameAddressReplacement() {
        val host = begin()
        awaitState(action = { backend.emit(connected = true) }) { it.phase == VpnState.Phase.CONNECTED }
        awaitState(action = { host.deliver(NetworkSnapshot(emptyArray(), "")) }) {
            it.phase == VpnState.Phase.WAITING_NETWORK
        }
        assertEquals("", backend.networks.last())
        assertTrue(host.underlying.last()!!.isEmpty())
        awaitState(action = {
            host.deliver(snapshot(102))
            backend.emit(connected = false)
        }) { it.phase == VpnState.Phase.CONNECTING }
        assertEquals("10.0.0.2", backend.networks.last())
        val beforeAddresses = backend.networks.size
        val beforeUnderlying = host.underlying.size
        onMain { host.deliver(snapshot(103)) }
        flushWorker()
        assertEquals("same-address change lost its network handle", network(103), host.underlying.last()!!.single())
        assertEquals(beforeUnderlying + 1, host.underlying.size)
        assertEquals("same-address replacement did not reach the backend", beforeAddresses + 1, backend.networks.size)
        assertEquals("10.0.0.2", backend.networks.last())
        assertEquals(1, backend.starts.get())
    }

    fun testRevocationKeepsErrorAfterDestroyAndStopsOnlyOnce() {
        val host = begin()
        val failed = awaitState(action = {
            controller.fail(host, "vpn_revoked")
            controller.stop(host)
        }) { it.phase == VpnState.Phase.ERROR }
        assertEquals("vpn_revoked", failed.errorCode)
        onMain { repeat(4) { controller.stop(host) } }
        flushWorker()
        assertEquals(VpnState.Phase.ERROR, currentState().phase)
        assertEquals("vpn_revoked", currentState().errorCode)
        assertEquals(1, backend.stops.get())
        assertEquals(1, host.watcherCloses.get())
        assertEquals(1, host.finishes.get())
        assertFalse("revocation leaked the owned fd", backend.lastDescriptor!!.valid())
    }

    fun testDisconnectNeverBlocksUiAndCompletionFollowsNativeCleanup() {
        val host = begin()
        backend.blockStop = true
        val completed = CountDownLatch(1)
        val completionSawCleanup = AtomicBoolean()
        onMain {
            controller.disconnect {
                completionSawCleanup.set(backend.stopCompleted.get() && host.finishes.get() == 1)
                completed.countDown()
            }
        }
        assertTrue("native stop was not entered", backend.enteredStop.await(5, TimeUnit.SECONDS))
        // The UI can process another operation while the backend remains blocked.
        onMain { controller.stop(host) }
        assertEquals(VpnState.Phase.STOPPING, currentState().phase)
        assertEquals("completion ran before resource cleanup", 1L, completed.count)
        assertEquals(1, backend.stops.get())
        backend.releaseStop.countDown()
        assertTrue("completion was not delivered", completed.await(5, TimeUnit.SECONDS))
        assertTrue("completion did not follow native cleanup", completionSawCleanup.get())
        assertEquals(VpnState.Phase.STOPPED, currentState().phase)
        assertEquals(1, backend.stops.get())
        assertFalse("stop left the owned descriptor open", backend.lastDescriptor!!.valid())
    }

    fun testLateCallbacksCannotAffectStoppedOrReplacementSession() {
        val oldHost = begin()
        val oldSink = backend.sinks.first()
        awaitState(action = { controller.stop(oldHost) }) { it.phase == VpnState.Phase.STOPPED }
        onMain {
            oldSink("""{"state":"failed","error_code":"start"}""")
            oldHost.deliver(NetworkSnapshot(emptyArray(), ""))
        }
        flushWorker()
        assertEquals(VpnState.Phase.STOPPED, currentState().phase)
        val newHost = begin()
        val networkCalls = backend.networks.size
        val underlyingCalls = newHost.underlying.size
        onMain {
            oldSink("""{"state":"failed","error_code":"start"}""")
            oldHost.deliver(NetworkSnapshot(emptyArray(), ""))
        }
        flushWorker()
        assertEquals("old callback ended the replacement session", VpnState.Phase.CONNECTING, currentState().phase)
        assertEquals(networkCalls, backend.networks.size)
        assertEquals(underlyingCalls, newHost.underlying.size)
        assertEquals(2, backend.starts.get())
        assertEquals(1, backend.stops.get())
        assertEquals(1, oldHost.finishes.get())
    }

    fun testSynchronousStartFailureConsumesFdAndClearsKeys() {
        backend.failStart = true
        val host = newHost()
        val failed = awaitState(action = { controller.start(host) }) { it.phase == VpnState.Phase.ERROR }
        assertEquals("start", failed.errorCode)
        assertEquals(1, backend.starts.get())
        assertEquals(1, backend.closedDescriptors.get())
        assertFalse("failed start retained its descriptor", backend.lastDescriptor!!.valid())
        assertTrue("fake backend did not receive the unsealed keys", backend.receivedNonzeroKeys)
        assertClearedKeys()
        assertEquals(1, backend.stops.get())
        assertEquals(1, host.watcherCloses.get())
        assertEquals(1, host.finishes.get())
        assertTrue("failed VPN start deleted the saved connection", store.load() != null)
    }

    fun testQueuedStartCancelledBeforeWorkerDoesNotOpenTun() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1).also { releases += it }
        worker.execute {
            entered.countDown()
            release.await(8, TimeUnit.SECONDS)
        }
        assertTrue("worker barrier did not start", entered.await(5, TimeUnit.SECONDS))
        val host = newHost()
        onMain { controller.start(host); controller.stop(host) }
        assertEquals(VpnState.Phase.STOPPING, currentState().phase)
        release.countDown()
        awaitState { it.phase == VpnState.Phase.STOPPED }
        assertEquals("cancelled queued start opened a TUN", 0, host.opens.get())
        assertEquals("cancelled queued start reached native Start", 0, backend.starts.get())
        assertEquals(0, backend.prepares.get())
        assertEquals(0, backend.stops.get())
        assertEquals(1, host.finishes.get())
    }

    fun testCancelledReplacementStillCleansUpPreviousSession() {
        val oldHost = begin()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1).also { releases += it }
        worker.execute {
            entered.countDown()
            release.await(8, TimeUnit.SECONDS)
        }
        assertTrue("worker barrier did not start", entered.await(5, TimeUnit.SECONDS))
        val replacement = newHost()
        onMain { controller.start(replacement); controller.stop(replacement) }
        release.countDown()
        awaitState { it.phase == VpnState.Phase.STOPPED }
        assertEquals("cancelled replacement started another native session", 1, backend.starts.get())
        assertEquals("cancelled replacement opened another TUN", 0, replacement.opens.get())
        assertEquals("previous session survived the replacement cancellation", 1, backend.stops.get())
        assertFalse("previous native fd remains open", backend.lastDescriptor!!.valid())
        assertEquals(1, oldHost.watcherCloses.get())
        assertEquals(1, oldHost.finishes.get())
        assertEquals(1, replacement.finishes.get())
    }

    fun testMissingProfileCannotOpenTunOrNativeCore() {
        store.delete()
        val host = newHost()
        val failed = awaitState(action = { controller.start(host) }) { it.phase == VpnState.Phase.ERROR }
        assertEquals("profile", failed.errorCode)
        assertEquals(0, backend.prepares.get())
        assertEquals(0, backend.starts.get())
        assertEquals(0, backend.stops.get())
        assertEquals(0, host.opens.get())
        assertEquals(1, host.finishes.get())
    }

    fun testTrafficUpdatesDoNotRepostNotificationAndStopCapturesFinalWindow() {
        val host = begin()
        val connected = awaitState(action = {
            backend.emit(true, rxBytes = 64, txBytes = 128,
                endpoint = "127.0.0.1:51888", handshake = "2026-10-26T10:00:00Z")
        }) { it.phase == VpnState.Phase.CONNECTED && it.details?.rxBytes == 64L }
        assertEquals("127.0.0.1:51888", connected.details?.endpoint)
        assertNotNull(connected.details?.lastHandshakeEpochMillis)
        val notices = host.notifications.get()
        awaitState(action = { backend.emit(true, rxBytes = 80, txBytes = 140) }) { it.details?.rxBytes == 80L }
        assertEquals("traffic-only update reposted the foreground notification", notices, host.notifications.get())
        // These final bytes have no EventSink delivery before disconnect.
        backend.finalRxBytes = 96
        backend.finalTxBytes = 160
        val stopped = awaitState(action = { controller.stop(host) }) { it.phase == VpnState.Phase.STOPPED }
        assertEquals(96L, stopped.details?.rxBytes)
        assertEquals(160L, stopped.details?.txBytes)
        assertEquals(connected.details?.endpoint, stopped.details?.endpoint)
        assertEquals(connected.details?.lastHandshakeEpochMillis, stopped.details?.lastHandshakeEpochMillis)
        assertEquals(1, backend.statusReads.get())
        onMain { controller.disconnect() }
        assertEquals(stopped.details, currentState().details)
        onMain { controller.clearSessionDetails() }
        assertNull("deletion retained the previous connection's totals", currentState().details)
        assertFalse("final status was read on the UI thread", backend.usedMainThread.get())
    }

    fun testReplacementSessionResetsTrafficAndRejectsOldCounters() {
        val oldHost = begin()
        val oldSink = backend.sinks.first()
        awaitState(action = { backend.emit(true, rxBytes = 512, txBytes = 1024) }) { it.details?.rxBytes == 512L }
        awaitState(action = { controller.stop(oldHost) }) { it.phase == VpnState.Phase.STOPPED }
        begin()
        assertEquals(0L, currentState().details?.rxBytes)
        assertEquals(0L, currentState().details?.txBytes)
        onMain { oldSink("""{"state":"running","connected":true,"rx_bytes":999999,"tx_bytes":999999}""") }
        flushWorker()
        assertEquals("late old-session counters leaked into the new session", 0L, currentState().details?.rxBytes)
        assertEquals(VpnState.Phase.CONNECTING, currentState().phase)
        awaitState(action = { backend.emit(true, rxBytes = 1, txBytes = 2) }) { it.details?.txBytes == 2L }
    }

    fun testMalformedOrDecreasingMetricsCannotReplaceSafeDetails() {
        begin()
        val good = awaitState(action = {
            backend.emit(true, rxBytes = 123, txBytes = 456,
                endpoint = "127.0.0.1:51888", handshake = "2026-10-26T10:00:00Z")
        }) { it.details?.txBytes == 456L }
        onMain {
            backend.emitRaw("""{"state":"running","connected":true,"rx_bytes":-1,"tx_bytes":1.5,"endpoint":"lazywolf://claim?secret=synthetic","last_handshake":"synthetic secret"}""")
        }
        flushWorker()
        assertEquals(good.details, currentState().details)
        onMain {
            backend.emitRaw("""{"state":"running","connected":true,"rx_bytes":9223372036854775808,"tx_bytes":"99999","endpoint":"unlisted.example:9"}""")
        }
        flushWorker()
        assertEquals(good.details, currentState().details)
        onMain { backend.emit(true, rxBytes = 1, txBytes = 2) }
        flushWorker()
        assertEquals("same-session traffic went backwards", good.details, currentState().details)
    }

    fun testDisconnectDuringFailureCleanupKeepsFinalCounters() {
        val host = begin()
        awaitState(action = { backend.emit(true, rxBytes = 64, txBytes = 128) }) { it.details?.rxBytes == 64L }
        backend.blockStop = true
        backend.finalRxBytes = 320
        backend.finalTxBytes = 640
        onMain { backend.emitRaw("""{"state":"failed","error_code":"start"}""") }
        assertTrue("failure cleanup did not enter Stop", backend.enteredStop.await(5, TimeUnit.SECONDS))
        onMain { controller.disconnect() }
        assertEquals(VpnState.Phase.STOPPING, currentState().phase)
        backend.releaseStop.countDown()
        val stopped = awaitState { it.phase == VpnState.Phase.STOPPED }
        assertEquals("superseding disconnect discarded the final receive window", 320L, stopped.details?.rxBytes)
        assertEquals(640L, stopped.details?.txBytes)
        assertEquals(1, backend.stops.get())
        assertEquals(1, backend.statusReads.get())
        assertEquals(1, host.finishes.get())
    }

    fun testRevocationDuringFailureCleanupAndReusedHostCannotMixCounters() {
        val host = begin()
        val oldSink = backend.sinks.first()
        awaitState(action = { backend.emit(true, rxBytes = 64, txBytes = 128) }) { it.details?.rxBytes == 64L }
        backend.blockStop = true
        backend.finalRxBytes = 700
        backend.finalTxBytes = 900
        onMain { backend.emitRaw("""{"state":"failed","error_code":"start"}""") }
        assertTrue("failure cleanup did not enter Stop", backend.enteredStop.await(5, TimeUnit.SECONDS))
        onMain { controller.fail(host, "vpn_revoked"); controller.disconnect(); controller.stop(host) }
        backend.releaseStop.countDown()
        val failed = awaitState { it.phase == VpnState.Phase.ERROR }
        assertEquals("vpn_revoked", failed.errorCode)
        assertEquals(700L, failed.details?.rxBytes)
        assertEquals(900L, failed.details?.txBytes)
        assertEquals(1, backend.stops.get())

        // Reuse the same Service object, but cancel before its new Session exists.
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1).also { releases += it }
        worker.execute { entered.countDown(); release.await(8, TimeUnit.SECONDS) }
        assertTrue("worker barrier did not enter", entered.await(5, TimeUnit.SECONDS))
        onMain { controller.start(host); controller.stop(host) }
        release.countDown()
        val cancelled = awaitState { it.phase == VpnState.Phase.STOPPED }
        assertEquals("same-host cancellation reused old final receive bytes", 0L, cancelled.details?.rxBytes)
        assertEquals(0L, cancelled.details?.txBytes)
        assertEquals(1, backend.starts.get())
        assertEquals(1, backend.stops.get())
        awaitState(action = { controller.start(host) }) { it.phase == VpnState.Phase.CONNECTING }
        onMain { oldSink("""{"state":"running","connected":true,"rx_bytes":9999,"tx_bytes":9999}""") }
        flushWorker()
        assertEquals(0L, currentState().details?.rxBytes)
        assertEquals(0L, currentState().details?.txBytes)
        assertEquals(2, backend.starts.get())

        // Natural failure does not advance requestNumber. A fresh connect must
        // still invalidate its cache when cancelled before service delivery.
        awaitState(action = { backend.emit(true, rxBytes = 456, txBytes = 654) }) { it.details?.rxBytes == 456L }
        awaitState(action = { backend.emitRaw("""{"state":"failed","error_code":"start"}""") }) {
            it.phase == VpnState.Phase.ERROR
        }
        onMain { controller.connect(); controller.disconnect(); controller.start(host) }
        val pendingCancelled = awaitState { it.phase == VpnState.Phase.STOPPED }
        assertEquals(0L, pendingCancelled.details?.rxBytes)
        assertEquals(0L, pendingCancelled.details?.txBytes)
        assertEquals(1, serviceRequests.get())
        assertEquals("pending cancellation reached native Start", 2, backend.starts.get())

        // A system launch can fail before start(host), without calling connect.
        awaitState(action = { controller.start(host) }) { it.phase == VpnState.Phase.CONNECTING }
        awaitState(action = { backend.emit(true, rxBytes = 789, txBytes = 987) }) { it.details?.rxBytes == 789L }
        awaitState(action = { backend.emitRaw("""{"state":"failed","error_code":"start"}""") }) {
            it.phase == VpnState.Phase.ERROR
        }
        val newPermissionFailure = awaitState(action = { controller.fail(host, "vpn_permission") }) {
            it.phase == VpnState.Phase.ERROR && it.errorCode == "vpn_permission"
        }
        assertEquals(0L, newPermissionFailure.details?.rxBytes)
        assertEquals(0L, newPermissionFailure.details?.txBytes)
    }

    private fun begin(): FakeHost = newHost().also { host ->
        awaitState(action = { controller.start(host) }) { it.phase == VpnState.Phase.CONNECTING }
    }

    private fun newHost(): FakeHost = FakeHost(snapshot(101)).also { hosts += it }

    private fun assertClearedKeys() {
        assertTrue("private key retained after use", backend.privateKey!!.all { it == 0.toByte() })
        assertTrue("PSK retained after use", backend.psk!!.all { it == 0.toByte() })
    }

    private fun currentState(): VpnState = awaitState { true }

    private fun awaitState(action: () -> Unit = {}, predicate: (VpnState) -> Boolean): VpnState {
        val result = AtomicReference<VpnState?>()
        val reached = CountDownLatch(1)
        val observer: (VpnState) -> Unit = { value ->
            if (predicate(value)) {
                result.compareAndSet(null, value)
                reached.countDown()
            }
        }
        try {
            onMain { action(); controller.observe(observer) }
            assertTrue("VPN controller did not reach the expected state", reached.await(8, TimeUnit.SECONDS))
            onMain { } // Finish the current publish/complete callback before assertions.
            return result.get() ?: throw AssertionError("VPN state is missing")
        } finally { onMain { controller.removeObserver(observer) } }
    }

    private fun flushWorker() {
        // One additional round drains status tasks queued by an earlier worker task.
        repeat(2) {
            val drained = CountDownLatch(1)
            worker.execute { drained.countDown() }
            assertTrue("worker did not drain", drained.await(5, TimeUnit.SECONDS))
        }
        onMain { }
    }

    private fun onMain(action: () -> Unit) {
        var thrown: Throwable? = null
        instrumentation.runOnMainSync { try { action() } catch (error: Throwable) { thrown = error } }
        thrown?.let { throw it }
    }

    private class FakeBackend : VpnBackend {
        @Volatile var receivedRelay = false
        val prepares = AtomicInteger()
        val starts = AtomicInteger()
        val stops = AtomicInteger()
        val statusReads = AtomicInteger()
        val closedDescriptors = AtomicInteger()
        val stopCompleted = AtomicBoolean()
        val usedMainThread = AtomicBoolean()
        val enteredStop = CountDownLatch(1)
        val releaseStop = CountDownLatch(1)
        val networks = Collections.synchronizedList(mutableListOf<String>())
        val sinks = Collections.synchronizedList(mutableListOf<(String) -> Unit>())
        @Volatile var failStart = false
        @Volatile var blockStop = false
        @Volatile var privateKey: ByteArray? = null
        @Volatile var psk: ByteArray? = null
        @Volatile var receivedNonzeroKeys = false
        @Volatile var lastDescriptor: FileDescriptor? = null
        @Volatile var finalRxBytes: Long? = null
        @Volatile var finalTxBytes: Long? = null
        @Volatile private var rxBytes = 0L
        @Volatile private var txBytes = 0L
        @Volatile private var sink: ((String) -> Unit)? = null
        private var owned: ParcelFileDescriptor? = null

        private fun checkWorker() { if (Looper.myLooper() == Looper.getMainLooper()) usedMainThread.set(true) }
        override fun prepare() { checkWorker(); prepares.incrementAndGet() }
        override fun setSink(listener: ((String) -> Unit)?) {
            checkWorker()
            sink = listener
            if (listener != null) sinks += listener
        }
        override fun networkChanged(addresses: String) { checkWorker(); networks += addresses }
        override fun start(fd: Int, profile: String, privateKey: ByteArray, psk: ByteArray, relaySecret: ByteArray?, forceRelayTLS: Boolean) {
            checkWorker()
            starts.incrementAndGet()
            rxBytes = 0
            txBytes = 0
            finalRxBytes = null
            finalTxBytes = null
            stopCompleted.set(false)
            owned = ParcelFileDescriptor.adoptFd(fd)
            lastDescriptor = owned!!.fileDescriptor
            this.privateKey = privateKey
            this.psk = psk
            receivedRelay = forceRelayTLS && relaySecret?.any { it != 0.toByte() } == true
            receivedNonzeroKeys = privateKey.any { it != 0.toByte() } && psk.any { it != 0.toByte() }
            relaySecret?.fill(0)
            if (failStart) {
                closeOwned()
                throw IllegalStateException("lwmobile[start]: Synthetic start rejection")
            }
            // Deliberately leave arrays untouched: the controller must close its
            // SecretMaterial even if the backend neglects clearing Java arrays.
            emit(connected = false)
        }
        override fun stop() {
            checkWorker()
            stops.incrementAndGet()
            enteredStop.countDown()
            if (blockStop) check(releaseStop.await(8, TimeUnit.SECONDS)) { "Synthetic stop was not released" }
            closeOwned()
            rxBytes = finalRxBytes ?: rxBytes
            txBytes = finalTxBytes ?: txBytes
            stopCompleted.set(true)
        }
        override fun status(): String {
            checkWorker()
            statusReads.incrementAndGet()
            check(stopCompleted.get()) { "Final status was read before Stop finished" }
            return """{"state":"stopped","rx_bytes":$rxBytes,"tx_bytes":$txBytes}"""
        }
        fun emit(connected: Boolean, gaveUp: Boolean = false, rxBytes: Long = this.rxBytes,
                 txBytes: Long = this.txBytes, endpoint: String? = null, handshake: String? = null) {
            this.rxBytes = rxBytes
            this.txBytes = txBytes
            emitRaw(JSONObject().apply {
                put("state", "running"); put("connected", connected); put("gave_up", gaveUp); put("no_network", false)
                put("rx_bytes", rxBytes); put("tx_bytes", txBytes)
                if (endpoint != null) put("endpoint", endpoint)
                if (handshake != null) put("last_handshake", handshake)
            }.toString())
        }
        fun emitRaw(json: String) { sink?.invoke(json) }
        fun closeOwned() {
            val descriptor = owned ?: return
            owned = null
            descriptor.close()
            closedDescriptors.incrementAndGet()
        }
    }

    private class FakeHost(private val initial: NetworkSnapshot) : VpnHost {
        val opens = AtomicInteger()
        val watcherCloses = AtomicInteger()
        val finishes = AtomicInteger()
        val notifications = AtomicInteger()
        val wrongThread = AtomicBoolean()
        val underlying = Collections.synchronizedList(mutableListOf<Array<Network>?>())
        private val fixtures = Collections.synchronizedList(mutableListOf<ParcelFileDescriptor>())
        @Volatile private var listener: ((NetworkSnapshot) -> Unit)? = null
        private fun checkThread(main: Boolean) {
            if ((Looper.myLooper() == Looper.getMainLooper()) != main) wrongThread.set(true)
        }
        override fun openTun(plan: TunPlan): ParcelFileDescriptor {
            checkThread(false)
            opens.incrementAndGet()
            val pipe = ParcelFileDescriptor.createPipe()
            fixtures += pipe[0]
            fixtures += pipe[1]
            return pipe[0]
        }
        override fun createNetworkWatcher(listener: (NetworkSnapshot) -> Unit): StartableNetworkWatcher {
            checkThread(false)
            val closed = AtomicBoolean()
            return object : StartableNetworkWatcher {
                override fun start() {
                    checkThread(false)
                    this@FakeHost.listener = listener
                    listener(initial)
                }
                override fun close() { if (closed.compareAndSet(false, true)) watcherCloses.incrementAndGet() }
            }
        }
        override fun setUnderlying(networks: Array<Network>?) { checkThread(false); underlying += networks?.copyOf() }
        override fun notifyState(state: VpnState) { checkThread(true); notifications.incrementAndGet() }
        override fun finish() { checkThread(true); finishes.incrementAndGet() }
        // Intentionally permits late delivery after close to test controller guards.
        fun deliver(snapshot: NetworkSnapshot) { listener?.invoke(snapshot) }
        fun closeFixtures() { fixtures.forEach { it.close() }; fixtures.clear() }
    }

    private fun snapshot(id: Long) = NetworkSnapshot(arrayOf(network(id)), "10.0.0.2")
    private fun network(id: Long): Network = Network.fromNetworkHandle((id shl 32) or 0xcafed00dL)
    private fun privateKey(): ByteArray = ByteArray(32) { (it + 17).toByte() }.apply {
        this[0] = (this[0].toInt() and 248).toByte()
        this[31] = (this[31].toInt() and 127 or 64).toByte()
    }
    private fun profile(): String = JSONObject().apply {
        put("schema", 1)
        put("name", "home")
        put("device_name", "VPN test phone")
        put("device_id", "dev_vpn_test")
        put("address", "10.66.66.4/32")
        put("dns", JSONArray().put("10.66.66.1"))
        put("mtu", 1420)
        put("server_public_key", Base64.getEncoder().encodeToString(ByteArray(32) { 7 }))
        put("preshared_key", true)
        put("allowed_ips", JSONArray().put("10.66.66.1/32").put("10.66.67.0/24"))
        put("persistent_keepalive", 25)
        put("endpoints", JSONArray().put("127.0.0.1:51888"))
        put("console_spki_sha256", "ab".repeat(32))
    }.toString()
}
