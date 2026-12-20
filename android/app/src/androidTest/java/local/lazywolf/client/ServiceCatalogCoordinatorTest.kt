@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.test.InstrumentationTestCase
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.storage.StoredProfile
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class ServiceCatalogCoordinatorTest : InstrumentationTestCase() {
    private lateinit var store: ProfileStore
    private lateinit var catalog: ServiceCatalogCoordinator
    private val storageWorker = Executors.newSingleThreadExecutor()
    private val releases = mutableListOf<CountDownLatch>()

    override fun setUp() {
        super.setUp()
        store = ProfileStore(instrumentation.targetContext, "test-catalog-${UUID.randomUUID()}")
    }

    override fun tearDown() {
        releases.forEach { it.countDown() }
        if (::catalog.isInitialized) instrumentation.runOnMainSync { catalog.close() }
        storageWorker.shutdown()
        assertTrue(storageWorker.awaitTermination(10, TimeUnit.SECONDS))
        store.delete()
        super.tearDown()
    }

    fun testLegacyProfileNeverFetchesOrChangesRecord() {
        val saved = save(enabled = false)
        val original = store.recordFile.readBytes()
        val calls = AtomicInteger()
        create { _, _ -> calls.incrementAndGet(); reply() }
        val state = await({ catalog.open(saved) }) { it.phase == ServiceCatalogCoordinator.Phase.ERROR }
        assertEquals("catalog_unsupported", state.errorCode)
        assertEquals(0, calls.get())
        assertTrue(original.contentEquals(store.recordFile.readBytes()))
    }

    fun testBrowserOnlyAcceptsExplicitGrantOnCurrentCatalog() {
        val saved = save()
        create { _, _ ->
            val result = JSONObject(reply("Books"))
            result.getJSONArray("services").getJSONObject(0).put("port", 80).put("browser", true)
            result.toString()
        }
        val ready = await({ catalog.open(saved) }) { it.phase == ServiceCatalogCoordinator.Phase.READY }
        val service = ready.services.single()
        assertTrue(service.browser)
        assertFalse(service.dashboard)
        assertEquals("", service.destination)
        instrumentation.runOnMainSync {
            assertNull(catalog.windowOpener(saved, service.copy(browser = false)))
            assertNull(catalog.windowOpener(saved, service.copy(id = "svc_fedcba9876543210")))
            assertNotNull(catalog.windowOpener(saved, service))
            catalog.cancel()
            assertNull(catalog.windowOpener(saved, service))
        }
    }

    fun testDashboardOpenerRequiresUnchangedWindowGrant() {
        val saved = save()
        create { _, _ ->
            val result = JSONObject(reply("Telemetry"))
            result.getJSONArray("services").getJSONObject(0)
                .put("port", 80).put("browser", true).put("dashboard", true)
            result.toString()
        }
        val ready = await({ catalog.open(saved) }) { it.phase == ServiceCatalogCoordinator.Phase.READY }
        val board = ready.services.single()
        assertTrue(board.dashboard && board.browser)
        assertEquals("", board.destination)
        instrumentation.runOnMainSync {
            assertNull(catalog.windowOpener(saved, board.copy(dashboard = false)))
            assertNotNull(catalog.windowOpener(saved, board))
            catalog.cancel()
            assertNull(catalog.windowOpener(saved, board))
        }
    }

    fun testDashboardWithoutWindowCannotBecomeExternalWebLink() {
        val saved = save()
        create { _, _ ->
            val result = JSONObject(reply())
            result.getJSONArray("services").getJSONObject(0).put("port", 80).put("dashboard", true)
            result.toString()
        }
        val failed = await({ catalog.open(saved) }) { it.phase == ServiceCatalogCoordinator.Phase.ERROR }
        assertTrue(failed.services.isEmpty())
    }

    fun testWrongBrowserFlagTypeCannotFallBackToWeb() {
        val saved = save()
        create { _, _ ->
            val result = JSONObject(reply())
            result.getJSONArray("services").getJSONObject(0).put("browser", "true")
            result.toString()
        }
        val failed = await({ catalog.open(saved) }) { it.phase == ServiceCatalogCoordinator.Phase.ERROR }
        assertTrue(failed.services.isEmpty())
    }

    fun testSuccessfulRequestPublishesOnlyPublicFieldsAndWipesKey() {
        val saved = save()
        val supplied = AtomicReference<ByteArray>()
        create { json, psk ->
            assertEquals(saved.profileJson, json)
            assertTrue(psk.contentEquals(ByteArray(32) { 0x35 }))
            supplied.set(psk)
            reply()
        }
        val state = await({ catalog.open(saved) }) { it.phase == ServiceCatalogCoordinator.Phase.READY }
        assertEquals(1, state.services.size)
        assertEquals("家中电脑", state.services.single().name)
        assertEquals("10.66.67.2:3389", state.services.single().destination)
        assertEquals("家里的远程电脑", state.services.single().description)
        assertTrue(supplied.get().all { it == 0.toByte() })
        assertFalse(state.toString().contains("preshared"))
        store.openSecrets().use { assertTrue(it.presharedKey.contentEquals(ByteArray(32) { 0x35 })) }
    }

    fun testRepeatedOpenIsSingleFlightAndDoesNotBlockRuntimeQueue() {
        val saved = save()
        val entered = CountDownLatch(1)
        val release = release()
        val calls = AtomicInteger()
        create { _, _ ->
            calls.incrementAndGet()
            entered.countDown()
            check(release.await(10, TimeUnit.SECONDS))
            reply()
        }
        instrumentation.runOnMainSync { repeat(12) { catalog.open(saved) } }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        val runtimeFree = CountDownLatch(1)
        storageWorker.execute { runtimeFree.countDown() }
        assertTrue("catalog network wait blocks the VPN runtime queue", runtimeFree.await(1, TimeUnit.SECONDS))
        release.countDown()
        await { it.phase == ServiceCatalogCoordinator.Phase.READY }
        assertEquals(1, calls.get())
    }

    fun testCancelAndReopenDiscardOldResultWithoutQueuingEveryOpen() {
        val saved = save()
        val entered = CountDownLatch(1)
        val release = release()
        val calls = AtomicInteger()
        val firstKey = AtomicReference<ByteArray>()
        create { _, key ->
            if (calls.incrementAndGet() == 1) {
                firstKey.set(key)
                entered.countDown()
                check(release.await(10, TimeUnit.SECONDS))
                reply("old revoked row")
            } else reply("fresh row")
        }
        instrumentation.runOnMainSync { catalog.open(saved) }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        instrumentation.runOnMainSync { repeat(8) { catalog.cancel(); catalog.open(saved) } }
        release.countDown()
        val state = await { it.phase == ServiceCatalogCoordinator.Phase.READY }
        assertEquals("fresh row", state.services.single().name)
        assertEquals(2, calls.get())
        assertTrue(firstKey.get().all { it == 0.toByte() })
        val cleared = await({ catalog.cancel() }) { it.phase == ServiceCatalogCoordinator.Phase.IDLE }
        assertTrue(cleared.services.isEmpty())
    }

    fun testWindowRecheckRetiresOldSuccessOnNetworkRecovery() {
        val saved = save()
        val entered = CountDownLatch(1)
        val release = release()
        val calls = AtomicInteger()
        create { _, _ ->
            if (calls.incrementAndGet() == 1) {
                entered.countDown()
                check(release.await(10, TimeUnit.SECONDS))
                reply("revoked on the old network")
            } else reply("new grant")
        }
        instrumentation.runOnMainSync { catalog.open(saved) }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        instrumentation.runOnMainSync { repeat(3) { catalog.recheckWindow() } }
        release.countDown()
        val state = await { it.phase == ServiceCatalogCoordinator.Phase.READY }
        assertEquals("new grant", state.services.single().name)
        assertEquals(2, calls.get())
    }

    fun testChangedSavedProfileCannotUseAnotherRecordsKey() {
        val saved = save()
        val calls = AtomicInteger()
        create { _, _ -> calls.incrementAndGet(); reply() }
        val changed = saved.copy(profileJson = saved.profileJson.replace("home", "away"))
        val state = await({ catalog.open(changed) }) { it.phase == ServiceCatalogCoordinator.Phase.ERROR }
        assertEquals("catalog_storage", state.errorCode)
        assertEquals(0, calls.get())
    }

    fun testFailureHasNoAutomaticRetryAndExplicitRetryWipesEveryKey() {
        val saved = save()
        val calls = AtomicInteger()
        val firstKey = AtomicReference<ByteArray>()
        create { _, key ->
            if (calls.incrementAndGet() == 1) {
                firstKey.set(key)
                throw IllegalStateException("untrusted response body must not enter UI")
            }
            reply()
        }
        val failed = await({ catalog.open(saved) }) { it.phase == ServiceCatalogCoordinator.Phase.ERROR }
        assertEquals("catalog_unavailable", failed.errorCode)
        assertEquals(1, calls.get())
        assertTrue(firstKey.get().all { it == 0.toByte() })
        await({ catalog.retry() }) { it.phase == ServiceCatalogCoordinator.Phase.READY }
        assertEquals(2, calls.get())
    }

    fun testEmptyCatalogCanRefreshWithoutClosingOrPolling() {
        val saved = save()
        val calls = AtomicInteger()
        create { _, _ ->
            if (calls.incrementAndGet() == 1) """{"format":"lazywolf-services/1","services":[]}"""
            else JSONObject(reply("restored")).put("purpose", "office").toString()
        }
        val initial = await({ catalog.open(saved) }) { it.phase == ServiceCatalogCoordinator.Phase.READY }
        assertTrue(initial.services.isEmpty())
        assertEquals("", initial.purpose)
        val fresh = await({ repeat(3) { catalog.refresh() } }) { it.phase == ServiceCatalogCoordinator.Phase.READY }
        assertEquals("restored", fresh.services.single().name)
        assertEquals("office", fresh.purpose)
        assertEquals(2, calls.get())
    }

    fun testForegroundSnapshotNeverResurrectsAnAppRemovedByPush() {
        val saved = save()
        create { _, _ -> reply() }
        await({ catalog.open(saved) }) { it.phase == ServiceCatalogCoordinator.Phase.READY }
        instrumentation.runOnMainSync {
            val old = catalog.snapshotReceiver()
            val fresh = catalog.snapshotReceiver()
            fresh(JSONObject().put("format", "lazywolf-services/1").put("services", JSONArray()).toString())
            old(reply("removed"))
            var result: ServiceCatalogCoordinator.State? = null
            val observer: (ServiceCatalogCoordinator.State) -> Unit = { result = it }
            catalog.observe(observer)
            catalog.removeObserver(observer)
            assertEquals(ServiceCatalogCoordinator.Phase.READY, result?.phase)
            assertTrue(result!!.services.isEmpty())
        }
    }

    private fun create(fetch: (String, ByteArray) -> String) {
        instrumentation.runOnMainSync { catalog = ServiceCatalogCoordinator(store, storageWorker, fetch) }
    }

    private fun save(enabled: Boolean = true): StoredProfile {
        val json = JSONObject().put("schema", 1).put("name", "home")
            .put("device_id", "dev_0123456789abcdef").put("device_name", "Test phone")
            .put("address", "10.66.66.20/32").put("mtu", 1420)
            .put("server_public_key", Base64.getEncoder().encodeToString(ByteArray(32) { 0x45 }))
            .put("preshared_key", true).put("allowed_ips", JSONArray().put("10.66.67.0/24"))
            .put("persistent_keepalive", 25).put("endpoints", JSONArray().put("127.0.0.1:51820"))
            .put("console_spki_sha256", "1".repeat(64))
        if (enabled) json.put("catalog_version", 1).put("console_origin", "https://127.0.0.1:18443")
        val key = ByteArray(32) { 0x42 }.apply { this[0] = 0x40 }
        return store.save(json.toString(), key, ByteArray(32) { 0x35 })
    }

    private fun reply(name: String = "家中电脑") = JSONObject().put("format", "lazywolf-services/1")
        .put("services", JSONArray().put(JSONObject().put("id", "svc_0123456789abcdef")
            .put("name", name).put("description", "家里的远程电脑").put("virtual_ip", "10.66.67.2")
            .put("port", 3389).put("proto", "tcp"))).toString()

    private fun release() = CountDownLatch(1).also { releases += it }

    private fun await(action: () -> Unit = {}, predicate: (ServiceCatalogCoordinator.State) -> Boolean): ServiceCatalogCoordinator.State {
        val latch = CountDownLatch(1)
        val result = AtomicReference<ServiceCatalogCoordinator.State>()
        val observer: (ServiceCatalogCoordinator.State) -> Unit = { if (predicate(it)) { result.set(it); latch.countDown() } }
        try {
            instrumentation.runOnMainSync { action(); catalog.observe(observer) }
            assertTrue("catalog state timed out", latch.await(10, TimeUnit.SECONDS))
            return result.get()
        } finally { instrumentation.runOnMainSync { catalog.removeObserver(observer) } }
    }
}
