@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.net.Uri
import android.test.InstrumentationTestCase
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.storage.StoredProfile
import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONObject
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Real JNI, pinned TLS and derived device authorization, only on phone loopback. */
class ServiceCatalogFlowTest : InstrumentationTestCase() {
    private lateinit var store: ProfileStore
    private lateinit var catalog: ServiceCatalogCoordinator
    private val storageWorker = Executors.newSingleThreadExecutor()

    override fun setUp() {
        super.setUp()
        store = ProfileStore(instrumentation.targetContext, "test-services-${UUID.randomUUID()}")
        instrumentation.runOnMainSync { catalog = ServiceCatalogCoordinator(store, storageWorker) }
    }

    override fun tearDown() {
        instrumentation.runOnMainSync { catalog.close() }
        storageWorker.shutdown()
        assertTrue(storageWorker.awaitTermination(10, TimeUnit.SECONDS))
        store.delete()
        super.tearDown()
    }

    fun testClaimedCatalogUsesPinnedOriginAndDerivedCredential() {
        ClaimTlsServer(instrumentation.context, catalog = ClaimTlsServer.CatalogMode.SUCCESS).use { server ->
            val saved = claim(server)
            val public = JSONObject(saved.profileJson)
            val link = Uri.parse(Uri.parse(server.claimUri()).getQueryParameter("u"))
            assertEquals("https://${link.authority}", public.getString("console_origin"))
            assertEquals(1, saved.catalogVersion)
            assertFalse(public.has("token"))
            assertFalse(public.has("catalog_token"))
            val state = await(saved)
            assertEquals(ServiceCatalogCoordinator.Phase.READY, state.phase)
            assertEquals(listOf("家中电脑", "文件服务器"), state.services.map { it.name })
            assertEquals(listOf("10.66.67.2:3389", "10.66.67.3:22"), state.services.map { it.destination })
            assertEquals(1, server.catalogCount)
            assertFalse(server.protocolFailed)
        }
    }

    fun testEmptyAuthorizedCatalogIsSuccessfulEmptyList() {
        ClaimTlsServer(instrumentation.context, catalog = ClaimTlsServer.CatalogMode.EMPTY).use { server ->
            val state = await(claim(server))
            assertEquals(ServiceCatalogCoordinator.Phase.READY, state.phase)
            assertTrue(state.services.isEmpty())
            assertEquals(1, server.catalogCount)
            assertFalse(server.protocolFailed)
        }
    }

    fun testRevokedDeviceDoesNotPublishServicesOrRepeatRequest() {
        ClaimTlsServer(instrumentation.context, catalog = ClaimTlsServer.CatalogMode.REVOKED).use { server ->
            val state = await(claim(server))
            assertEquals(ServiceCatalogCoordinator.Phase.ERROR, state.phase)
            assertEquals("device_unauthorized", state.errorCode)
            assertTrue(state.services.isEmpty())
            assertEquals(1, server.catalogCount)
            assertFalse(server.protocolFailed)
        }
    }

    fun testGatewayRefusalDoesNotConfirmDeviceRevocation() {
        ClaimTlsServer(instrumentation.context, catalog = ClaimTlsServer.CatalogMode.GATEWAY).use { server ->
            val state = await(claim(server))
            assertEquals("catalog_auth", state.errorCode)
            assertTrue(state.services.isEmpty())
            assertEquals(1, server.catalogCount)
            assertFalse(server.protocolFailed)
        }
    }

    fun testWrongCatalogPinSendsNoAuthorizationHeader() {
        ClaimTlsServer(instrumentation.context, catalog = ClaimTlsServer.CatalogMode.SUCCESS).use { server ->
            val state = await(claim(server, wrongCatalogPin = true))
            assertEquals(ServiceCatalogCoordinator.Phase.ERROR, state.phase)
            assertEquals("pin_mismatch", state.errorCode)
            assertEquals(0, server.catalogCount)
            assertFalse(server.protocolFailed)
        }
    }

    private fun claim(server: ClaimTlsServer, wrongCatalogPin: Boolean = false): StoredProfile {
        val privateKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val psk = ByteArray(32)
        try {
            val relayOut = ByteArray(32)
        var json = Lwmobile.claim(server.claimUri(), "", "home", privateKey, psk, relayOut)
            if (wrongCatalogPin) {
                val profile = JSONObject(json)
                val pin = profile.getString("console_spki_sha256")
                profile.put("console_spki_sha256", (if (pin[0] == 'a') "b" else "a") + pin.drop(1))
                json = profile.toString()
            }
            return store.save(json, privateKey, psk)
        } finally { privateKey.fill(0); psk.fill(0) }
    }

    private fun await(saved: StoredProfile): ServiceCatalogCoordinator.State {
        val result = AtomicReference<ServiceCatalogCoordinator.State>()
        val latch = CountDownLatch(1)
        val observer: (ServiceCatalogCoordinator.State) -> Unit = {
            if (it.phase == ServiceCatalogCoordinator.Phase.READY || it.phase == ServiceCatalogCoordinator.Phase.ERROR) {
                result.set(it)
                latch.countDown()
            }
        }
        try {
            instrumentation.runOnMainSync { catalog.open(saved); catalog.observe(observer) }
            assertTrue("real catalog request timed out", latch.await(15, TimeUnit.SECONDS))
            return result.get()
        } finally { instrumentation.runOnMainSync { catalog.removeObserver(observer) } }
    }
}
