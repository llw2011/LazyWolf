@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.test.InstrumentationTestCase
import local.lazywolf.client.storage.ProfileStore
import org.json.JSONObject
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.KeyGenerator

/** Real JNI -> pinned TLS -> Keystore -> reload, confined to the TestApplication store. */
class ClaimFlowTest : InstrumentationTestCase() {
    private lateinit var store: ProfileStore
    private lateinit var coordinator: ClaimCoordinator
    private var madeObstruction = false

    override fun setUp() {
        super.setUp()
        assertTrue("claim tests must run off the UI thread", Looper.myLooper() != Looper.getMainLooper())
        val application = instrumentation.targetContext.applicationContext as TestApplication
        store = application.testStore
        instrumentation.runOnMainSync { coordinator = application.coordinator }
        awaitState { it.phase != ClaimCoordinator.Phase.LOADING && it.phase != ClaimCoordinator.Phase.CLAIMING }
        store.delete()
        awaitState(action = { coordinator.reload() }) { it.phase == ClaimCoordinator.Phase.EMPTY }
    }

    override fun tearDown() {
        try {
            if (::coordinator.isInitialized) {
                awaitState { it.phase != ClaimCoordinator.Phase.LOADING && it.phase != ClaimCoordinator.Phase.CLAIMING }
                removeObstruction()
                // Clears retained retry material as well as this isolated test record.
                val state = awaitState { true }
                if (state.canDeleteLocal) {
                    awaitState(action = { coordinator.deleteSaved() }) { it.phase == ClaimCoordinator.Phase.EMPTY }
                }
            }
            if (::store.isInitialized) store.delete()
        } finally {
            super.tearDown()
        }
    }

    fun testSuccessfulClaimSavesKeysAndReloadsWithoutAnotherRequest() {
        ClaimTlsServer(instrumentation.context).use { server ->
            val saved = begin(server)
            assertEquals(ClaimCoordinator.Phase.SAVED, saved.phase)
            assertTrue("ordinary claim lost its connect action", saved.connectOnClaim)
            assertNotNull("claim did not expose safe saved metadata", saved.saved)
            assertEquals("dev_android_fixture", saved.saved!!.deviceId)
            assertEquals("Test phone", saved.saved!!.deviceName)
            assertEquals("10.66.66.20/32", saved.saved!!.address)
            val profile = store.load()
            assertNotNull("claim was not committed", profile)
            assertTrue("saved metadata changed on disk", saved.saved!!.profileJson == profile!!.profileJson)
            val publicJson = JSONObject(profile.profileJson)
            assertFalse("public profile contains a private key", publicJson.has("private_key"))
            assertTrue("public profile must contain only the PSK flag", publicJson.get("preshared_key") is Boolean)
            val expectedPsk = ClaimTlsServer.syntheticPsk()
            try {
                store.openSecrets().use { material ->
                    assertTrue("stored private key is empty", material.privateKey.any { it != 0.toByte() })
                    assertEquals("private key was stored before clamping", 0, material.privateKey[0].toInt() and 7)
                    assertEquals("private key high bit was not clamped", 0, material.privateKey[31].toInt() and 0x80)
                    assertEquals("private key curve bit was not clamped", 0x40, material.privateKey[31].toInt() and 0x40)
                    assertTrue("PSK did not survive JNI and authenticated storage", expectedPsk.contentEquals(material.presharedKey))
                }
            } finally {
                expectedPsk.fill(0)
            }
            val reloaded = awaitState(action = { coordinator.reload() }) { it.phase == ClaimCoordinator.Phase.SAVED }
            assertFalse("reload replayed a claim action", reloaded.connectOnClaim)
            assertTrue("reloading changed saved profile", profile.profileJson == reloaded.saved!!.profileJson)
            assertCounts(server, 1, 1)
        }
    }

    fun testSaveOnlyDoesNotConsumeBeforeFenceAndNeverRequestsAutoConnect() {
        ClaimTlsServer(instrumentation.context).use { server ->
            val refused = awaitState(action = {
                coordinator.preview(server.claimUri())
                coordinator.claim(SaveOnlyGate { it(false) })
            }) { it.phase == ClaimCoordinator.Phase.ERROR }
            assertEquals("save_only_failed", refused.errorCode)
            assertFalse(store.hasPendingClaim())
            assertCounts(server, 0, 0)
            val saved = awaitState(action = {
                coordinator.preview(server.claimUri())
                coordinator.claim(SaveOnlyGate { it(true) })
            }) { it.phase == ClaimCoordinator.Phase.SAVED || it.phase == ClaimCoordinator.Phase.ERROR }
            assertEquals(ClaimCoordinator.Phase.SAVED, saved.phase)
            assertTrue(saved.canDeleteLocal)
            assertFalse(saved.connectOnClaim)
            assertNotNull(store.load())
            assertCounts(server, 1, 1)
        }
    }

    fun testRepeatedClaimCallsSubmitOnlyOnce() {
        ClaimTlsServer(instrumentation.context).use { server ->
            val result = begin(server, attempts = 8)
            assertEquals(ClaimCoordinator.Phase.SAVED, result.phase)
            instrumentation.runOnMainSync { repeat(8) { coordinator.claim() } }
            assertCounts(server, 1, 1)
        }
    }

    fun testWrongPinDoesNotSendHttp() {
        ClaimTlsServer(instrumentation.context).use { server ->
            val result = begin(server, wrongPin = true)
            assertEquals(ClaimCoordinator.Phase.ERROR, result.phase)
            assertEquals("pin_mismatch", result.errorCode)
            assertNull("pin rejection persisted a connection", store.load())
            assertCounts(server, 0, 0)
        }
    }

    fun testGoneLinkHasStableCodeAndDoesNotRetry() =
        assertFailure(ClaimTlsServer.Mode.GONE, "claim_gone", 0)

    fun testOldServerStopsBeforePosting() =
        assertFailure(ClaimTlsServer.Mode.OLD_SERVER, "claim_old_server", 0)

    fun testAcceptedBadReplyRequiresNewClaimWithoutRetry() =
        assertFailure(ClaimTlsServer.Mode.BAD_REPLY, "claim_reply", 1)

    fun testLostPostReplyRemainsUncertainWithoutRetry() =
        assertFailure(ClaimTlsServer.Mode.POST_DISCONNECT, "claim_uncertain", 1)

    fun testLocalSaveRetryDoesNotRepeatSuccessfulPost() {
        ClaimTlsServer(instrumentation.context, beforeReply = {
            // This executes after the GET/preflight and full POST, before HTTP 200.
            // A directory at this test's record path makes only its save fail.
            check(!store.recordFile.exists())
            check(store.recordFile.mkdir())
            madeObstruction = true
        }).use { server ->
            val failed = begin(server)
            assertEquals(ClaimCoordinator.Phase.ERROR, failed.phase)
            assertEquals(ClaimCoordinator.Recovery.RETRY_SAVE, failed.recovery)
            assertTrue("save failure lost local recovery", failed.canDeleteLocal)
            assertTrue("save failure was not a storage error", failed.errorCode?.startsWith("storage_") == true)
            assertCounts(server, 1, 1)
            removeObstruction()
            val saved = awaitState(action = { coordinator.retry() }) { it.phase == ClaimCoordinator.Phase.SAVED }
            assertNotNull("local retry did not save the retained profile", saved.saved)
            assertNotNull("local retry did not commit a record", store.load())
            assertCounts(server, 1, 1)
        }
    }

    fun testPreflightRetryChecksKeystoreEvenWhenNoRecordExists() {
        // The isolated alias holds a deliberately incompatible test key.
        // No shared/default application alias is read, replaced, or deleted.
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(store.keyAlias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setKeySize(256)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build())
            generateKey()
        }
        ClaimTlsServer(instrumentation.context).use { server ->
            val failed = begin(server)
            assertEquals(ClaimCoordinator.Phase.ERROR, failed.phase)
            assertEquals(ClaimCoordinator.Recovery.RETRY_LOAD, failed.recovery)
            assertTrue("preflight failure was not a storage error", failed.errorCode?.startsWith("storage_") == true)
            assertNull("preflight wrote a profile", store.load())
            assertCounts(server, 0, 0)
            val stillFailed = awaitState(action = { coordinator.retry() }) {
                it.phase == ClaimCoordinator.Phase.ERROR || it.phase == ClaimCoordinator.Phase.EMPTY
            }
            assertEquals("empty load hid the broken Keystore path", ClaimCoordinator.Phase.ERROR, stillFailed.phase)
            assertEquals(ClaimCoordinator.Recovery.RETRY_LOAD, stillFailed.recovery)
            KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry(store.keyAlias) }
            awaitState(action = { coordinator.retry() }) { it.phase == ClaimCoordinator.Phase.EMPTY }
            assertCounts(server, 0, 0)
        }
    }

    private fun assertFailure(mode: ClaimTlsServer.Mode, expected: String, posts: Int) {
        ClaimTlsServer(instrumentation.context, mode).use { server ->
            val failed = begin(server)
            assertEquals(ClaimCoordinator.Phase.ERROR, failed.phase)
            val uncertain = expected == "claim_reply" || expected == "claim_uncertain"
            assertEquals("wrong recovery code", if (uncertain) "claim_interrupted" else expected, failed.errorCode)
            assertEquals(if (uncertain) ClaimCoordinator.Recovery.CONFIRM_INTERRUPTED else ClaimCoordinator.Recovery.REENTER, failed.recovery)
            assertNull("failed claim persisted a connection", store.load())
            assertEquals("unexpected interrupted marker", uncertain, store.hasPendingClaim())
            // A UI retry returns to entry; repeated taps never resubmit a token.
            awaitState(action = { coordinator.retry() }) { it.phase == ClaimCoordinator.Phase.EMPTY }
            instrumentation.runOnMainSync { coordinator.claim() }
            assertCounts(server, 1, posts)
        }
    }

    private fun begin(server: ClaimTlsServer, wrongPin: Boolean = false, attempts: Int = 1): ClaimCoordinator.State {
        val ready = awaitState(action = { coordinator.preview(server.claimUri(wrongPin)) }) {
            it.phase == ClaimCoordinator.Phase.READY || it.phase == ClaimCoordinator.Phase.ERROR
        }
        assertEquals("test fixture claim could not be previewed", ClaimCoordinator.Phase.READY, ready.phase)
        return awaitState(action = { repeat(attempts) { coordinator.claim() } }) {
            it.phase == ClaimCoordinator.Phase.SAVED || it.phase == ClaimCoordinator.Phase.ERROR
        }
    }

    private fun assertCounts(server: ClaimTlsServer, gets: Int, posts: Int) {
        assertFalse("test TLS fixture rejected the protocol", server.protocolFailed)
        assertEquals("unexpected probe count", gets, server.getCount)
        assertEquals("claim was repeated or not submitted", posts, server.postCount)
    }

    private fun removeObstruction() {
        if (!madeObstruction) return
        check(store.recordFile.isDirectory && store.recordFile.list()?.isEmpty() == true) {
            "Test save obstruction is no longer an empty directory"
        }
        check(store.recordFile.delete()) { "Could not remove the test save obstruction" }
        madeObstruction = false
    }

    private fun awaitState(
        action: () -> Unit = {},
        predicate: (ClaimCoordinator.State) -> Boolean
    ): ClaimCoordinator.State {
        val latch = CountDownLatch(1)
        val result = AtomicReference<ClaimCoordinator.State?>()
        val observer: (ClaimCoordinator.State) -> Unit = {
            if (predicate(it)) {
                result.compareAndSet(null, it)
                latch.countDown()
            }
        }
        try {
            instrumentation.runOnMainSync {
                // Observe after the action to avoid treating the previous state as completion.
                action()
                coordinator.observe(observer)
            }
            assertTrue("claim coordinator did not reach the expected state", latch.await(35, TimeUnit.SECONDS))
            return result.get() ?: throw AssertionError("Claim state is missing")
        } finally {
            instrumentation.runOnMainSync { coordinator.removeObserver(observer) }
        }
    }
}
