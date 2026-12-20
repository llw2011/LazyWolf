package local.lazywolf.client

import android.os.Looper
import android.test.InstrumentationTestCase
import local.lazywolf.go.lwmobile.EventSink
import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONObject
import java.net.URLEncoder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Exercises the real Android JNI bridge without a VPN, a server, or saved data.
 * Every claim value is synthetic; even a regression can only target loopback.
 * No assertion includes the raw claim, pin, key material, or native exception.
 */
@Suppress("DEPRECATION")
class NativeSmokeTest : InstrumentationTestCase() {
    override fun setUp() {
        super.setUp()
        assertTrue("native calls must run off the UI thread", Looper.myLooper() != Looper.getMainLooper())
        Lwmobile.setEventSink(null)
        Lwmobile.stop()
    }

    override fun tearDown() {
        try {
            Lwmobile.setEventSink(null)
            Lwmobile.stop()
        } finally {
            super.tearDown()
        }
    }

    fun testVersionLoadsNativeLibrary() {
        val version = Lwmobile.version()
        assertTrue("native version is missing", version.isNotBlank())
        assertTrue("native build metadata is missing", version.contains(" (") && version.endsWith(")"))
    }

    fun testClaimMetadataIsParsedAndRedacted() {
        val raw = Lwmobile.resolveClaimInput(claimUri, "")
        assertFalse("claim metadata leaked the token", raw.contains(token))
        val info = JSONObject(raw)
        assertEquals("127.0.0.1:1", info.getString("host"))
        assertEquals("127.0.0.1", info.getString("hostname"))
        // Boolean assertions deliberately do not dump either pin on failure.
        assertTrue("claim pin did not survive JNI", info.getString("pin") == pin)
        assertTrue("short pin is incorrect", info.getString("pin_short") == pin.take(8))
        assertTrue("claim link was not redacted", info.getString("link") != claimLink)
        assertFalse("redacted link leaked the token", info.getString("link").contains(token))
    }

    fun testInvalidClaimUsesStableErrorWithoutEcho() {
        expectCode(Lwmobile.CodeClaimInput) {
            Lwmobile.resolveClaimInput("$claimUri&unexpected=1", "")
        }
        assertEquals("", Lwmobile.errorCode("ordinary message"))
    }

    fun testConflictingPinUsesStableError() {
        expectCode(Lwmobile.CodePinConflict) {
            Lwmobile.resolveClaimInput(claimUri, "cd".repeat(32))
        }
    }

    fun testZeroPrivateKeyIsRejectedAndPskIsClearedThroughJni() {
        val privateKey = ByteArray(32)
        val psk = ByteArray(32) { 0x5a.toByte() }
        try {
            expectCode(Lwmobile.CodePriv) {
                // Rejected before HTTP client creation: no claim is sent.
                Lwmobile.claim(claimUri, "", "jni-smoke", privateKey, psk, ByteArray(32))
            }
            assertTrue("zero private key was modified", privateKey.all { it == 0.toByte() })
            assertTrue("failed claim did not clear the Java PSK array", psk.all { it == 0.toByte() })
            assertStopped()
        } finally {
            privateKey.fill(0)
            psk.fill(0)
        }
    }

    fun testRejectedStartClearsBothJavaArraysWithoutOpeningVpn() {
        val privateKey = ByteArray(32) { 0x35.toByte() }
        val psk = ByteArray(32) { 0x5a.toByte() }
        try {
            expectCode(Lwmobile.CodeFD) {
                // Negative fd cannot own or open a TUN, UDP socket, or VPN.
                Lwmobile.start(-1L, "{}", privateKey, psk)
            }
            assertTrue("rejected start did not clear the Java private key", privateKey.all { it == 0.toByte() })
            assertTrue("rejected start did not clear the Java PSK", psk.all { it == 0.toByte() })
            assertStopped()
        } finally {
            privateKey.fill(0)
            psk.fill(0)
        }
    }

    fun testInitialStatusCrossesJniCallbackWithoutNetwork() {
        val arrived = CountDownLatch(1)
        val received = AtomicReference<String?>()
        val sink = object : EventSink {
            override fun onStatus(statusJSON: String?) {
                received.set(statusJSON)
                arrived.countDown()
            }
        }
        try {
            Lwmobile.setEventSink(sink)
            assertTrue("initial native status callback did not arrive", arrived.await(5, TimeUnit.SECONDS))
            val raw = received.get()
            assertNotNull("native callback omitted status", raw)
            assertSafeStoppedStatus(raw!!)
        } finally {
            Lwmobile.setEventSink(null)
        }
    }

    fun testEnhancedPlanCannotSubscribeOutsideAnActiveSession() {
        expectCode(Lwmobile.CodeProfile) {
            Lwmobile.configureEnhancedPlan("""{"mode":"enhanced","peers":[]}""")
        }
        assertStopped()
    }

    private fun assertStopped() = assertSafeStoppedStatus(Lwmobile.status())

    private fun assertSafeStoppedStatus(raw: String) {
        val status = JSONObject(raw)
        assertEquals("stopped", status.getString("state"))
        assertFalse("a smoke test connected a tunnel", status.getBoolean("connected"))
        assertFalse("status contains private key material", status.has("private_key"))
        assertFalse("status contains a preshared key", status.has("preshared_key"))
        assertFalse("status contains the synthetic claim token", raw.contains(token))
    }

    private fun expectCode(expected: String, operation: () -> Unit) {
        try {
            operation()
        } catch (error: Exception) {
            val message = error.message.orEmpty()
            assertFalse("native error echoed the claim token", message.contains(token))
            assertFalse("native error echoed the claim URI", message.contains(claimUri))
            assertEquals("unexpected native error code", expected, Lwmobile.errorCode(message))
            return
        }
        fail("native call did not reject invalid input")
    }

    companion object {
        private val token = "A".repeat(43)
        private val pin = "ab".repeat(32)
        private val claimLink = "https://127.0.0.1:1/claim/$token"
        private val claimUri = "lazywolf://claim?v=1&u=" +
            URLEncoder.encode(claimLink, "UTF-8") + "&spki=$pin"
    }
}
