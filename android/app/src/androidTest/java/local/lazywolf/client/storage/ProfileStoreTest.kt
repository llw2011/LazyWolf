@file:Suppress("DEPRECATION")

package local.lazywolf.client.storage

import android.test.InstrumentationTestCase
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.util.Base64
import java.util.UUID

/** Real Android Keystore tests; every test owns a fresh namespace and AES alias. */
class ProfileStoreTest : InstrumentationTestCase() {
    private lateinit var store: ProfileStore
    private lateinit var namespace: String

    override fun setUp() {
        super.setUp()
        namespace = "test-storage-" + UUID.randomUUID().toString()
        store = ProfileStore(instrumentation.targetContext, namespace)
    }

    override fun tearDown() {
        try {
            if (::store.isInitialized) { store.delete(); store.clearPendingClaim() }
        } finally { super.tearDown() }
    }

    fun testInterruptedClaimMarkerSurvivesNewStoreWithoutSecrets() {
        store.preflight()
        store.beginClaim()
        val reopened = ProfileStore(instrumentation.targetContext, namespace)
        assertNull(reopened.load())
        assertTrue(reopened.hasPendingClaim())
        assertEquals("lazywolf.claim.pending.v1\n", store.claimMarkerFile.readText())
        expectCode(StoreException.Code.IO) { reopened.beginClaim() }
        reopened.clearPendingClaim()
        assertFalse(store.hasPendingClaim())
    }

    fun testPartialMarkerGenerationIsConservativelyDetected() {
        store.preflight()
        val partial = File(store.claimMarkerFile.path + ".new")
        partial.writeText("partial")
        assertTrue(ProfileStore(instrumentation.targetContext, namespace).hasPendingClaim())
        expectCode(StoreException.Code.IO) { store.beginClaim() }
        store.clearPendingClaim()
        assertFalse(partial.exists())
    }

    fun testDeletingSavedProfileRemovesLeftoverClaimMarker() {
        store.preflight()
        store.beginClaim()
        store.save(profile(), privateKey(), psk())
        assertTrue(store.hasPendingClaim())
        store.delete()
        assertNull(store.load())
        assertFalse(store.hasPendingClaim())
    }

    fun testDeletingEmptyStorePreservesUncertainClaimMarker() {
        store.preflight()
        store.beginClaim()
        store.delete()
        assertTrue(store.hasPendingClaim())
    }

    fun testMarkerClearFailurePreservesSavedProfileOnDelete() {
        store.preflight()
        store.beginClaim()
        store.save(profile(), privateKey(), psk())
        assertTrue(store.claimMarkerFile.delete())
        assertTrue(store.claimMarkerFile.mkdir())
        val obstruction = File(store.claimMarkerFile, "test-obstruction")
        assertTrue(obstruction.createNewFile())
        try {
            expectCode(StoreException.Code.IO) { store.delete() }
            assertNotNull("profile lost when marker clear failed", store.load())
            assertTrue(store.hasPendingClaim())
        } finally {
            assertTrue(obstruction.delete())
            assertTrue(store.claimMarkerFile.delete())
        }
    }

    fun testRoundTripAuthenticatesProfileAndWipesConsumedAndOpenedKeys() {
        assertNull(store.load())
        store.preflight()
        assertNull("preflight committed a profile", store.load())
        assertFalse("preflight left a file behind", File(store.recordFile.parentFile, "$namespace.probe").exists())
        val privateKey = privateKey()
        val psk = psk()
        val expectedPrivate = privateKey.copyOf()
        val expectedPsk = psk.copyOf()
        try {
            val saved = store.save(profile(), privateKey, psk)
            assertTrue("consumed private key was not wiped", privateKey.all { it == 0.toByte() })
            assertTrue("consumed PSK was not wiped", psk.all { it == 0.toByte() })
            assertEquals("home", saved.name)
            assertEquals("Test phone", saved.deviceName)
            assertEquals("dev_test", saved.deviceId)
            assertEquals("127.0.0.1:51888", saved.endpoint)
            assertEquals("10.66.66.4/32", saved.address)
            val reopened = ProfileStore(instrumentation.targetContext, namespace)
            assertEquals(saved, reopened.load())
            val keys = reopened.openSecrets()
            try {
                assertTrue("private key did not round-trip", keys.privateKey.contentEquals(expectedPrivate))
                assertTrue("PSK did not round-trip", keys.presharedKey.contentEquals(expectedPsk))
                assertEquals("SecretMaterial[redacted]", keys.toString())
            } finally { keys.close() }
            assertTrue("closed private key was not wiped", keys.privateKey.all { it == 0.toByte() })
            assertTrue("closed PSK was not wiped", keys.presharedKey.all { it == 0.toByte() })

            val bytes = store.recordFile.readBytes()
            assertFalse("record contains plaintext private key", contains(bytes, expectedPrivate))
            assertFalse("record contains plaintext PSK", contains(bytes, expectedPsk))
            assertFalse("record contains encoded private key", contains(bytes, Base64.getEncoder().encode(expectedPrivate)))
            assertFalse("record contains encoded PSK", contains(bytes, Base64.getEncoder().encode(expectedPsk)))
            val ks = keyStore()
            assertNull("wrapping key is exportable", ks.getKey(store.keyAlias, null).encoded)
        } finally {
            expectedPrivate.fill(0)
            expectedPsk.fill(0)
            privateKey.fill(0)
            psk.fill(0)
        }
    }

    fun testExistingConnectionIsNotOverwrittenEvenByAnotherStoreInstance() {
        store.save(profile(), privateKey(), psk())
        val original = store.recordFile.readBytes()
        val next = ProfileStore(instrumentation.targetContext, namespace)
        expectCode(StoreException.Code.EXISTS) { next.preflight() }
        val privateKey = privateKey()
        val psk = psk()
        expectCode(StoreException.Code.EXISTS) { next.save(profile("away"), privateKey, psk) }
        assertTrue("failed save retained private key", privateKey.all { it == 0.toByte() })
        assertTrue("failed save retained PSK", psk.all { it == 0.toByte() })
        assertTrue("existing record changed", original.contentEquals(store.recordFile.readBytes()))
        assertEquals("home", store.load()!!.name)
    }

    fun testCiphertextTamperingIsRejectedWithoutReplacingRecord() {
        store.save(profile(), privateKey(), psk())
        val damaged = store.recordFile.readBytes().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
        store.recordFile.writeBytes(damaged)
        expectCode(StoreException.Code.CORRUPT) { store.load() }
        expectCode(StoreException.Code.CORRUPT) { store.openSecrets() }
        expectCode(StoreException.Code.CORRUPT) { store.preflight() }
        expectCode(StoreException.Code.CORRUPT) { store.save(profile(), privateKey(), psk()) }
        assertTrue("damaged record was silently replaced", damaged.contentEquals(store.recordFile.readBytes()))
        assertTrue("validation deleted the AES key", keyStore().containsAlias(store.keyAlias))
    }

    fun testPublicProfileIsBoundToCiphertextByAad() {
        val originalProfile = profile()
        store.save(originalProfile, privateKey(), psk())
        val bytes = store.recordFile.readBytes()
        val replacement = profile("away").toByteArray(Charsets.UTF_8)
        assertEquals(originalProfile.toByteArray(Charsets.UTF_8).size, replacement.size)
        // Header: 8-byte magic, 4-byte format version, 4-byte profile length.
        replacement.copyInto(bytes, 16)
        store.recordFile.writeBytes(bytes)
        expectCode(StoreException.Code.CORRUPT) { store.load() }
    }

    fun testMissingWrappingKeyIsNotRegenerated() {
        store.save(profile(), privateKey(), psk())
        val original = store.recordFile.readBytes()
        keyStore().deleteEntry(store.keyAlias)
        expectCode(StoreException.Code.KEY_UNAVAILABLE) { store.load() }
        expectCode(StoreException.Code.KEY_UNAVAILABLE) { store.preflight() }
        expectCode(StoreException.Code.KEY_UNAVAILABLE) { store.save(profile(), privateKey(), psk()) }
        assertFalse("missing key was silently regenerated", keyStore().containsAlias(store.keyAlias))
        assertTrue("record changed after key loss", original.contentEquals(store.recordFile.readBytes()))
    }

    fun testDeleteRemovesEnvelopeAndWrappingKey() {
        store.save(profile(), privateKey(), psk())
        assertTrue(keyStore().containsAlias(store.keyAlias))
        store.delete()
        assertNull(store.load())
        assertFalse(store.recordFile.exists())
        assertFalse(keyStore().containsAlias(store.keyAlias))
        store.delete() // idempotent
    }

    fun testDeniedConnectionSurvivesRestartAndEditsWithoutReplacingCredentials() {
        val saved = store.save(profile(), privateKey(), psk())
        val bytes = store.recordFile.readBytes()
        assertFalse(saved.accessDenied)
        assertFalse(store.setAccessDenied(profile("away"), true))
        assertTrue(store.setAccessDenied(saved.profileJson, true))
        val reopened = ProfileStore(instrumentation.targetContext, namespace)
        assertEquals(saved.copy(accessDenied = true), reopened.load())
        assertTrue(bytes.contentEquals(store.recordFile.readBytes()))
        val edited = reopened.updateSettings(saved.profileJson, ConnectionSettings(listOf("192.0.2.15:51888"), ""))
        assertTrue(edited.accessDenied)
        assertFalse(store.setAccessDenied(saved.profileJson, false))
        assertEquals(edited, store.load())
        assertTrue(reopened.setAccessDenied(edited.profileJson, false))
        assertEquals(edited.copy(accessDenied = false), store.load())
        store.openSecrets().use { keys ->
            assertTrue(keys.privateKey.contentEquals(privateKey()))
            assertTrue(keys.presharedKey.contentEquals(psk()))
        }
    }

    fun testDeletingDeniedConnectionClearsFenceAndRejectsLateWrite() {
        val old = store.save(profile(), privateKey(), psk())
        assertTrue(store.setAccessDenied(old.profileJson, true))
        store.delete()
        assertFalse(store.setAccessDenied(old.profileJson, true))
        val replacement = store.save(profile("away"), privateKey(), psk())
        assertFalse(store.setAccessDenied(old.profileJson, true))
        assertFalse(replacement.accessDenied)
        assertEquals(replacement, store.load())
    }

    fun testInvalidInputsAreRejectedAndArraysCleared() {
        val privateKey = privateKey()
        val psk = psk()
        expectCode(StoreException.Code.INVALID_PROFILE) {
            store.save("{\"private_key\":\"not allowed\"}", privateKey, psk)
        }
        assertTrue(privateKey.all { it == 0.toByte() })
        assertTrue(psk.all { it == 0.toByte() })
        val zero = ByteArray(32)
        val nextPsk = psk()
        expectCode(StoreException.Code.INVALID_KEY) { store.save(profile(), zero, nextPsk) }
        assertTrue(nextPsk.all { it == 0.toByte() })
        assertNull(store.load())
        assertFalse("invalid input created an AES key", keyStore().containsAlias(store.keyAlias))
    }

    fun testSettingsResealChangesOnlyEndpointsAndResolverAndKeepsKeys() {
        val saved = store.save(profile(), privateKey(), psk())
        val original = store.recordFile.readBytes()
        val nextSettings = ConnectionSettings(listOf("192.0.2.15:51888", "home.example:51888"), "192.0.2.53:53")
        val updated = store.updateSettings(saved.profileJson, nextSettings)
        assertEquals(nextSettings, ConnectionSettings.fromProfile(updated))
        assertEquals("192.0.2.15:51888", updated.endpoint)
        val oldIdentity = JSONObject(saved.profileJson).apply { remove("endpoints"); remove("resolver") }
        val newIdentity = JSONObject(updated.profileJson).apply { remove("endpoints"); remove("resolver") }
        assertEquals("edit changed immutable profile metadata", oldIdentity.toString(), newIdentity.toString())
        assertFalse("edit reused the old envelope", original.contentEquals(store.recordFile.readBytes()))
        store.openSecrets().use { keys ->
            assertTrue(keys.privateKey.contentEquals(privateKey()))
            assertTrue(keys.presharedKey.contentEquals(psk()))
        }
        val reopened = ProfileStore(instrumentation.targetContext, namespace)
        assertEquals(updated, reopened.load())
        assertFalse(store.editRollbackFile.exists())
        assertFalse(store.editStageFile.exists())
        val reset = store.updateSettings(updated.profileJson, nextSettings.copy(resolver = ""))
        assertFalse(JSONObject(reset.profileJson).has("resolver"))
    }

    fun testInvalidSettingsAndStaleEditLeaveCommittedEnvelopeUntouched() {
        val saved = store.save(profile(), privateKey(), psk())
        val original = store.recordFile.readBytes()
        val invalid = listOf(
            ConnectionSettings(emptyList(), ""),
            ConnectionSettings(listOf("192.0.2.1:0"), ""),
            ConnectionSettings(listOf("192.0.2.1:51888"), "example.com:53"),
            ConnectionSettings(listOf("192.0.2.1:51888"), "192.0.2.53:0")
        )
        invalid.forEach { settings ->
            expectCode(StoreException.Code.INVALID_SETTINGS) { store.updateSettings(saved.profileJson, settings) }
            assertTrue("invalid edit altered storage", original.contentEquals(store.recordFile.readBytes()))
        }
        expectCode(StoreException.Code.CHANGED) {
            store.updateSettings(profile("away"), ConnectionSettings(listOf("192.0.2.1:51888"), ""))
        }
        assertTrue(original.contentEquals(store.recordFile.readBytes()))
        assertEquals(saved, store.load())
    }

    fun testSettingsSaveFailurePreservesOldRecordAndKey() {
        val saved = store.save(profile(), privateKey(), psk())
        val original = store.recordFile.readBytes()
        // Only this test namespace is obstructed, before any main-record write.
        assertTrue(store.editStageFile.mkdir())
        val obstruction = File(store.editStageFile, "occupied").apply { writeText("test") }
        try {
            expectCode(StoreException.Code.IO) {
                store.updateSettings(saved.profileJson, ConnectionSettings(listOf("192.0.2.1:51888"), ""))
            }
            assertTrue("failed edit changed the old record", original.contentEquals(store.recordFile.readBytes()))
            assertTrue("failed edit removed the wrapping key", keyStore().containsAlias(store.keyAlias))
        } finally {
            assertTrue(obstruction.delete())
            assertTrue(store.editStageFile.delete())
        }
        assertEquals(saved, store.load())
    }

    fun testInterruptedEditRecoversAuthenticatedOldEnvelopeAfterReopen() {
        val original = store.save(profile(), privateKey(), psk())
        val originalBytes = store.recordFile.readBytes()
        store.updateSettings(original.profileJson, ConnectionSettings(listOf("192.0.2.1:51888"), ""))
        // Model a crash after committing the replacement but before acknowledging
        // the edit by removing the durable encrypted recovery record.
        store.editRollbackFile.writeBytes(originalBytes)
        val reopened = ProfileStore(instrumentation.targetContext, namespace)
        assertEquals(original, reopened.load())
        assertTrue(originalBytes.contentEquals(store.recordFile.readBytes()))
        assertFalse(store.editRollbackFile.exists())
        reopened.openSecrets().use { assertTrue(it.privateKey.contentEquals(privateKey())) }
        // An interrupted stage was never published, so the current record wins.
        store.editStageFile.writeBytes(byteArrayOf(1, 2, 3))
        assertEquals(original, ProfileStore(instrumentation.targetContext, namespace).load())
        assertFalse(store.editStageFile.exists())
    }

    fun testDamagedEditRecoveryNeverReplacesUsableCommittedRecord() {
        store.save(profile(), privateKey(), psk())
        val original = store.recordFile.readBytes()
        store.editRollbackFile.writeBytes(original.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() })
        expectCode(StoreException.Code.CORRUPT) { store.load() }
        assertTrue(original.contentEquals(store.recordFile.readBytes()))
        assertTrue("damaged recovery was silently removed", store.editRollbackFile.exists())
    }

    fun testSettingsEditNeverRegeneratesMissingWrappingKey() {
        val saved = store.save(profile(), privateKey(), psk())
        val original = store.recordFile.readBytes()
        keyStore().deleteEntry(store.keyAlias)
        expectCode(StoreException.Code.KEY_UNAVAILABLE) {
            store.updateSettings(saved.profileJson, ConnectionSettings(listOf("192.0.2.1:51888"), ""))
        }
        assertFalse(keyStore().containsAlias(store.keyAlias))
        assertTrue(original.contentEquals(store.recordFile.readBytes()))
        assertFalse(store.editRollbackFile.exists())
    }

    private fun expectCode(code: StoreException.Code, block: () -> Unit) {
        try {
            block()
        } catch (failure: StoreException) {
            assertEquals("unexpected local storage failure", code, failure.code)
            assertNull("local failure retained a platform exception", failure.cause)
            return
        }
        fail("operation did not reject invalid storage state")
    }

    private fun privateKey(): ByteArray = ByteArray(32) { (it + 17).toByte() }.apply {
        this[0] = (this[0].toInt() and 248).toByte()
        this[31] = (this[31].toInt() and 127 or 64).toByte()
    }

    private fun psk(): ByteArray = ByteArray(32) { (it + 93).toByte() }

    private fun profile(name: String = "home"): String = JSONObject().apply {
        put("schema", 1)
        put("name", name)
        put("device_name", "Test phone")
        put("device_id", "dev_test")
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

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun contains(haystack: ByteArray, needle: ByteArray): Boolean =
        (0..haystack.size - needle.size).any { offset ->
            needle.indices.all { index -> haystack[offset + index] == needle[index] }
        }
}
