package local.lazywolf.client.storage

import android.content.Context
import android.util.AtomicFile
import local.lazywolf.go.lwmobile.Lwmobile
import org.json.JSONObject
import org.json.JSONArray
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.ConcurrentHashMap

/**
 * One connection, committed in one AtomicFile envelope. Its public JSON and
 * encrypted keys cannot be committed at different generations. The entire JSON
 * is authenticated with GCM AAD. This is CE/no-backup storage, never device
 * protected storage. All methods perform disk/Keystore work: use a worker thread.
 */
class ProfileStore(context: Context, namespace: String = "connection") {
    private val app = context.applicationContext
    private val safeNamespace = namespace.also {
        require(it.matches(Regex("[a-z0-9][a-z0-9_-]{0,63}"))) { "Invalid storage namespace" }
    }
    internal val recordFile = File(File(app.noBackupFilesDir, "lazywolf"), "$safeNamespace.bin")
    internal val keyAlias = "lazywolf.vault.v1.$safeNamespace"
    private val atomic = AtomicFile(recordFile)
    private val vault = KeyVault(app, keyAlias)
    private val lock = locks.getOrPut(recordFile.absolutePath) { Any() }
    internal val editRollbackFile = File(recordFile.parentFile, "$safeNamespace.edit-rollback")
    internal val editStageFile = File(recordFile.parentFile, "$safeNamespace.edit-stage")
    internal val claimMarkerFile = File(recordFile.parentFile, "$safeNamespace.claim-pending")
    private val claimMarker = AtomicFile(claimMarkerFile)
    private val deniedFile = File(recordFile.parentFile, "$safeNamespace.access-denied")
    private val deniedMarker = AtomicFile(deniedFile)
    // Separate from the fixed 64-byte key envelope: LWRP HELLO secret only.
    internal val relayFile = File(recordFile.parentFile, "$safeNamespace.relay.bin")
    private val relayAtomic = AtomicFile(relayFile)

    /** No token, key, server address or profile is stored in this marker. */
    fun beginClaim() = synchronized(lock) {
        ensureEmpty()
        if (claimMarkerExists()) fail(StoreException.Code.IO)
        ensureDirectory()
        val bytes = "lazywolf.claim.pending.v1\n".toByteArray(Charsets.US_ASCII)
        writeAtomic(claimMarker, bytes)
        try {
            if (!claimMarker.openRead().use { it.readBytes() }.contentEquals(bytes)) fail(StoreException.Code.IO)
        } catch (error: StoreException) { throw error }
        catch (_: Exception) { fail(StoreException.Code.IO) }
    }

    /** Any marker generation is conservative evidence of an interrupted claim. */
    fun hasPendingClaim(): Boolean = synchronized(lock) { claimMarkerExists() }

    /** Called only for a verified saved profile, known-unused attempt, or explicit acknowledgement. */
    fun clearPendingClaim() = synchronized(lock) {
        claimMarker.delete()
        if (claimMarkerExists()) fail(StoreException.Code.IO)
    }

    /** Recheck authentication under the same namespace lock before cleanup. */
    fun clearPendingClaimIfSaved(): Boolean = synchronized(lock) {
        if (!recordExists()) return@synchronized false
        openRecord(readRecord()).close()
        clearPendingClaim()
        true
    }

    /** Acknowledgement may clear only while there is no saved or recoverable record. */
    fun acknowledgePendingClaim(): Boolean = synchronized(lock) {
        if (recordExists()) return@synchronized false
        clearPendingClaim()
        true
    }

    private fun claimMarkerExists(): Boolean = claimMarkerFile.exists() ||
        File(claimMarkerFile.path + ".bak").exists() || File(claimMarkerFile.path + ".new").exists()

    /** Fail locally before consuming a one-time claim when storage cannot work. */
    fun preflight() = synchronized(lock) {
        ensureEmpty()
        ensureDirectory()
        val probe = ByteArray(64).also { SecureRandom().nextBytes(it) }
        val aad = "lazywolf.preflight.v1:$safeNamespace".toByteArray(Charsets.UTF_8)
        val probeFile = AtomicFile(File(recordFile.parentFile, "$safeNamespace.probe"))
        try {
            val key = vault.prepare()
            val sealed = vault.encrypt(key, probe, aad)
            val unsealed = vault.decrypt(key, sealed, aad)
            try {
                if (!MessageDigest.isEqual(probe, unsealed)) fail(StoreException.Code.KEY_UNAVAILABLE)
            } finally { unsealed.fill(0) }
            writeAtomic(probeFile, sealed.ciphertext)
            val readBack = probeFile.openRead().use { it.readBytes() }
            if (!MessageDigest.isEqual(readBack, sealed.ciphertext)) fail(StoreException.Code.IO)
        } catch (error: StoreException) {
            throw error
        } catch (_: Exception) {
            fail(StoreException.Code.IO)
        } finally {
            probe.fill(0)
            probeFile.delete()
        }
    }

    /** Authenticates both metadata and keys; a broken record is never "empty". */
    fun load(): StoredProfile? = synchronized(lock) {
        if (!recordExists()) return@synchronized null
        val record = readRecord()
        openRecord(record).use { withAccessState(record.profile) }
    }

    /** Bind an authenticated decision to this exact saved connection under the
     * same lock as edits/deletion. Keep all keys available for a later recheck. */
    fun setAccessDenied(expectedProfileJson: String, denied: Boolean): Boolean = synchronized(lock) {
        if (!recordExists()) return@synchronized false
        val record = readRecord()
        if (record.profile.profileJson != expectedProfileJson) return@synchronized false
        openRecord(record).close()
        if (denied) {
            val identity = accessIdentity(record.profile)
            writeAtomic(deniedMarker, identity)
            if (!identity.contentEquals(readDeniedMarker())) fail(StoreException.Code.IO)
        } else {
            clearAccessMarker()
        }
        true
    }

    // A local restriction can survive endpoint or resolver edits, but never
    // migrate to another device. Store no address, identifier or credential.
    private fun accessIdentity(profile: StoredProfile): ByteArray {
        val value = JSONObject(profile.profileJson)
        val identity = JSONArray().put(value.optString("server_public_key"))
            .put(value.optString("console_origin")).put(profile.deviceId)
        return MessageDigest.getInstance("SHA-256").digest(identity.toString().toByteArray(Charsets.UTF_8))
    }

    private fun accessMarkerExists(): Boolean = deniedFile.exists() ||
        File(deniedFile.path + ".bak").exists() || File(deniedFile.path + ".new").exists()

    private fun readDeniedMarker(): ByteArray? =
        try { deniedMarker.openRead().use { input ->
            val bytes = ByteArray(32)
            DataInputStream(input).readFully(bytes)
            bytes.takeIf { input.read() == -1 }
        } } catch (_: Exception) { null }

    private fun withAccessState(profile: StoredProfile): StoredProfile {
        if (!accessMarkerExists()) return profile
        // An interrupted or corrupt write cannot authorize a start. A successful
        // check can still clear the marker using the original credential.
        val marker = readDeniedMarker()
        return profile.copy(accessDenied = marker == null || marker.contentEquals(accessIdentity(profile)))
    }

    private fun clearAccessMarker() {
        if (!accessMarkerExists()) return
        deniedMarker.delete()
        if (accessMarkerExists()) fail(StoreException.Code.IO)
    }

    /**
     * Commits a new connection only. Key arrays are consumed and cleared on every
     * exit. Claim mutates privateKey by clamping it; callers must invoke this only
     * AFTER Claim returns. A caller retaining data for a retry must pass copies.
     *
     * relaySecret is the optional 32-byte LWRP HELLO secret from Claim. It is sealed
     * in a separate file so the fixed 64-byte key envelope stays compatible with
     * older records. Null or all-zero means no relay was delivered.
     */
    fun save(
        profileJson: String,
        privateKey: ByteArray,
        presharedKey: ByteArray,
        relaySecret: ByteArray? = null
    ): StoredProfile {
        try {
            return synchronized(lock) {
                ensureEmpty()
                val profile = parseProfile(profileJson, StoreException.Code.INVALID_PROFILE)
                checkKeys(privateKey, presharedKey, StoreException.Code.INVALID_KEY)
                val relay = normalizedRelaySecret(profileJson, relaySecret)
                ensureDirectory()
                clearAccessMarker()
                val profileBytes = profileJson.toByteArray(Charsets.UTF_8)
                val plaintext = ByteArray(64)
                privateKey.copyInto(plaintext, 0)
                presharedKey.copyInto(plaintext, 32)
                val key = vault.prepare()
                val sealed = try {
                    vault.encrypt(key, plaintext, aad(profile))
                } finally { plaintext.fill(0) }
                val envelope = encode(profileBytes, sealed)
                val relayEnvelope = relay?.let { secret ->
                    try {
                        encodeRelay(vault.encrypt(key, secret, relayAad(profile)))
                    } finally { secret.fill(0) }
                }
                var startedWrite = false
                try {
                    startedWrite = true
                    writeAtomic(atomic, envelope)
                    if (relayEnvelope != null) {
                        writeAtomic(relayAtomic, relayEnvelope)
                    } else {
                        relayAtomic.delete()
                    }
                    val committed = readRecord()
                    if (committed.profile.profileJson != profileJson) fail(StoreException.Code.IO)
                    openRecord(committed).use { keys ->
                        if (!MessageDigest.isEqual(privateKey, keys.privateKey) ||
                            !MessageDigest.isEqual(presharedKey, keys.presharedKey)) fail(StoreException.Code.IO)
                    }
                    if (relayEnvelope != null) {
                        val opened = openRelaySecretLocked(committed.profile)
                            ?: fail(StoreException.Code.IO)
                        opened.fill(0)
                    } else if (relayFile.exists()) {
                        fail(StoreException.Code.IO)
                    }
                    committed.profile
                } catch (_: Exception) {
                    // The store was empty under our namespace lock. Remove only
                    // this failed new transaction, never an earlier connection.
                    if (startedWrite) {
                        atomic.delete()
                        relayAtomic.delete()
                    }
                    fail(StoreException.Code.IO)
                }
            }
        } finally {
            privateKey.fill(0)
            presharedKey.fill(0)
            relaySecret?.fill(0)
        }
    }

    /** Unseals the HELLO secret when a relay file exists; null when absent. */
    fun openRelaySecret(): ByteArray? = synchronized(lock) {
        if (!recordExists() || !relayFile.exists()) return@synchronized null
        openRelaySecretLocked(readRecord().profile)
    }

    fun openSecrets(): SecretMaterial = synchronized(lock) {
        if (!recordExists()) fail(StoreException.Code.CORRUPT)
        openRecord(readRecord())
    }

    /**
     * Re-seals only the allowed public fields using the existing wrapping key and
     * a fresh IV. An encrypted rollback envelope survives interrupted commits;
     * read/load recovers it before returning any profile. No key is regenerated.
     */
    fun updateSettings(expectedProfileJson: String, settings: ConnectionSettings): StoredProfile = synchronized(lock) {
        val previous = readRecord()
        if (previous.profile.profileJson != expectedProfileJson) fail(StoreException.Code.CHANGED)
        openRecord(previous).use { keys ->
            val nextJson = try {
                JSONObject(previous.profile.profileJson).apply {
                    put("endpoints", JSONArray(settings.endpoints))
                    if (settings.resolver.isBlank()) remove("resolver") else put("resolver", settings.resolver)
                }.toString()
            } catch (_: Exception) { fail(StoreException.Code.INVALID_SETTINGS) }
            val next = parseProfile(nextJson, StoreException.Code.INVALID_SETTINGS)
            if (ConnectionSettings.fromProfile(previous.profile) == settings) return@synchronized withAccessState(previous.profile)
            val plaintext = ByteArray(64)
            keys.privateKey.copyInto(plaintext, 0)
            keys.presharedKey.copyInto(plaintext, 32)
            val key = vault.existing()
            val sealed = try { vault.encrypt(key, plaintext, aad(next)) }
                finally { plaintext.fill(0) }
            val candidate = Record(next, sealed)
            verifyKeys(candidate, keys)
            val nextBytes = encode(nextJson.toByteArray(Charsets.UTF_8), sealed)
            val previousBytes = encode(previous.profile.profileJson.toByteArray(Charsets.UTF_8), previous.sealed)
            val nextRelay = if (relayFile.exists()) {
                val secret = openRelaySecretLocked(previous.profile) ?: fail(StoreException.Code.CORRUPT)
                try {
                    encodeRelay(vault.encrypt(key, secret, relayAad(next)))
                } finally { secret.fill(0) }
            } else null
            try {
                // Publish a complete, authenticated recovery file atomically;
                // an interrupted staging write can never become the recovery file.
                FileOutputStream(editStageFile).use { stream ->
                    stream.write(previousBytes)
                    stream.flush()
                    stream.fd.sync()
                }
                if (!editStageFile.readBytes().contentEquals(previousBytes)) fail(StoreException.Code.IO)
                Files.move(editStageFile.toPath(), editRollbackFile.toPath(), StandardCopyOption.ATOMIC_MOVE)
                writeAtomic(atomic, nextBytes)
                if (nextRelay != null) writeAtomic(relayAtomic, nextRelay)
                val committed = readRecordOnly()
                if (committed.profile.profileJson != nextJson) fail(StoreException.Code.IO)
                verifyKeys(committed, keys)
                if (nextRelay != null) {
                    val opened = openRelaySecretLocked(committed.profile) ?: fail(StoreException.Code.IO)
                    opened.fill(0)
                }
                if (!editRollbackFile.delete()) fail(StoreException.Code.IO)
                withAccessState(committed.profile)
            } catch (_: Exception) {
                // If storage is still unavailable, keep the recovery envelope.
                // The next read attempts recovery; never erase a usable old key.
                try { recoverEdit() } catch (_: Exception) { /* Recovery remains pending. */ }
                fail(StoreException.Code.IO)
            } finally {
                if (!editRollbackFile.exists()) editStageFile.delete()
            }
        }
    }

    /** One authenticated snapshot; callers wipe the returned PSK after the bounded request. */
    internal fun openCatalogKey(expectedProfileJson: String): ByteArray = synchronized(lock) {
        val record = readRecord()
        if (record.profile.profileJson != expectedProfileJson || record.profile.catalogVersion != 1) {
            fail(StoreException.Code.INVALID_PROFILE)
        }
        openRecord(record).use { it.presharedKey.copyOf() }
    }

    /** Local-only deletion. The server's device must be revoked separately. */
    fun delete() = synchronized(lock) {
        // When a verified profile exists, a leftover marker belongs to its
        // completed save. Clear it first, while the profile remains readable;
        // otherwise preserve the marker for the user to acknowledge.
        val authenticated = if (recordExists()) try {
            openRecord(readRecord()).close()
            true
        } catch (_: Exception) { false } else false
        if (authenticated && claimMarkerExists()) clearPendingClaim()
        // Crypto-erase first; if the Keystore fails, preserve the record for retry.
        vault.delete()
        atomic.delete()
        relayAtomic.delete()
        clearAccessMarker()
        editRollbackFile.delete()
        editStageFile.delete()
        AtomicFile(File(recordFile.parentFile, "$safeNamespace.probe")).delete()
        if (recordExists()) fail(StoreException.Code.IO)
    }

    private fun ensureEmpty() {
        if (recordExists()) {
            // A corrupt/missing-key record remains recoverable by explicit deletion.
            val record = readRecord()
            openRecord(record).close()
            fail(StoreException.Code.EXISTS)
        }
    }

    private fun ensureDirectory() {
        try {
            val directory = recordFile.parentFile ?: fail(StoreException.Code.IO)
            if (!directory.isDirectory && !directory.mkdirs()) fail(StoreException.Code.IO)
        } catch (error: StoreException) {
            throw error
        } catch (_: Exception) { fail(StoreException.Code.IO) }
    }

    private fun recordExists(): Boolean = editRollbackFile.exists() || recordFile.exists() ||
        File(recordFile.path + ".bak").exists() || File(recordFile.path + ".new").exists()

    private fun readRecord(): Record {
        try {
            recoverEdit()
            return readRecordOnly()
        } catch (error: StoreException) { throw error }
        catch (_: Exception) { fail(StoreException.Code.IO) }
    }

    private fun recoverEdit() {
        if (!editRollbackFile.exists()) {
            // Staging precedes any mutation of the committed envelope.
            if (editStageFile.exists() && !editStageFile.delete()) fail(StoreException.Code.IO)
            return
        }
        val bytes = readBounded(editRollbackFile.inputStream())
        openRecord(decode(bytes)).close() // Never restore unauthenticated bytes.
        writeAtomic(atomic, bytes)
        val restored = readRecordOnly()
        openRecord(restored).close()
        if (!encode(restored.profile.profileJson.toByteArray(Charsets.UTF_8), restored.sealed).contentEquals(bytes)) fail(StoreException.Code.IO)
        if (!editRollbackFile.delete()) fail(StoreException.Code.IO)
        if (editStageFile.exists() && !editStageFile.delete()) fail(StoreException.Code.IO)
    }

    private fun readBounded(source: java.io.InputStream): ByteArray = source.use { input ->
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (output.size() + count > MAX_RECORD_BYTES) fail(StoreException.Code.CORRUPT)
            output.write(buffer, 0, count)
        }
        output.toByteArray()
    }

    private fun readRecordOnly(): Record {
        try { return decode(readBounded(atomic.openRead())) }
        catch (error: StoreException) { throw error }
        catch (_: Exception) { fail(StoreException.Code.CORRUPT) }
    }

    private fun decode(data: ByteArray): Record {
        try {
            DataInputStream(ByteArrayInputStream(data)).use { input ->
                val magic = ByteArray(MAGIC.size)
                input.readFully(magic)
                if (!magic.contentEquals(MAGIC) || input.readInt() != 1) fail(StoreException.Code.CORRUPT)
                val profileSize = input.readInt()
                if (profileSize !in 1..MAX_PROFILE_BYTES || input.available() != profileSize + 12 + 80) {
                    fail(StoreException.Code.CORRUPT)
                }
                val profileBytes = ByteArray(profileSize).also { input.readFully(it) }
                val profileText = profileBytes.toString(Charsets.UTF_8)
                if (!profileText.toByteArray(Charsets.UTF_8).contentEquals(profileBytes)) fail(StoreException.Code.CORRUPT)
                val profile = parseProfile(profileText, StoreException.Code.CORRUPT)
                val iv = ByteArray(12).also { input.readFully(it) }
                val ciphertext = ByteArray(80).also { input.readFully(it) }
                return Record(profile, KeyVault.Sealed(iv, ciphertext))
            }
        } catch (error: StoreException) {
            throw error
        } catch (_: Exception) { fail(StoreException.Code.CORRUPT) }
    }

    private fun verifyKeys(record: Record, expected: SecretMaterial) {
        openRecord(record).use { actual ->
            if (!MessageDigest.isEqual(expected.privateKey, actual.privateKey) ||
                !MessageDigest.isEqual(expected.presharedKey, actual.presharedKey)) fail(StoreException.Code.IO)
        }
    }

    private fun openRecord(record: Record): SecretMaterial {
        val plaintext = vault.decrypt(vault.existing(), record.sealed, aad(record.profile))
        var privateKey: ByteArray? = null
        var presharedKey: ByteArray? = null
        try {
            if (plaintext.size != 64) fail(StoreException.Code.CORRUPT)
            privateKey = plaintext.copyOfRange(0, 32)
            presharedKey = plaintext.copyOfRange(32, 64)
            checkKeys(privateKey, presharedKey, StoreException.Code.CORRUPT)
            return SecretMaterial(privateKey, presharedKey)
        } catch (error: Exception) {
            privateKey?.fill(0)
            presharedKey?.fill(0)
            throw error
        } finally { plaintext.fill(0) }
    }

    private fun parseProfile(json: String, errorCode: StoreException.Code): StoredProfile {
        try {
            if (json.toByteArray(Charsets.UTF_8).size > MAX_PROFILE_BYTES) fail(errorCode)
            // One strict rule set shared with the Go claim and tunnel APIs.
            Lwmobile.validateProfile(json)
            val value = JSONObject(json)
            if (!value.getBoolean("preshared_key")) fail(errorCode)
            return StoredProfile(json, value.getString("name"), value.optString("device_name"),
                value.optString("device_id"), value.getJSONArray("endpoints").getString(0),
                value.getString("address"), value.optInt("catalog_version", 0))
        } catch (_: Exception) { fail(errorCode) }
    }

    private fun checkKeys(privateKey: ByteArray, psk: ByteArray, errorCode: StoreException.Code) {
        if (privateKey.size != 32 || psk.size != 32 || privateKey.all { it == 0.toByte() } ||
            psk.all { it == 0.toByte() }) fail(errorCode)
        // Enforce the post-Claim contract, catching accidental pre-clamp storage.
        if (privateKey[0].toInt() and 7 != 0 || privateKey[31].toInt() and 0x80 != 0 ||
            privateKey[31].toInt() and 0x40 == 0) fail(errorCode)
    }

    private fun aad(profile: StoredProfile): ByteArray {
        val prefix = "lazywolf.secrets.v1\u0000$safeNamespace\u0000${profile.name}\u0000".toByteArray(Charsets.UTF_8)
        return prefix + MessageDigest.getInstance("SHA-256").digest(profile.profileJson.toByteArray(Charsets.UTF_8))
    }


    private fun normalizedRelaySecret(profileJson: String, relaySecret: ByteArray?): ByteArray? {
        val hasRelayMeta = try {
            val o = JSONObject(profileJson)
            o.optString("relay_url").isNotBlank() || o.optString("relay_spki_sha256").isNotBlank()
        } catch (_: Exception) { false }
        if (!hasRelayMeta) {
            if (relaySecret != null && relaySecret.any { it != 0.toByte() }) fail(StoreException.Code.INVALID_KEY)
            return null
        }
        if (relaySecret == null || relaySecret.size != 32 || relaySecret.all { it == 0.toByte() }) {
            fail(StoreException.Code.INVALID_KEY)
        }
        return relaySecret.copyOf()
    }

    private fun relayAad(profile: StoredProfile): ByteArray {
        val prefix = "lazywolf.relay.v1\u0000$safeNamespace\u0000${profile.name}\u0000".toByteArray(Charsets.UTF_8)
        return prefix + MessageDigest.getInstance("SHA-256").digest(profile.profileJson.toByteArray(Charsets.UTF_8))
    }

    private fun encodeRelay(sealed: KeyVault.Sealed): ByteArray {
        // 32-byte plaintext + 16-byte GCM tag => 48-byte ciphertext.
        if (sealed.iv.size != 12 || sealed.ciphertext.size != 48) fail(StoreException.Code.KEY_UNAVAILABLE)
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { output ->
            output.write(RELAY_MAGIC)
            output.writeInt(1)
            output.write(sealed.iv)
            output.write(sealed.ciphertext)
        }
        return bytes.toByteArray()
    }

    private fun openRelaySecretLocked(profile: StoredProfile): ByteArray? {
        if (!relayFile.exists()) return null
        val raw = try {
            relayAtomic.openRead().use { it.readBytes() }
        } catch (_: Exception) { fail(StoreException.Code.CORRUPT) }
        if (raw.size < RELAY_MAGIC.size + 4 + 12 + 48) fail(StoreException.Code.CORRUPT)
        val input = DataInputStream(ByteArrayInputStream(raw))
        val magic = ByteArray(RELAY_MAGIC.size).also { input.readFully(it) }
        if (!MessageDigest.isEqual(magic, RELAY_MAGIC)) fail(StoreException.Code.CORRUPT)
        if (input.readInt() != 1) fail(StoreException.Code.CORRUPT)
        val iv = ByteArray(12).also { input.readFully(it) }
        val ciphertext = ByteArray(48).also { input.readFully(it) }
        if (input.available() != 0) fail(StoreException.Code.CORRUPT)
        val plain = vault.decrypt(vault.existing(), KeyVault.Sealed(iv, ciphertext), relayAad(profile))
        try {
            if (plain.size != 32 || plain.all { it == 0.toByte() }) fail(StoreException.Code.CORRUPT)
            return plain.copyOf()
        } finally { plain.fill(0) }
    }

    private fun encode(profile: ByteArray, sealed: KeyVault.Sealed): ByteArray {
        if (sealed.iv.size != 12 || sealed.ciphertext.size != 80) fail(StoreException.Code.KEY_UNAVAILABLE)
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { output ->
            output.write(MAGIC)
            output.writeInt(1)
            output.writeInt(profile.size)
            output.write(profile)
            output.write(sealed.iv)
            output.write(sealed.ciphertext)
        }
        return bytes.toByteArray()
    }

    private fun writeAtomic(target: AtomicFile, bytes: ByteArray) {
        var stream: FileOutputStream? = null
        try {
            stream = target.startWrite()
            stream.write(bytes)
            stream.flush()
            stream.fd.sync()
            target.finishWrite(stream)
        } catch (_: Exception) {
            target.failWrite(stream)
            fail(StoreException.Code.IO)
        }
    }

    private class Record(val profile: StoredProfile, val sealed: KeyVault.Sealed)

    companion object {
        private val locks = ConcurrentHashMap<String, Any>()
        private val MAGIC = "LWVLT001".toByteArray(Charsets.US_ASCII)
        private val RELAY_MAGIC = "LWRLY001".toByteArray(Charsets.US_ASCII)
        private const val MAX_PROFILE_BYTES = 64 * 1024
        private const val MAX_RECORD_BYTES = MAX_PROFILE_BYTES + 8 + 4 + 4 + 12 + 80
        private fun fail(code: StoreException.Code): Nothing = throw StoreException(code)
    }
}
