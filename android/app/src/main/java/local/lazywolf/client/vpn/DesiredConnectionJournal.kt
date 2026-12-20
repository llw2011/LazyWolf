package local.lazywolf.client.vpn

import android.content.Context
import android.system.Os
import android.system.OsConstants
import android.util.AtomicFile
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.UUID

/**
 * The supervisor is the only writer. Workers must use IPC rather than read or
 * write this file. Synchronization here is process-local, not a file lock.
 *
 * This journal cannot distinguish an old ACTIVE from a user STOP that failed
 * or whose process died before it was written. Callers must not report STOP
 * as successful until it is committed and the VPN resources have closed.
 */
internal class DesiredConnectionJournal(
    private val storage: Storage,
    private val newGeneration: () -> UUID = UUID::randomUUID
) {
    internal constructor(context: Context) : this(AtomicDesiredConnectionStorage(context.applicationContext))

    enum class Desired { STOPPED, SAVED_ONLY, ACTIVE, REVOKED, UNKNOWN }
    data class Record(val desired: Desired, val generation: UUID?)
    sealed class Result {
        data class Applied(val record: Record) : Result()
        data object Stale : Result()
        data object Uncertain : Result()
    }

    /** Storage must return UNKNOWN for corrupt, partial or unreadable data. */
    interface Storage {
        fun read(): Record
        fun write(record: Record): Boolean
    }

    private var uncertain = false
    private val issued = mutableSetOf<UUID>()

    @Synchronized fun read(): Record {
        if (uncertain) return UNKNOWN
        val value = try { storage.read() } catch (_: Exception) { UNKNOWN } catch (_: LinkageError) { UNKNOWN }
        if (!valid(value)) {
            uncertain = true
            return UNKNOWN
        }
        value.generation?.let { issued.add(it) }
        return value
    }

    /** Only an explicit user connect after system consent may call this method. */
    @Synchronized fun explicitConnect(): Result {
        if (read().desired == Desired.UNKNOWN) return Result.Uncertain
        return commit(Desired.ACTIVE)
    }

    /** Persist before the claim. Only a later explicit Connect may release this
     * choice, even after package replacement, a reboot or a failed local save. */
    @Synchronized fun saveOnly(): Result = when (read().desired) {
        Desired.UNKNOWN -> Result.Uncertain
        Desired.ACTIVE -> Result.Stale
        else -> commit(Desired.SAVED_ONLY)
    }

    /**
     * Only an accepted VpnService start whose action is SERVICE_INTERFACE may
     * call this. The platform alone can deliver that action (BIND_VPN_SERVICE),
     * for always-on or a boot start, so it records the user's system setting
     * as ACTIVE without consulting isAlwaysOn(), which is unreliable before
     * establish(). UNKNOWN stays fail-closed. An existing ACTIVE keeps its
     * generation so stop actions owned by the current session remain valid.
     */
    @Synchronized fun systemAlwaysOnConnect(): Result {
        val current = read()
        if (current.desired == Desired.UNKNOWN) return Result.Uncertain
        if (current.desired == Desired.SAVED_ONLY) return Result.Stale
        if (current.desired == Desired.ACTIVE) return Result.Applied(current)
        return commit(Desired.ACTIVE)
    }

    /** Explicit user STOP may repair an uncertain record only after a verified write. */
    @Synchronized fun explicitStop(): Result = commit(Desired.STOPPED)

    /** A notification/old command may stop only the generation it actually owns. */
    @Synchronized fun stopIfCurrent(expected: UUID): Result {
        val current = read()
        if (current.desired == Desired.UNKNOWN) return Result.Uncertain
        if (current.desired != Desired.ACTIVE || current.generation != expected) return Result.Stale
        return commit(Desired.STOPPED)
    }

    /**
     * Only a caller that has authenticated the worker notification may invoke
     * this. onRevoke has no trustworthy event generation: conservatively fence
     * the current session, even if a late callback may stop a newer session.
     */
    @Synchronized fun revokeCurrent(): Result = commit(Desired.REVOKED)

    /**
     * A SERVICE_INTERFACE start recorded ACTIVE, then was dropped before any
     * tunnel existed. Never leave that ACTIVE behind, but fence only the
     * generation the start saw, so a later STOP, REVOKE or connect stands.
     */
    @Synchronized fun abandonSystemStart(expected: UUID): Result = revokeIfCurrent(expected)

    /**
     * A new app process found ACTIVE although no session of its own exists:
     * the process that owned the tunnel was killed (for example force-stopped
     * from system settings) without onRevoke or onDestroy, so nothing wrote
     * the end of that session. Record it as ended by the system, fenced to the
     * generation that was read, so a system start, connect or stop queued in
     * the meantime stands.
     */
    @Synchronized fun endDeadSession(expected: UUID): Result = revokeIfCurrent(expected)

    private fun revokeIfCurrent(expected: UUID): Result {
        val current = read()
        if (current.desired == Desired.UNKNOWN) return Result.Uncertain
        if (current.desired != Desired.ACTIVE || current.generation != expected) return Result.Stale
        return commit(Desired.REVOKED)
    }

    private fun commit(desired: Desired): Result {
        // Seed the collision fence even when STOP/revoke is the first operation
        // after process creation. Only an explicit fail-closed transition may
        // attempt to repair an unreadable record.
        if (!uncertain) {
            val current = read()
            // A stop (including the reservation before profile deletion) or
            // late revocation must not reopen Android's automatic start path.
            if (current.desired == Desired.SAVED_ONLY && desired != Desired.ACTIVE) return Result.Applied(current)
        }
        if (desired == Desired.ACTIVE && uncertain) return Result.Uncertain
        val id = try { newGeneration() }
            catch (_: Exception) { uncertain = true; return Result.Uncertain }
            catch (_: LinkageError) { uncertain = true; return Result.Uncertain }
        if (!issued.add(id)) { uncertain = true; return Result.Uncertain }
        val next = Record(desired, id)
        val saved = try { storage.write(next) } catch (_: Exception) { false } catch (_: LinkageError) { false }
        val verified = if (saved) {
            try { storage.read() == next } catch (_: Exception) { false } catch (_: LinkageError) { false }
        } else false
        if (!verified) { uncertain = true; return Result.Uncertain }
        uncertain = false
        return Result.Applied(next)
    }

    private fun valid(record: Record): Boolean = when (record.desired) {
        Desired.UNKNOWN -> false
        Desired.ACTIVE, Desired.REVOKED, Desired.SAVED_ONLY -> record.generation != null
        Desired.STOPPED -> true // null is the first-install state only.
    }

    companion object {
        val UNKNOWN = Record(Desired.UNKNOWN, null)
        val FIRST_INSTALL = Record(Desired.STOPPED, null)
    }
}

/**
 * No AtomicFile.openRead(): it can mutate backup files while resolving an
 * interrupted transaction. An unresolved .new/.bak is UNKNOWN and blocks
 * ACTIVE. A deliberate STOP/REVOKED may attempt to replace it; success requires
 * a matching final base and no remaining sidecars.
 */
internal class AtomicDesiredConnectionStorage(private val context: Context) : DesiredConnectionJournal.Storage {
    private val directory: File get() = context.noBackupFilesDir
    private val base: File get() = File(directory, FILE_NAME)

    private fun names(): Set<String>? {
        val dir = directory
        if (!dir.isDirectory) return null
        return dir.list()?.toSet()
    }

    @Synchronized override fun read(): DesiredConnectionJournal.Record {
      return try {
        val existing = names() ?: return DesiredConnectionJournal.UNKNOWN
        readBase(existing, ignoreNew = false)
      } catch (_: Exception) { DesiredConnectionJournal.UNKNOWN }
    }

    /** Never follows a symlink; all names are fixed within the private directory. */
    private fun safeRegularFile(name: String): Boolean {
        if (name !in setOf(base.name, "${base.name}.new", "${base.name}.bak")) return false
        val dir = directory.canonicalFile
        if (!dir.isDirectory) return false
        val file = File(dir, name)
        if (file.parentFile != dir) return false
        val info = Os.lstat(file.path)
        return OsConstants.S_ISREG(info.st_mode) && info.st_nlink == 1L
    }

    /** Direct read does not let AtomicFile restore a legacy backup. */
    private fun readBase(existing: Set<String>, ignoreNew: Boolean): DesiredConnectionJournal.Record {
        if ("${base.name}.bak" in existing || (!ignoreNew && "${base.name}.new" in existing))
            return DesiredConnectionJournal.UNKNOWN
        if (base.name !in existing) return DesiredConnectionJournal.FIRST_INSTALL
        val file = base
        if (!safeRegularFile(base.name)) return DesiredConnectionJournal.UNKNOWN
        // Open without following a symlink; inspect the opened descriptor too.
        val fd = Os.open(file.path, OsConstants.O_RDONLY or OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, 0)
        val input = try { FileInputStream(fd) } catch (error: Exception) {
            try { Os.close(fd) } catch (_: Exception) { }
            throw error
        }
        val bytes = input.use {
            val info = Os.fstat(fd)
            if (!OsConstants.S_ISREG(info.st_mode) || info.st_nlink != 1L || info.st_size !in 0..MAX_BYTES.toLong())
                return DesiredConnectionJournal.UNKNOWN
            val buffer = ByteArray(MAX_BYTES + 1)
            var count = 0
            while (count < buffer.size) {
                val n = it.read(buffer, count, buffer.size - count)
                if (n < 0) break
                if (n == 0) throw IOException("incomplete read")
                count += n
            }
            if (count > MAX_BYTES) return DesiredConnectionJournal.UNKNOWN
            buffer.copyOf(count)
        }
        return decode(bytes)
    }

    @Synchronized override fun write(record: DesiredConnectionJournal.Record): Boolean {
        val value = encode(record) ?: return false
        // ACTIVE cannot resolve a corrupt or interrupted transaction. Explicit
        // STOP/REVOKED may attempt repair, with strict post-write readback.
        val file = try {
            val existing = names() ?: return false
            // On some Android versions AtomicFile writes the .new path directly.
            // Reject symlinks, hard links and non-files before touching any path.
            for (name in listOf(base.name, "${base.name}.new", "${base.name}.bak")) {
                if (name in existing && !safeRegularFile(name)) return false
            }
            if (record.desired == DesiredConnectionJournal.Desired.ACTIVE &&
                read().desired == DesiredConnectionJournal.Desired.UNKNOWN) return false
            AtomicFile(base)
        } catch (_: Exception) { return false }
        var stream: FileOutputStream? = null
        return try {
            stream = file.startWrite()
            stream.write(value)
            stream.fd.sync()
            file.finishWrite(stream)
            stream = null
            if (record.desired != DesiredConnectionJournal.Desired.ACTIVE) {
                val after = names() ?: return false
                // API 29 leaves .new untouched. Never remove it until the base
                // is proven to contain this committed STOP/REVOKED and .bak is gone.
                if (readBase(after, ignoreNew = true) != record) return false
                val newName = "${base.name}.new"
                if (newName in after) {
                    if (!safeRegularFile(newName)) return false
                    val dir = directory.canonicalFile
                    if (!File(dir, newName).delete()) return false
                }
            }
            read() == record
        } catch (_: Exception) {
            stream?.let { try { file.failWrite(it) } catch (_: Exception) { } }
            false
        }
    }

    private fun decode(bytes: ByteArray): DesiredConnectionJournal.Record {
        if (bytes.any { it.toInt() !in 0..127 }) return DesiredConnectionJournal.UNKNOWN
        val parts = String(bytes, Charsets.US_ASCII).split('\n')
        if (parts.size != 4 || parts[0] != HEADER || parts[3].isNotEmpty()) return DesiredConnectionJournal.UNKNOWN
        val desired = when (parts[1]) {
            "stopped" -> DesiredConnectionJournal.Desired.STOPPED
            "saved-only" -> DesiredConnectionJournal.Desired.SAVED_ONLY
            "active" -> DesiredConnectionJournal.Desired.ACTIVE
            "revoked" -> DesiredConnectionJournal.Desired.REVOKED
            else -> return DesiredConnectionJournal.UNKNOWN
        }
        val id = try { UUID.fromString(parts[2]) } catch (_: IllegalArgumentException) { return DesiredConnectionJournal.UNKNOWN }
        if (id.toString() != parts[2]) return DesiredConnectionJournal.UNKNOWN
        return DesiredConnectionJournal.Record(desired, id)
    }

    private fun encode(record: DesiredConnectionJournal.Record): ByteArray? {
        val desired = when (record.desired) {
            DesiredConnectionJournal.Desired.STOPPED -> "stopped"
            DesiredConnectionJournal.Desired.SAVED_ONLY -> "saved-only"
            DesiredConnectionJournal.Desired.ACTIVE -> "active"
            DesiredConnectionJournal.Desired.REVOKED -> "revoked"
            DesiredConnectionJournal.Desired.UNKNOWN -> return null
        }
        val id = record.generation ?: return null
        return "$HEADER\n$desired\n$id\n".toByteArray(Charsets.US_ASCII)
    }

    companion object {
        private const val FILE_NAME = "desired-connection-v1"
        private const val HEADER = "lazywolf-desired-v1"

        /**
         * Wall time of the last committed journal write, or null if unknown.
         * Every commit replaces the base file, so for an ACTIVE record this is
         * when that session's generation was written (PreviousProcessExit).
         */
        fun lastWriteMillis(context: Context): Long? = try {
            File(context.noBackupFilesDir, FILE_NAME).lastModified().takeIf { it > 0 }
        } catch (_: Exception) { null }

        private const val MAX_BYTES = 80
    }
}
