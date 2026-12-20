@file:Suppress("DEPRECATION")

package local.lazywolf.client.vpn

import android.content.ContextWrapper
import android.system.Os
import android.system.OsConstants
import android.test.InstrumentationTestCase
import java.io.File
import java.util.UUID

/** Isolated no-backup directory, no VPN, keys, network or system settings. */
class DesiredConnectionJournalStorageTest : InstrumentationTestCase() {
    private lateinit var directory: File
    private lateinit var storage: AtomicDesiredConnectionStorage

    override fun setUp() {
        super.setUp()
        val parent = instrumentation.targetContext.noBackupFilesDir.canonicalFile
        directory = File(parent, "journal-test-${UUID.randomUUID()}").canonicalFile
        check(directory.parentFile == parent && directory.mkdir())
        val scoped = object : ContextWrapper(instrumentation.targetContext) {
            override fun getNoBackupFilesDir(): File = directory
        }
        storage = AtomicDesiredConnectionStorage(scoped)
    }

    override fun tearDown() {
        try {
            // Only fixed filenames in the per-test directory are removed.
            listOf("desired-connection-v1", "desired-connection-v1.new", "desired-connection-v1.bak", "unrelated").forEach {
                File(directory, it).delete()
            }
            assertTrue("test directory was not empty", directory.delete())
        } finally { super.tearDown() }
    }

    fun testFirstInstallAndVerifiedRoundTrip() {
        assertEquals(DesiredConnectionJournal.FIRST_INSTALL, storage.read())
        for (state in listOf(DesiredConnectionJournal.Desired.ACTIVE,
                DesiredConnectionJournal.Desired.SAVED_ONLY,
                DesiredConnectionJournal.Desired.STOPPED, DesiredConnectionJournal.Desired.REVOKED)) {
            val record = DesiredConnectionJournal.Record(state, UUID.randomUUID())
            assertTrue(storage.write(record))
            assertEquals(record, storage.read())
        }
    }

    fun testCorruptRecordIsUnknownAndExplicitStopCanRepair() {
        val base = File(directory, "desired-connection-v1")
        base.writeText("partial", Charsets.US_ASCII)
        assertEquals(DesiredConnectionJournal.UNKNOWN, storage.read())
        val stopped = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.STOPPED, UUID.randomUUID())
        assertTrue(storage.write(stopped))
        assertEquals(stopped, storage.read())
    }

    fun testInterruptedCopiesBlockActiveButExplicitStopOrRevokeRepairs() {
        for (suffixes in listOf(listOf(".new"), listOf(".bak"), listOf(".new", ".bak"))) {
            for (revoke in listOf(false, true)) {
                val active = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID())
                assertTrue(storage.write(active))
                val base = File(directory, "desired-connection-v1")
                val original = base.readBytes()
                val copies = suffixes.map { File(directory, "desired-connection-v1$it") }
                copies.forEach { it.writeText("ambiguous", Charsets.US_ASCII) }
                val before = copies.map { it.readBytes() }
                assertEquals(DesiredConnectionJournal.UNKNOWN, storage.read())
                assertFalse(storage.write(DesiredConnectionJournal.Record(
                    DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID())))
                assertTrue(original.contentEquals(base.readBytes()))
                copies.forEachIndexed { i, file -> assertTrue(before[i].contentEquals(file.readBytes())) }
                val journal = DesiredConnectionJournal(storage)
                assertEquals(DesiredConnectionJournal.Desired.UNKNOWN, journal.read().desired)
                assertEquals(DesiredConnectionJournal.Result.Uncertain, journal.explicitConnect())
                val result = if (revoke) journal.revokeCurrent() else journal.explicitStop()
                assertTrue("explicit fail-closed transition did not repair $suffixes",
                    result is DesiredConnectionJournal.Result.Applied)
                val expected = if (revoke) DesiredConnectionJournal.Desired.REVOKED
                    else DesiredConnectionJournal.Desired.STOPPED
                assertEquals(expected, storage.read().desired)
                assertTrue(copies.none { it.exists() })
            }
        }
    }

    fun testUnwritableTemporaryPathNeverReportsStopSuccess() {
        val active = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID())
        assertTrue(storage.write(active))
        val base = File(directory, "desired-connection-v1")
        val original = base.readBytes()
        val blocked = File(directory, "desired-connection-v1.new")
        assertTrue(blocked.mkdir())
        val journal = DesiredConnectionJournal(storage)
        assertEquals(DesiredConnectionJournal.Desired.UNKNOWN, journal.read().desired)
        assertEquals(DesiredConnectionJournal.Result.Uncertain, journal.explicitStop())
        assertEquals(DesiredConnectionJournal.Desired.UNKNOWN, journal.read().desired)
        assertTrue("failed repair changed base bytes", original.contentEquals(base.readBytes()))
        assertTrue("failed repair unexpectedly removed path", blocked.isDirectory)
    }

    fun testSymbolicLinkIsRejectedBeforeAnyWrite() {
        val active = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID())
        assertTrue(storage.write(active))
        val base = File(directory, "desired-connection-v1")
        val before = base.readBytes()
        val target = File(directory, "unrelated")
        target.writeText("do not touch", Charsets.US_ASCII)
        val newFile = File(directory, "desired-connection-v1.new")
        Os.symlink(target.path, newFile.path)
        val journal = DesiredConnectionJournal(storage)
        assertEquals(DesiredConnectionJournal.Desired.UNKNOWN, journal.read().desired)
        assertEquals(DesiredConnectionJournal.Result.Uncertain, journal.explicitStop())
        assertTrue("base changed before symlink rejection", before.contentEquals(base.readBytes()))
        assertEquals("do not touch", target.readText(Charsets.US_ASCII))
        assertTrue(OsConstants.S_ISLNK(Os.lstat(newFile.path).st_mode))
    }

    fun testBackupSymlinkIsRejectedBeforeAnyWrite() {
        val active = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID())
        assertTrue(storage.write(active))
        val base = File(directory, "desired-connection-v1")
        val before = base.readBytes()
        val target = File(directory, "unrelated")
        target.writeText("do not touch", Charsets.US_ASCII)
        val backup = File(directory, "desired-connection-v1.bak")
        Os.symlink(target.path, backup.path)
        val stopped = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.STOPPED, UUID.randomUUID())
        assertFalse(storage.write(stopped))
        assertTrue(before.contentEquals(base.readBytes()))
        assertEquals("do not touch", target.readText(Charsets.US_ASCII))
        assertTrue(OsConstants.S_ISLNK(Os.lstat(backup.path).st_mode))
    }

    fun testBaseSymlinkIsNeitherReadNorOverwritten() {
        val target = File(directory, "unrelated")
        target.writeText("do not touch", Charsets.US_ASCII)
        val base = File(directory, "desired-connection-v1")
        Os.symlink(target.path, base.path)
        assertEquals(DesiredConnectionJournal.UNKNOWN, storage.read())
        val stopped = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.STOPPED, UUID.randomUUID())
        assertFalse(storage.write(stopped))
        assertEquals("do not touch", target.readText(Charsets.US_ASCII))
        assertTrue(OsConstants.S_ISLNK(Os.lstat(base.path).st_mode))
    }

    fun testHardLinkedTemporaryIsRejectedBeforeAnyWrite() {
        val active = DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID())
        assertTrue(storage.write(active))
        val base = File(directory, "desired-connection-v1")
        val before = base.readBytes()
        val target = File(directory, "unrelated")
        target.writeText("do not touch", Charsets.US_ASCII)
        val newFile = File(directory, "desired-connection-v1.new")
        Os.link(target.path, newFile.path)
        val journal = DesiredConnectionJournal(storage)
        assertEquals(DesiredConnectionJournal.Desired.UNKNOWN, journal.read().desired)
        assertEquals(DesiredConnectionJournal.Result.Uncertain, journal.explicitStop())
        assertTrue("base changed before hard-link rejection", before.contentEquals(base.readBytes()))
        assertEquals("do not touch", target.readText(Charsets.US_ASCII))
        assertTrue(newFile.exists())
    }
}
