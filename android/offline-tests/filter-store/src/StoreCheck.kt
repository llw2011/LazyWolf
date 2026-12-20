package local.lazywolf.client.filter

import android.content.Context
import android.util.WindowsAtomicRename
import java.nio.file.Files
import java.nio.file.Path

private var checks = 0
private fun verify(value: Boolean, message: String) {
    checks++
    check(value) { message }
}

fun main(args: Array<String>) {
    checkBlockHits()
    val build = Path.of(args[0]).toRealPath()
    checkPrivacyCatalog(Path.of(args[1]).resolve(PrivacyCatalog.ASSET_NAME))
    val directory = Files.createTempDirectory(build, "store-case-").toRealPath()
    require(directory.parent == build)
    val known = listOf("app-filter.json", "app-filter-undo.json").flatMap { listOf(it, "$it.bak", "$it.new") }
    fun clear() {
        // Delete only this invocation's six fixed policy files, never recurse.
        known.forEach { Files.deleteIfExists(directory.resolve(it)) }
        check(directory.toFile().list()!!.isEmpty()) { "Unexpected file in test directory" }
    }
    fun write(name: String, text: String) = Files.write(directory.resolve(name), text.toByteArray())
    fun read(name: String) = String(Files.readAllBytes(directory.resolve(name)))
    fun store() = AppFilterStore(Context(directory.toFile()))
    val legacy = """{"version":1,"enabled":false,"mode":"BLOCK_BY_DEFAULT","allow":[],"block":[]}"""
    try {
        val fresh = store().read()
        verify(!fresh.enabled && !fresh.damaged && fresh.mode == AppFilterMode.ALLOW_BY_DEFAULT,
            "Only genuinely absent records get disabled default-allow first-use settings")
        verify(directory.toFile().list()!!.isEmpty(), "Reading first-use settings must not persist a migration")
        val firstEnabled = fresh.copy(enabled = true, block = setOf("com.example.telemetry"))
        val policy = AppFilterPolicy(firstEnabled) { uid -> if (uid == 10100) arrayOf("com.example.browser") else arrayOf("com.example.telemetry") }
        verify(policy.allows(10100) && !policy.allows(10101), "Enabling first-use rules allows the browser while restricting the selected app")
        val first = store()
        first.save(fresh, firstEnabled)
        verify(store().read() == firstEnabled, "A newly constructed store preserves explicitly saved rules")
        val undo = first.undoFor(firstEnabled)!!
        first.restore(firstEnabled, undo.token)
        verify(store().read() == fresh, "Undo restores the prior disabled settings exactly")
        clear()

        WindowsAtomicRename.failTargetOnce = "app-filter-undo.json"
        try {
            store().save(fresh, firstEnabled)
            error("Expected the injected history write failure")
        } catch (_: java.io.IOException) { }
        verify(store().read() == fresh, "A failed first history write keeps the prior disabled state")
        store().save(fresh, firstEnabled)
        verify(store().read() == firstEnabled, "Explicit retry after the failed first save persists the selected policy")
        val retried = store()
        retried.restore(firstEnabled, retried.undoFor(firstEnabled)!!.token)
        verify(store().read() == fresh, "Retry retains the original disabled restore point")
        clear()

        WindowsAtomicRename.failTargetOnce = "app-filter.json"
        try {
            store().save(fresh, firstEnabled)
            error("Expected the injected initial record failure")
        } catch (_: java.io.IOException) { }
        verify(store().read().damaged && store().read().enabled,
            "An interrupted initial baseline write remains explicitly damaged, never fresh")
        clear()

        WindowsAtomicRename.failTargetOnce = "app-filter.json"
        WindowsAtomicRename.skipMatchingRenames = 1 // Baseline succeeds, selected policy commit fails.
        try {
            store().save(fresh, firstEnabled)
            error("Expected the injected policy commit failure")
        } catch (_: java.io.IOException) { }
        verify(store().read() == fresh, "Interruption after undo preparation retains the prior disabled policy")
        verify(store().undoFor(fresh) == null, "Prepared but unapplied rules do not become an undo action")
        store().save(fresh, firstEnabled)
        verify(store().read() == firstEnabled, "An explicit retry can finish after the policy commit failure")
        clear()

        WindowsAtomicRename.failTargetOnce = "app-filter-undo.json"
        WindowsAtomicRename.skipMatchingRenames = 1 // Prepare succeeds; optional finalization fails.
        store().save(fresh, firstEnabled)
        verify(store().read() == firstEnabled, "Policy remains committed if undo finalization is interrupted")
        val pending = store()
        val preparedUndo = pending.undoFor(firstEnabled)!!
        verify(preparedUndo.before == fresh, "Prepared undo retains the original disabled restore point")
        pending.restore(firstEnabled, preparedUndo.token)
        verify(store().read() == fresh, "Prepared undo restores after a finalization interruption")
        clear()

        for (enabled in listOf(false, true)) {
            val json = legacy.replace("\"enabled\":false", "\"enabled\":$enabled")
            write("app-filter.json", json)
            val read = store().read()
            verify(read.mode == AppFilterMode.BLOCK_BY_DEFAULT && read.enabled == enabled && !read.damaged,
                "Existing legacy default-block settings are unchanged, enabled=$enabled")
            verify(read("app-filter.json") == json, "No migration writes existing files")
            if (enabled) verify(!AppFilterPolicy(read) { arrayOf("com.example.browser") }.allows(10100),
                "An existing empty allow list must still deny the browser")
            clear()
        }

        for (name in known) {
            write(name, "{")
            repeat(2) {
                val damaged = store().read()
                verify(damaged.enabled && damaged.damaged && damaged.mode == AppFilterMode.BLOCK_BY_DEFAULT,
                    "$name must remain fail-closed across repeated reads")
                verify(!AppFilterPolicy(damaged) { arrayOf("com.example.browser") }.allows(10100),
                    "$name must never allow traffic")
            }
            clear()
        }
        write("app-filter.json.bak", legacy)
        verify(store().read().mode == AppFilterMode.BLOCK_BY_DEFAULT && !store().read().damaged,
            "A valid AtomicFile backup retains the saved policy")
        verify(read("app-filter.json") == legacy, "AtomicFile recovers the valid backup")
        clear()
        write("app-filter.json.new", legacy)
        verify(store().read().damaged && store().read().damaged, "Even valid JSON in an uncommitted .new is not a new install")
        verify(read("app-filter.json.new") == legacy, "Uncommitted evidence is preserved")
        clear()
        Files.createDirectory(directory.resolve("app-filter.json"))
        verify(store().read().damaged, "An unreadable record is never treated as fresh")
        Files.delete(directory.resolve("app-filter.json"))
        verify(AppFilterStore(Context(directory.resolve("missing-directory").toFile())).read().damaged,
            "Unable to enumerate storage never becomes first-use defaults")
        println("PASS actual AppFilterStore: $checks checks (JVM rename adapter; Android filesystem not tested)")
    } finally {
        clear()
        Files.delete(directory)
    }
}
