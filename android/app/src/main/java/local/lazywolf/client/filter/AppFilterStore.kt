package local.lazywolf.client.filter

import android.content.Context
import android.content.Intent
import android.Manifest
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.io.File
import java.io.IOException
import java.util.Locale
import java.util.UUID

enum class AppFilterMode { ALLOW_BY_DEFAULT, BLOCK_BY_DEFAULT }

data class AppFilterSettings(
    val enabled: Boolean = false,
    val mode: AppFilterMode = AppFilterMode.BLOCK_BY_DEFAULT,
    val allow: Set<String> = emptySet(),
    val block: Set<String> = emptySet(),
    val damaged: Boolean = false,
    val privacyBlock: Set<String> = emptySet(),
    val blockedDomains: Set<String> = emptySet()
)

/** Per-session settings; recheck package membership for each new public flow, as Android can reuse UIDs. */
class AppFilterPolicy internal constructor(private val settings: AppFilterSettings, private val members: (Int) -> Array<out String>?) {
    val enabled get() = settings.enabled
    val allowsResolverDns get() = !settings.damaged &&
        (settings.mode == AppFilterMode.ALLOW_BY_DEFAULT || settings.allow.isNotEmpty())

    fun allows(uid: Int): Boolean = admits(uid, home = false)

    /** Explicit privacy restrictions apply to both public and home traffic. */
    fun privacyAllows(uid: Int): Boolean = admits(uid, home = true)

    internal fun tracks(uid: Int, packages: Set<String>) = enabled && !settings.damaged &&
        !PrivacySafety.protectedGroup(uid, Process.myUid(), packages, true) &&
        settings.privacyBlock.containsAll(packages)

    internal fun tracksCurrentGroup(uid: Int, packages: Set<String>): Boolean {
        if (!tracks(uid, packages)) return false
        val names = try { members(uid) } catch (_: RuntimeException) { return false }
        return names != null && names.size == packages.size && names.all(packages::contains)
    }

    internal fun admits(uid: Int, home: Boolean, onExplicitDenial: ((Int, Array<out String>) -> Unit)? = null): Boolean {
        if (uid < 0 || uid == Process.myUid() || settings.damaged) return false
        if (!enabled) return true
        if (Build.VERSION.SDK_INT < 29) return false
        val names = try { members(uid) } catch (_: RuntimeException) { return false }
        if (names.isNullOrEmpty()) return false
        if (names.any(settings.privacyBlock::contains)) {
            // Enforce a shared UID's restriction even if its membership changed.
            // Only the complete explicitly restricted group qualifies for feedback.
            if (onExplicitDenial != null && names.all(settings.privacyBlock::contains)) onExplicitDenial(uid, names)
            return false
        }
        if (home) return true
        return when (settings.mode) {
            AppFilterMode.BLOCK_BY_DEFAULT -> names.any(settings.allow::contains)
            AppFilterMode.ALLOW_BY_DEFAULT -> names.none(settings.block::contains)
        }
    }

}

internal data class FilterAppGroup(
    val uid: Int, val labels: List<String>, val packages: Set<String>,
    val launchable: Boolean = true, val system: Boolean = false,
    val complete: Boolean = true, val protectedGroup: Boolean = false,
    val inventoryLimited: Boolean = false
)

internal data class FilterUndo(val token: String, val before: AppFilterSettings, val after: AppFilterSettings)

class AppFilterStore(context: Context) {
    private val app = context.applicationContext
    private val directory get() = app.noBackupFilesDir

    fun read(): AppFilterSettings = synchronized(lock) {
        try {
            val names = directory.list() ?: throw IOException()
            if (names.none { it == FILE || it == "$FILE.bak" || it == "$FILE.new" }) {
                // A missing primary with surviving undo state is not a new install.
                // Never replace a lost policy with the friendlier first-use defaults.
                require(names.none { it == UNDO || it == "$UNDO.bak" || it == "$UNDO.new" })
                return AppFilterSettings(mode = AppFilterMode.ALLOW_BY_DEFAULT)
            }
            // A lone .new is an uncommitted record, not first-use state. Reject
            // it without asking platform recovery to alter that evidence.
            require(names.any { it == FILE || it == "$FILE.bak" })
            val data = AtomicFile(File(directory, FILE)).openRead().use { input ->
                val n = input.channel.size()
                require(n in 1..MAX_BYTES.toLong())
                val bytes = ByteArray(n.toInt())
                java.io.DataInputStream(input).readFully(bytes)
                require(input.read() == -1)
                bytes
            }
            val parser = JSONTokener(String(data, Charsets.UTF_8))
            val settings = decode(parser.nextValue() as JSONObject)
            require(parser.nextClean() == '\u0000')
            settings
        } catch (_: Exception) {
            AppFilterSettings(enabled = true, damaged = true) // never revert to an unfiltered VPN on a bad record
        }
    }

    fun policyFor(settings: AppFilterSettings) = AppFilterPolicy(settings, app.packageManager::getPackagesForUid)

    /** Only called while holding the VPN controller's stopped-profile edit reservation. */
    fun save(expected: AppFilterSettings, next: AppFilterSettings) = synchronized(lock) {
        require(!next.damaged && (!next.enabled || Build.VERSION.SDK_INT >= 29))
        if (read() != expected) throw IOException("filter_changed")
        if (next != expected) applyWithUndo(expected, next, expected.takeUnless { it.damaged })
    }

    internal fun undoFor(expected: AppFilterSettings): FilterUndo? = synchronized(lock) {
        if (expected.damaged || read() != expected) return@synchronized null
        val record = matchingUndo(expected) ?: return@synchronized null
        val before = record.optJSONObject("before") ?: return@synchronized null
        try { FilterUndo(record.getString("token"), decode(before), decode(record.getJSONObject("after"))) }
        catch (_: Exception) { null }
    }

    /** Restore only the displayed revision; a stale editor cannot consume a newer undo. */
    internal fun restore(expected: AppFilterSettings, token: String) = synchronized(lock) {
        val undo = undoFor(expected) ?: throw IOException("filter_undo_unavailable")
        if (undo.token != token) throw IOException("filter_undo_changed")
        applyWithUndo(expected, undo.before, null)
    }

    private fun applyWithUndo(expected: AppFilterSettings, next: AppFilterSettings, previous: AppFilterSettings?) {
        val nextJson = encode(next)
        val names = directory.list() ?: throw IOException("filter_changed")
        if (names.none { it == FILE || it == "$FILE.bak" || it == "$FILE.new" ||
                it == UNDO || it == "$UNDO.bak" || it == "$UNDO.new" }) {
            // The first explicit save establishes the prior disabled state before
            // preparing undo. Otherwise an interrupted first save leaves only an
            // undo file, which must be treated as damaged by independent readers.
            require(expected == AppFilterSettings(mode = AppFilterMode.ALLOW_BY_DEFAULT))
            writeAtomic(FILE, encode(expected), MAX_BYTES)
        }
        // Keep the currently valid rollback record if writing settings fails.
        // A crash after settings commits is recovered by matching prepared.after.
        val committed = matchingUndo(expected)
        val prepared = JSONObject().put("token", UUID.randomUUID().toString())
            .put("before", previous?.let(::encode) ?: JSONObject.NULL).put("after", nextJson)
        val history = JSONObject().put("version", 1).put("committed", committed ?: JSONObject.NULL).put("prepared", prepared)
        writeAtomic(UNDO, history, MAX_BYTES * 5)
        if (read() != expected) throw IOException("filter_changed")
        writeAtomic(FILE, nextJson, MAX_BYTES)
        if (read() != next) throw IOException("filter_save")
        // Finalizing is optional: prepared remains authoritative after a crash.
        try { writeAtomic(UNDO, JSONObject().put("version", 1).put("committed", prepared).put("prepared", JSONObject.NULL), MAX_BYTES * 5) }
        catch (_: Exception) { }
    }

    private fun matchingUndo(current: AppFilterSettings): JSONObject? {
        if (current.damaged) return null
        return try {
            val bytes = AtomicFile(File(directory, UNDO)).openRead().use { input ->
                val n = input.channel.size()
                require(n in 1..(MAX_BYTES * 5).toLong())
                ByteArray(n.toInt()).also { java.io.DataInputStream(input).readFully(it); require(input.read() == -1) }
            }
            val parser = JSONTokener(String(bytes, Charsets.UTF_8))
            val json = parser.nextValue() as JSONObject
            require(parser.nextClean() == '\u0000' && json.get("version") == 1)
            require(json.keys().asSequence().toSet() == setOf("version", "committed", "prepared"))
            var matched: JSONObject? = null
            for (key in listOf("prepared", "committed")) {
                if (json.isNull(key)) continue
                val record = json.getJSONObject(key)
                require(record.keys().asSequence().toSet() == setOf("token", "before", "after"))
                require(UUID.fromString(record.getString("token")).toString() == record.getString("token"))
                if (!record.isNull("before")) decode(record.getJSONObject("before"))
                val after = decode(record.getJSONObject("after"))
                if (matched == null && after == current) matched = record
            }
            matched
        } catch (_: Exception) { null }
    }

    private fun writeAtomic(name: String, json: JSONObject, maximum: Int) {
        val bytes = json.toString().toByteArray(Charsets.UTF_8)
        require(bytes.size <= maximum)
        val atomic = AtomicFile(File(directory, name))
        val out = atomic.startWrite()
        try { out.write(bytes); out.fd.sync(); atomic.finishWrite(out) }
        catch (e: Exception) { atomic.failWrite(out); throw e }
        // AtomicFile may log a failed final rename instead of throwing. Verify
        // the prepared undo is the durable record before changing settings.
        val stored = atomic.openRead().use { input ->
            if (input.channel.size() != bytes.size.toLong()) throw IOException("filter_write")
            ByteArray(bytes.size).also { java.io.DataInputStream(input).readFully(it); require(input.read() == -1) }
        }
        if (!stored.contentEquals(bytes)) throw IOException("filter_write")
    }

    /** Inventory network-capable apps, including apps without a launcher icon. */
    @Suppress("DEPRECATION")
    internal fun installedApps(): List<FilterAppGroup> {
        val pm = app.packageManager
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val launchers = pm.queryIntentActivities(launcher, 0)
        val launchable = launchers.mapTo(mutableSetOf()) { it.activityInfo.packageName }
        // Package and launcher queries can expose different sets on vendor
        // builds. Never discard a visible launcher merely because the broad
        // application list omitted it. Re-resolve each name before trusting its
        // UID, permission or installed state; no browser/vendor names are baked in.
        val saved = read()
        val known = saved.allow + saved.block + saved.privacyBlock +
            PrivacyCatalog.load(app).packages
        val broadNames = pm.getInstalledApplications(0).mapTo(mutableSetOf()) { it.packageName }.apply {
            addAll(pm.getInstalledPackages(0).map { it.packageName })
        }
        val networkApps = NetworkAppInventory.collect(
            broadNames + launchable + known,
            { name -> try { pm.getApplicationInfo(name, 0) } catch (_: PackageManager.NameNotFoundException) { null } },
            { name -> pm.checkPermission(Manifest.permission.INTERNET, name) == PackageManager.PERMISSION_GRANTED }
        )
        // This proves enumeration is incomplete, independently of whether each
        // known shared UID group was resolved completely. No claim is made that
        // a consistent source can reveal every vendor-hidden background app.
        val inventoryLimited = networkApps.any { it.packageName !in broadNames }
        val installed = networkApps.associateBy { it.packageName }
        // A global launcher query is not a complete inventory on every Android
        // build. Confirm omitted visible packages using their package-scoped
        // front-door intent (INFO/LAUNCHER), without starting any activity.
        for (info in networkApps) {
            if (info.packageName !in launchable) {
                val entry = try { pm.getLaunchIntentForPackage(info.packageName) } catch (_: RuntimeException) { null }
                if (entry?.component?.packageName == info.packageName) launchable.add(info.packageName)
            }
        }
        return networkApps.groupBy { it.uid }.map { (uid, apps) ->
            val actual = pm.getPackagesForUid(uid)?.toSet().orEmpty()
            val pkgs = apps.mapTo(mutableSetOf()) { it.packageName }.apply { addAll(actual) }
            var complete = actual.isNotEmpty() && actual.containsAll(pkgs)
            val members = pkgs.mapNotNull { pkg ->
                try { (installed[pkg] ?: pm.getApplicationInfo(pkg, 0)).also { if (it.uid != uid) complete = false } }
                catch (_: PackageManager.NameNotFoundException) { complete = false; null }
            }
            val labels = members.map { it.loadLabel(pm).toString() }.distinct().sorted().ifEmpty { pkgs.sorted() }
            FilterAppGroup(uid, labels, pkgs.toSet(), pkgs.any(launchable::contains),
                members.any { it.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0 },
                complete, PrivacySafety.protectedGroup(uid, Process.myUid(), pkgs, complete), inventoryLimited)
        }.sortedBy { it.labels.first().lowercase(Locale.getDefault()) }
    }

    internal fun launchableApps() = installedApps().filter { it.launchable && it.uid != Process.myUid() }

    companion object {
        private const val FILE = "app-filter.json"
        private const val UNDO = "app-filter-undo.json"
        private const val MAX_BYTES = 256 * 1024
        private val lock = Any()
        private val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")
        private fun encode(settings: AppFilterSettings): JSONObject {
            require(!settings.damaged)
            val json = JSONObject().put("version", 2).put("enabled", settings.enabled).put("mode", settings.mode.name)
                .put("allow", JSONArray(settings.allow.sorted())).put("block", JSONArray(settings.block.sorted()))
                .put("privacyBlock", JSONArray(settings.privacyBlock.sorted())).put("blockedDomains", JSONArray(settings.blockedDomains.sorted()))
            require(decode(json) == settings)
            return json
        }
        private fun decode(json: JSONObject): AppFilterSettings {
            val version = json.get("version")
            require(version == 1 || version == 2)
            val fields = setOf("version", "enabled", "mode", "allow", "block")
            require(json.keys().asSequence().toSet() == if (version == 1) fields else fields + setOf("privacyBlock", "blockedDomains"))
            fun names(key: String): Set<String> {
                val arr = json.getJSONArray(key)
                require(arr.length() <= 2048)
                val names = mutableSetOf<String>()
                for (i in 0 until arr.length()) {
                    val pkg = arr.get(i) as? String ?: throw IllegalArgumentException()
                    require(pkg.length <= 255 && packageName.matches(pkg) && names.add(pkg))
                }
                return names
            }
            val domains = mutableSetOf<String>()
            if (version == 2) {
                val items = json.getJSONArray("blockedDomains")
                require(items.length() <= 1024)
                for (i in 0 until items.length()) {
                    val name = items.get(i) as? String ?: throw IllegalArgumentException()
                    require(name == PrivacyDomains.canonical(name) && domains.add(name))
                }
            }
            return AppFilterSettings(json.get("enabled") as Boolean, AppFilterMode.valueOf(json.get("mode") as String),
                names("allow"), names("block"), privacyBlock = if (version == 2) names("privacyBlock") else emptySet(), blockedDomains = domains)
        }
    }
}
