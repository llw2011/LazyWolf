package local.lazywolf.client.usage

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import java.io.PrintWriter
import java.util.concurrent.Executors

data class UsageVersioned<T>(val value: T?, val epoch: Long)

/** One shared transaction boundary for the two small usage stores; never touches connection data. */
internal object UsagePackageState {
    val lock = Any()
    val epoch = UsageWriteEpoch()
    private var loaded = false
    private var journalValid = true
    private val pending = linkedSetOf<String>()
    private var preferences: android.content.SharedPreferences? = null
    private var succeeded = 0L
    private var failed = 0L
    private var skipped = 0L
    private var ruleCount = -1
    private var totalCount = -1
    private var last = "NONE"

    fun initialize(context: Context) {
        if (loaded) return
        preferences = context.applicationContext.getSharedPreferences("usage_cleanup_pending", Context.MODE_PRIVATE)
        loaded = true
        try {
            val raw = preferences!!.getString("packages", null)
            if (raw != null) {
                val names = raw.split('|')
                require(raw.length <= 131_072 && names.size <= 512 && names.all { UsageRules.validPackage(it) } && names.toSet().size == names.size)
                pending.addAll(names)
                epoch.beginCleanup()
            }
        } catch (_: Exception) { journalValid = false; epoch.beginCleanup(); failed++; last = "JOURNAL_UNAVAILABLE" }
    }
    fun rules(count: Int) { ruleCount = count }
    fun totals(count: Int) { totalCount = count }
    fun skipped() = synchronized(lock) { skipped++; last = "NOT_CONFIRMED" }
    fun unavailable() = synchronized(lock) { failed++; last = "UNAVAILABLE" }
    fun begin(context: Context, pkg: String): Boolean = synchronized(lock) {
        initialize(context)
        if (!journalValid || !UsageRules.validPackage(pkg) || pending.size >= 512 && pkg !in pending) return@synchronized false
        if (pending.add(pkg)) epoch.beginCleanup()
        persistPending()
    }
    // Runs on the cleanup worker. Both stores must wait for this durable journal verdict.
    @android.annotation.SuppressLint("ApplySharedPref")
    private fun persistPending(): Boolean {
        val saved = try {
            val edit = preferences!!.edit()
            if (pending.isEmpty()) edit.remove("packages") else edit.putString("packages", pending.sorted().joinToString("|"))
            edit.commit()
        } catch (_: Exception) { false }
        if (!saved) { failed++; last = "PENDING_SAVE_FAILED" }
        return saved
    }
    fun complete(context: Context): Boolean = synchronized(lock) {
        initialize(context)
        if (!journalValid) return@synchronized false
        if (pending.isEmpty()) return@synchronized true
        // Journal the confirmed intent before either store mutation; retry survives process death.
        if (!persistPending()) return@synchronized false
        val names = pending.toSet()
        val rules = UsageStore(context)
        val totals = UsageTotalsStore(context)
        val ruleSaved = rules.removePackagesLocked(names)
        val totalSaved = totals.removePackagesLocked(names)
        if (!ruleSaved || !totalSaved) { failed++; last = "STORE_SAVE_FAILED"; return@synchronized false }
        pending.clear()
        if (!persistPending()) { pending.addAll(names); return@synchronized false }
        epoch.finishCleanup(); succeeded++; last = "CLEANED"
        true
    }
    fun referenced(context: Context): Set<String>? = synchronized(lock) {
        initialize(context)
        if (!journalValid || epoch.blocked()) return@synchronized null
        val rules = UsageStore(context).readLocked() ?: return@synchronized null
        val totals = UsageTotalsStore(context).readLocked() ?: return@synchronized null
        rules.minutes.keys + totals.millis.keys
    }
    fun dump(writer: PrintWriter) = synchronized(lock) {
        // This dump only reads these cached scalar fields; never opens preferences or PackageManager.
        writer.println("cleanup_last_result=$last")
        writer.println("cleanup_success_count=$succeeded")
        writer.println("cleanup_failure_count=$failed")
        writer.println("cleanup_skipped_count=$skipped")
        writer.println("cleanup_pending=" + (pending.isNotEmpty() || !journalValid))
        writer.println("cleanup_rule_entries=$ruleCount")
        writer.println("cleanup_total_entries=$totalCount")
    }
}

object UsagePackageCleanup {
    private val worker = Executors.newSingleThreadExecutor()
    fun reconcile(context: Context, finished: (() -> Unit)? = null) = enqueue(context, null, finished)
    fun removed(context: Context, pkg: String, finished: () -> Unit) = enqueue(context, pkg, finished)
    private fun enqueue(context: Context, removed: String?, finished: (() -> Unit)?) {
        val app = context.applicationContext
        worker.execute {
            var before: Pair<Long, Boolean>? = null
            try {
                before = synchronized(UsagePackageState.lock) {
                    UsagePackageState.initialize(app)
                    UsagePackageState.epoch.stamp() to UsagePackageState.epoch.blocked()
                }
                UsagePackageState.complete(app)
                val references = UsagePackageState.referenced(app).orEmpty()
                val names = if (removed != null) references.filter { it == removed }.toSet() else references
                for (pkg in names) {
                    if (!fullyAbsent(app, pkg)) { if (removed != null) UsagePackageState.skipped(); continue }
                    // Serialize revalidation, generation invalidation, both writes and pending journal.
                    synchronized(UsagePackageState.lock) {
                        if (fullyAbsent(app, pkg)) {
                            UsagePackageState.begin(app, pkg)
                            UsageLimitNotice.cancel(app)
                            UsageStore.changed() // Cancels active service segments; epochs reject callbacks already queued.
                            UsagePackageState.complete(app)
                        }
                    }
                }
            } catch (_: Exception) { UsagePackageState.unavailable() }
            finally {
                val previous = before
                val changed = synchronized(UsagePackageState.lock) {
                    previous != null && (previous.first != UsagePackageState.epoch.stamp() || previous.second != UsagePackageState.epoch.blocked())
                }
                if (changed) UsageStore.changed()
                finished?.invoke()
            }
        }
    }
    @Suppress("DEPRECATION")
    private fun fullyAbsent(context: Context, pkg: String): Boolean {
        if (!UsageRules.validPackage(pkg) || pkg == context.packageName) return false
        if (Build.VERSION.SDK_INT >= 30 && context.checkSelfPermission("android.permission.QUERY_ALL_PACKAGES") != PackageManager.PERMISSION_GRANTED) return false
        return try {
            // A retained/archived/replacing package record is not proof of complete removal.
            context.packageManager.getApplicationInfo(pkg, PackageManager.MATCH_UNINSTALLED_PACKAGES)
            false
        } catch (_: PackageManager.NameNotFoundException) { true }
        catch (_: Exception) { false }
    }
}

/** Protected, implicit-broadcast-exempt system action; works while limits/service are off. */
class UsagePackageRemovedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_PACKAGE_FULLY_REMOVED || intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
        val pkg = intent.data?.takeIf { it.scheme == "package" }?.schemeSpecificPart ?: return
        if (!UsageRules.validPackage(pkg)) return
        val result = goAsync()
        UsagePackageCleanup.removed(context, pkg) { result.finish() }
    }
}
