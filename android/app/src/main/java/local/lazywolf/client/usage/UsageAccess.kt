package local.lazywolf.client.usage

import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Process
import android.os.UserManager
import android.provider.Settings
import android.provider.Telephony
import android.telecom.TelecomManager
import android.view.inputmethod.InputMethodManager
import android.view.accessibility.AccessibilityManager
import android.accessibilityservice.AccessibilityServiceInfo
import java.time.Instant
import java.time.ZoneId

class UsageStore(context: Context) {
    companion object {
        private val gate = UsagePersistence()
        private val listeners = java.util.concurrent.CopyOnWriteArraySet<() -> Unit>()
        internal fun changed() { listeners.forEach { it() } }
    }
    private val app = context.applicationContext
    private val preferences = context.getSharedPreferences("usage_rules", Context.MODE_PRIVATE)
    fun snapshot(): UsageVersioned<UsageRules> = synchronized(UsagePackageState.lock) {
        UsagePackageState.initialize(app)
        UsageVersioned(if (UsagePackageState.epoch.blocked()) null else readLocked(), UsagePackageState.epoch.stamp())
    }
    fun read(): UsageRules? = snapshot().value
    internal fun readLocked(): UsageRules? = gate.read { preferences.getString("v1", null) }.also { UsagePackageState.rules(it?.minutes?.size ?: -1) }
    internal fun removePackagesLocked(names: Set<String>): Boolean = gate.removePackages(names,
        { preferences.getString("v1", null) }, { preferences.edit().putString("v1", it).commit() }).also { readLocked() }
    fun write(rules: UsageRules, expectedEpoch: Long): Boolean {
        var cancelNotice = false
        val saved = synchronized(UsagePackageState.lock) {
            UsagePackageState.initialize(app)
            if (!UsagePackageState.epoch.accepts(expectedEpoch)) false
            else {
                val previous = readLocked()
                gate.write(rules) { value -> preferences.edit().putString("v1", value).commit() }.also {
                    if (it) cancelNotice = !rules.enabled || previous?.minutes?.keys?.any { pkg -> pkg !in rules.minutes } == true
                    readLocked()
                }
            }
        }
        // Publish only after the persistence verdict, including failure and an unchanged-value retry.
        changed()
        if (saved && cancelNotice) UsageLimitNotice.cancel(app)
        return saved
    }
    fun observe(listener: () -> Unit) { listeners.add(listener) }
    fun remove(listener: () -> Unit) { listeners.remove(listener) }
}

data class UsageApp(val pkg: String, val label: String, val canLimit: Boolean)
data class UsageSnapshot(val day: Long, val until: Long, val nextDay: Long,
    val result: UsageTimeline.Result?) {
    fun used(pkg: String): Long? = result?.knownMillis(pkg)
    fun partial(pkg: String): Boolean = result?.uncertain?.contains(pkg) == true
    fun confirmed(pkg: String): Long = result?.takeIf { it.available }?.confirmed?.getOrDefault(pkg, 0L) ?: 0L
}

object UsageAccess {
    @Suppress("DEPRECATION") // Public API shared by all supported versions, including Android 9.
    fun granted(context: Context): Boolean = try {
        context.getSystemService(UserManager::class.java).isUserUnlocked &&
            context.getSystemService(AppOpsManager::class.java).checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName) == AppOpsManager.MODE_ALLOWED
    } catch (_: Exception) { false }

    /** Only retained event timestamps are used, never queryUsageStats's expanded daily buckets. */
    fun read(context: Context, now: Long = System.currentTimeMillis()): UsageSnapshot {
        val zone = ZoneId.systemDefault()
        val date = Instant.ofEpochMilli(now).atZone(zone).toLocalDate()
        val day = date.atStartOfDay(zone).toInstant().toEpochMilli()
        val next = date.plusDays(1).atStartOfDay(zone).toInstant().toEpochMilli()
        fun unavailable() = UsageSnapshot(day, now, next, null)
        if (!granted(context)) return unavailable()
        return try {
            val events = context.getSystemService(UsageStatsManager::class.java)
                .queryEvents((day - 2 * 86_400_000L).coerceAtLeast(0), now) ?: return unavailable()
            val items = ArrayList<UsageTimeline.Event>()
            // Public UsageEvents exposes component names, not activity instance IDs.
            // Component keys live only in this calculation, never in storage or logs.
            val components = HashMap<String, Int>()
            val item = UsageEvents.Event()
            var count = 0
            while (events.hasNextEvent()) {
                if (++count > 150_000) return unavailable()
                events.getNextEvent(item)
                if (item.eventType !in setOf(1, 2, 15, 16, 17, 18, 23, 26, 27)) continue
                val component = item.className
                val identity = if (component.isNullOrEmpty()) 0 else components.getOrPut(
                    item.packageName.orEmpty() + "/" + component) { components.size + 1 }
                items.add(UsageTimeline.Event(item.timeStamp, item.eventType, item.packageName, identity))
            }
            if (!granted(context)) return unavailable()
            UsageSnapshot(day, now, next, UsageTimeline.calculate(items, day, now).takeIf { it.available })
        } catch (_: Exception) { unavailable() }
    }

    @Suppress("DEPRECATION")
    fun apps(context: Context): List<UsageApp> {
        val pm = context.packageManager
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val candidates = pm.queryIntentActivities(launcher, 0).map { it.activityInfo.packageName }.toSet()
        val protected = HashSet<String>()
        protected.add(context.packageName)
        fun protect(intent: Intent) { pm.queryIntentActivities(intent, 0).forEach { protected.add(it.activityInfo.packageName) } }
        // Protect roles, even if the replacement was installed by the user.
        protect(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME))
        protect(Intent(Settings.ACTION_SETTINGS))
        protect(Intent(Intent.ACTION_DIAL, Uri.parse("tel:")))
        protect(Intent("android.intent.action.EMERGENCY_DIAL"))
        protect(Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:")))
        context.getSystemService(TelecomManager::class.java).defaultDialerPackage?.let(protected::add)
        Telephony.Sms.getDefaultSmsPackage(context)?.let(protected::add)
        context.getSystemService(DevicePolicyManager::class.java).activeAdmins?.forEach { protected.add(it.packageName) }
        context.getSystemService(InputMethodManager::class.java).enabledInputMethodList.forEach { protected.add(it.packageName) }
        context.getSystemService(AccessibilityManager::class.java)
            .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .forEach { protected.add(it.resolveInfo.serviceInfo.packageName) }
        return candidates.mapNotNull { pkg ->
            try {
                val app = pm.getApplicationInfo(pkg, 0)
                val shared = pm.getPackagesForUid(app.uid)
                val safe = UsageRules.eligible(pkg == context.packageName,
                    app.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0,
                    app.enabled, pkg in protected, app.uid >= Process.FIRST_APPLICATION_UID, shared?.size ?: 0) && shared?.firstOrNull() == pkg
                UsageApp(pkg, app.loadLabel(pm).toString(), safe)
            } catch (_: Exception) { null }
        }.sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.label })
    }
    fun canLimit(context: Context, pkg: String): Boolean = try { apps(context).any { it.pkg == pkg && it.canLimit } }
        catch (_: Exception) { false }
}
