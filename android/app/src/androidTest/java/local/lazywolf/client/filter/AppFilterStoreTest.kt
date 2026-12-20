@file:Suppress("DEPRECATION")
package local.lazywolf.client.filter

import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.os.Build
import android.os.Process
import android.test.InstrumentationTestCase
import java.io.File
import java.nio.file.Files
import org.json.JSONObject
import java.util.UUID
import android.Manifest
import android.content.pm.PackageManager
import android.content.pm.ApplicationInfo
import android.os.Bundle

class AppFilterStoreTest : InstrumentationTestCase() {
    private lateinit var directory: File
    private lateinit var store: AppFilterStore

    override fun setUp() {
        super.setUp()
        val target = instrumentation.targetContext
        directory = Files.createTempDirectory(target.cacheDir.toPath(), "filter-check-").toFile()
        store = AppFilterStore(object : ContextWrapper(target) {
            override fun getApplicationContext(): Context = this
            override fun getNoBackupFilesDir(): File = directory
        })
    }

    override fun tearDown() {
        directory.listFiles()?.forEach { it.delete() }
        directory.delete()
        super.tearDown()
    }

    fun testAbsentCorruptUnknownAndExplicitRecovery() {
        assertFalse(store.read().enabled)
        assertEquals(AppFilterMode.ALLOW_BY_DEFAULT, store.read().mode)
        val file = File(directory, "app-filter.json")
        for (bad in listOf("{", "{\"version\":2,\"enabled\":false}")) {
            file.writeText(bad)
            val damaged = store.read()
            assertTrue(damaged.enabled && damaged.damaged)
            assertFalse(store.policyFor(damaged).allows(10123))
            assertEquals(bad, file.readText())
        }
        val next = AppFilterSettings(allow = setOf("com.android.chrome"), block = setOf("com.heytap.browser"))
        store.save(store.read(), next)
        assertEquals(next, store.read())
        try {
            store.save(AppFilterSettings(), AppFilterSettings())
            fail("stale editor overwrote the rules")
        } catch (_: java.io.IOException) {}
        assertEquals(next, store.read())
    }

    fun testExistingDefaultBlockPolicyIsNeverChangedByFirstUseDefaults() {
        for (enabled in listOf(false, true)) {
            val json = """{"version":1,"enabled":$enabled,"mode":"BLOCK_BY_DEFAULT","allow":[],"block":[]}"""
            val file = File(directory, "app-filter.json").apply { writeText(json) }
            val loaded = store.read()
            assertEquals(enabled, loaded.enabled)
            assertEquals(AppFilterMode.BLOCK_BY_DEFAULT, loaded.mode)
            assertFalse(loaded.damaged)
            assertEquals(json, file.readText())
        }
    }

    fun testOrphanedPolicyAndUndoFilesDoNotBecomeFreshDefaults() {
        for (name in listOf("app-filter.json", "app-filter.json.bak", "app-filter.json.new",
            "app-filter-undo.json", "app-filter-undo.json.bak", "app-filter-undo.json.new")) {
            directory.listFiles()?.forEach { it.delete() }
            File(directory, name).writeText("{")
            val loaded = store.read()
            assertTrue("$name was treated as a fresh install", loaded.enabled && loaded.damaged)
            assertEquals(AppFilterMode.BLOCK_BY_DEFAULT, loaded.mode)
            assertFalse(store.policyFor(loaded).allows(10123))
            assertTrue("$name lost corruption evidence after reading", store.read().damaged)
        }
    }

    fun testValidAtomicBackupRetainsSavedPolicy() {
        val json = """{"version":1,"enabled":false,"mode":"BLOCK_BY_DEFAULT","allow":["com.example.keep"],"block":[]}"""
        File(directory, "app-filter.json.bak").writeText(json)
        val loaded = store.read()
        assertFalse(loaded.enabled || loaded.damaged)
        assertEquals(AppFilterMode.BLOCK_BY_DEFAULT, loaded.mode)
        assertEquals(setOf("com.example.keep"), loaded.allow)
        assertEquals(json, File(directory, "app-filter.json").readText())
    }

    fun testUidGroupRulesAndUidReuse() {
        if (Build.VERSION.SDK_INT < 29) return
        val uid = Process.myUid() + 10
        var members: Array<String>? = arrayOf("com.example.alias", "com.example.app")
        val settings = AppFilterSettings(true, AppFilterMode.BLOCK_BY_DEFAULT,
            allow = setOf("com.example.app"), block = setOf("com.example.alias"))
        val allowed = AppFilterPolicy(settings) { members }
        val limited = AppFilterPolicy(settings.copy(mode = AppFilterMode.ALLOW_BY_DEFAULT)) { members }
        assertTrue(allowed.allows(uid))
        assertFalse(limited.allows(uid))
        members = arrayOf("com.example.newinstall")
        assertFalse(allowed.allows(uid))
        assertTrue(limited.allows(uid))
        members = null
        assertFalse(limited.allows(uid))
        assertFalse(allowed.allows(-1))
        assertFalse(allowed.allows(Process.myUid()))
    }

    fun testInstalledLauncherBrowsersHaveSelectableUidGroups() {
        val pm = instrumentation.targetContext.packageManager
        val inventory = store.installedApps()
        val groups = inventory.filter { it.launchable && it.uid != Process.myUid() }
        val global = pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .mapTo(mutableSetOf()) { it.activityInfo.packageName }
        val applications = pm.getInstalledApplications(0).associateBy { it.packageName }
        val packages = pm.getInstalledPackages(0).mapTo(mutableSetOf()) { it.packageName }
        assertEquals(groups.size, groups.distinctBy { it.uid }.size)
        assertFalse(groups.any { it.uid == Process.myUid() })
        for (pkg in listOf("com.android.chrome", "com.heytap.browser")) {
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(pkg)
            val app = pm.queryIntentActivities(intent, 0).firstOrNull()?.activityInfo?.applicationInfo ?: continue
            val entry = pm.getLaunchIntentForPackage(pkg)?.component?.packageName
            val sameUid = groups.filter { it.uid == app.uid }
            val diagnostic = "package=$pkg uid=${app.uid} ownUid=${Process.myUid()} globalLauncher=${pkg in global} " +
                "targetedLauncher=true launchIntentPackage=$entry internet=${pm.checkPermission(Manifest.permission.INTERNET, pkg) == PackageManager.PERMISSION_GRANTED} " +
                "applications=${applications.size}/${applications[pkg]?.uid} packages=${packages.size}/${pkg in packages} " +
                "explicitUid=${pm.getApplicationInfo(pkg, 0).uid} " +
                "inventory=${inventory.any { it.uid == app.uid && pkg in it.packages }} commonGroups=${sameUid.size}"
            instrumentation.sendStatus(2, Bundle().apply { putString("stream", "\nLauncher inventory check: $diagnostic\n") })
            assertEquals("Selectable launcher UID group is missing or duplicated: $diagnostic", 1, sameUid.size)
            assertTrue("Launcher group omitted its package: $diagnostic", sameUid.single().packages.contains(pkg))
        }
    }

    fun testInventoryMergesVisibleSourcesAndRechecksCurrentIdentity() {
        fun info(name: String, uid: Int, installed: Boolean = true) = ApplicationInfo().apply {
            packageName = name; this.uid = uid
            flags = if (installed) ApplicationInfo.FLAG_INSTALLED else 0
        }
        val current = listOf(info("com.example.self", 10010), info("com.example.browser", 10020),
            info("com.example.background", 10030), info("com.example.offline", 10040),
            info("com.example.removed", 10050, false)).associateBy { it.packageName }
        // Broad apps omit the browser. Package/launcher queries and stored exact
        // names contribute independently; an absent package is not invented.
        val broad = listOf("com.example.self")
        val packageNames = listOf("com.example.self", "com.example.background")
        val launcherNames = listOf("com.example.browser", "com.example.offline")
        val known = listOf("com.example.removed", "com.example.missing", "com.example.browser")
        val result = NetworkAppInventory.collect(broad + packageNames + launcherNames + known,
            current::get, { it != "com.example.offline" })
        assertEquals(setOf("com.example.self", "com.example.browser", "com.example.background"), result.map { it.packageName }.toSet())
        assertEquals(10020, result.single { it.packageName == "com.example.browser" }.uid)
        assertEquals(3, result.size)
        assertTrue(NetworkAppInventory.collect(listOf("com.example.browser"),
            { info("com.example.other", 10020) }, { true }).isEmpty())
    }

    fun testPrivacyBlockOverridesAllowAndBlocksHomePolicy() {
        if (Build.VERSION.SDK_INT < 29) return
        val uid = Process.myUid() + 10
        var packages: Array<String>? = arrayOf("com.example.browser", "com.example.shared")
        val settings = AppFilterSettings(true, AppFilterMode.BLOCK_BY_DEFAULT,
            allow = setOf("com.example.browser"), privacyBlock = setOf("com.example.shared"))
        val policy = AppFilterPolicy(settings) { packages }
        assertFalse(policy.allows(uid))
        assertFalse(policy.privacyAllows(uid))
        packages = arrayOf("com.example.browser")
        assertTrue(policy.allows(uid))
        assertTrue(policy.privacyAllows(uid))
        packages = null
        assertFalse(policy.privacyAllows(uid))
        assertFalse(policy.privacyAllows(Process.myUid()))
    }

    fun testVersionOneMigrationAndUndoKeepsEveryRule() {
        val old = """{"version":1,"enabled":false,"mode":"ALLOW_BY_DEFAULT","allow":["com.example.keep"],"block":["com.example.old"]}"""
        File(directory, "app-filter.json").writeText(old)
        val before = store.read()
        assertFalse(before.damaged)
        assertTrue(before.privacyBlock.isEmpty() && before.blockedDomains.isEmpty())
        val after = before.copy(privacyBlock = setOf("com.example.telemetry"), blockedDomains = setOf("metrics.example.com", "*.tracking.example.com"))
        store.save(before, after)
        assertEquals(after, store.read())
        val undo = store.undoFor(after)!!
        assertEquals(before, undo.before)
        store.restore(after, undo.token)
        assertEquals(before, store.read())
        assertNull(store.undoFor(before))
    }

    fun testStaleUndoCannotReplaceNewerRules() {
        val a = store.read()
        val b = a.copy(block = setOf("com.example.one"))
        val c = a.copy(block = setOf("com.example.two"))
        store.save(a, b)
        val stale = store.undoFor(b)!!
        store.save(b, c)
        val current = store.undoFor(c)!!
        try { store.restore(c, stale.token); fail("stale token accepted") } catch (_: java.io.IOException) { }
        assertEquals(c, store.read())
        assertEquals(current.token, store.undoFor(c)!!.token)
        try { store.save(b, a); fail("stale editor accepted") } catch (_: java.io.IOException) { }
        assertEquals(current.token, store.undoFor(c)!!.token)
        store.restore(c, current.token)
        assertEquals(b, store.read())
        assertNull(store.undoFor(b))
    }

    fun testPreparedUndoRetainsPriorRollbackAndRecoversAfterSettingsCommit() {
        val a = store.read()
        val b = a.copy(block = setOf("com.example.one"))
        val c = b.copy(privacyBlock = setOf("com.example.two"))
        store.save(a, b)
        val old = store.undoFor(b)!!
        val primary = File(directory, "app-filter.json")
        val history = File(directory, "app-filter-undo.json")
        val beforeJson = JSONObject(primary.readText())
        val afterJson = JSONObject(beforeJson.toString()).put("privacyBlock", org.json.JSONArray(listOf("com.example.two")))
        val staged = JSONObject().put("token", UUID.randomUUID().toString()).put("before", beforeJson).put("after", afterJson)
        val envelope = JSONObject(history.readText()).put("prepared", staged)
        history.writeText(envelope.toString())
        // Crash/write failure before settings commits: the previous undo survives.
        assertEquals(old.token, store.undoFor(b)!!.token)
        assertEquals(a, store.undoFor(b)!!.before)
        // Crash after settings commits but before undo finalization: prepared wins.
        primary.writeText(afterJson.toString())
        assertEquals(c, store.read())
        assertEquals(b, store.undoFor(c)!!.before)
        assertEquals(staged.getString("token"), store.undoFor(c)!!.token)
        primary.writeText("{")
        val damaged = store.read()
        assertTrue(damaged.damaged)
        assertNull(store.undoFor(damaged))
        try { store.restore(damaged, staged.getString("token")); fail("damaged rules restored implicitly") } catch (_: java.io.IOException) { }
        assertEquals("{", primary.readText())
    }

    fun testInventoryIncludesEveryVisibleInternetPackageAndCompleteUidGroup() {
        val pm = instrumentation.targetContext.packageManager
        val groups = store.installedApps()
        val visible = pm.getInstalledApplications(0) + pm.getInstalledPackages(0).mapNotNull { it.applicationInfo } +
            pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0).map { it.activityInfo.applicationInfo }
        val broadNames = (pm.getInstalledApplications(0).map { it.packageName } + pm.getInstalledPackages(0).map { it.packageName }).toSet()
        if (visible.any { it.packageName !in broadNames && pm.checkPermission(Manifest.permission.INTERNET, it.packageName) == PackageManager.PERMISSION_GRANTED }) {
            assertTrue("incomplete broad inventory was not disclosed", groups.isNotEmpty() && groups.all { it.inventoryLimited })
        }
        for (app in visible.distinctBy { it.packageName }) {
            if (pm.checkPermission(Manifest.permission.INTERNET, app.packageName) != PackageManager.PERMISSION_GRANTED) continue
            val matching = groups.filter { it.uid == app.uid }
            assertEquals("Visible INTERNET package omitted: ${app.packageName} uid=${app.uid}", 1, matching.size)
            val group = matching.single()
            assertTrue(group.packages.contains(app.packageName))
            assertTrue(group.packages.containsAll(pm.getPackagesForUid(app.uid).orEmpty().toSet()))
        }
        assertTrue(groups.single { it.uid == Process.myUid() }.protectedGroup)
    }

    fun testCatalogOnlyMatchesExactNamesAndDoesNotSelectAnyRule() {
        val catalog = PrivacyCatalog.load(instrumentation.targetContext)
        assertTrue(catalog.available)
        assertTrue(catalog.rules.isNotEmpty())
        val rule = catalog.rules.first { it.packageName.isNotEmpty() }
        assertTrue(rule in catalog.matching(setOf(rule.packageName)))
        assertTrue(catalog.matching(setOf("")).isEmpty())
        assertTrue(catalog.matching(setOf(rule.packageName + ".other")).isEmpty())
        assertTrue(store.read().privacyBlock.isEmpty())
        val text = instrumentation.targetContext.assets.open(PrivacyCatalog.ASSET_NAME).bufferedReader().use { it.readText() }
        val malformed = JSONObject(text).put("execute", "uninstall")
        try { PrivacyCatalog.parse(malformed.toString()); fail("executable catalog field accepted") } catch (_: IllegalArgumentException) { }
        val duplicate = JSONObject(text)
        duplicate.getJSONArray("rules").put(duplicate.getJSONArray("rules").getJSONObject(0))
        try { PrivacyCatalog.parse(duplicate.toString()); fail("duplicate package accepted") } catch (_: IllegalArgumentException) { }
    }
}
