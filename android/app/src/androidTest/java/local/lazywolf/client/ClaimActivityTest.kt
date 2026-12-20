@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.app.Activity
import android.app.Application
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Bitmap
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.test.InstrumentationTestCase
import android.view.View
import android.view.ViewGroup
import android.view.KeyEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.EditText
import android.widget.TextView
import local.lazywolf.client.storage.ConnectionSettings
import org.json.JSONObject
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Real deep link -> explicit UI confirmation -> local TLS -> isolated secure store. */
class ClaimActivityTest : InstrumentationTestCase() {
    private lateinit var app: TestApplication
    private lateinit var coordinator: ClaimCoordinator
    private lateinit var screen: MainActivity
    private lateinit var code: String
    private lateinit var token: String

    override fun setUp() {
        super.setUp()
        app = instrumentation.targetContext.applicationContext as TestApplication
        onMain { coordinator = app.coordinator }
        awaitState { !it.isBusy() }
        app.testStore.delete()
        awaitState(action = { coordinator.reload() }) { it.phase == ClaimCoordinator.Phase.EMPTY }
        val screenshot = File(instrumentation.targetContext.cacheDir, SCREENSHOT)
        if (screenshot.exists()) assertTrue("could not replace the prior test screenshot", screenshot.delete())
    }

    override fun tearDown() {
        try {
            if (::screen.isInitialized) onMain { screen.finish() }
            if (::coordinator.isInitialized) {
                val settled = awaitState { !it.isBusy() }
                if (settled.canDeleteLocal) {
                    awaitState(action = { coordinator.deleteSaved() }) { it.phase == ClaimCoordinator.Phase.EMPTY }
                } else {
                    onMain { coordinator.clearPreview() }
                }
            }
            // Only the TestApplication's random namespace is ever removed.
            if (::app.isInitialized) app.testStore.delete()
        } finally {
            super.tearDown()
        }
    }

    fun testInterruptedClaimCannotBeBypassedByDeepLink() {
        app.testStore.preflight()
        app.testStore.beginClaim()
        awaitState(action = { coordinator.reload() }) { it.recovery == ClaimCoordinator.Recovery.CONFIRM_INTERRUPTED }
        code = "lazywolf://claim?u=synthetic"
        token = "synthetic"
        launchScreen(Intent(Intent.ACTION_VIEW, Uri.parse(code)).apply {
            setClass(instrumentation.targetContext, MainActivity::class.java)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
        })
        onMain {
            assertNull("deep link bypassed interrupted-claim warning", screen.findViewById<View>(R.id.claim_input))
            assertNotNull("warning lacks acknowledgement", screen.findViewById<View>(R.id.retry))
            assertCleanIntent()
        }
        assertTrue(app.testStore.hasPendingClaim())
        awaitState(action = { assertTrue(screen.findViewById<View>(R.id.retry).performClick()) }) {
            it.phase == ClaimCoordinator.Phase.EMPTY
        }
        assertFalse("explicit acknowledgement did not clear marker", app.testStore.hasPendingClaim())
    }

    fun testDeepLinkRequiresConfirmationAndSavedPageSurvivesLifecycle() {
        ClaimTlsServer(instrumentation.context).use { server ->
            code = server.claimUri()
            val claimUrl = Uri.parse(Uri.parse(code).getQueryParameter("u")
                ?: throw AssertionError("fixture claim URL is missing"))
            token = claimUrl.lastPathSegment ?: throw AssertionError("fixture token is missing")
            val launch = Intent(Intent.ACTION_VIEW, Uri.parse(code)).apply {
                setClass(instrumentation.targetContext, MainActivity::class.java)
                // Instrumentation may need a bootstrap Activity on some ROMs.
                // Replace only this app's task so singleTop cannot reuse it.
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                addCategory(Intent.CATEGORY_BROWSABLE)
                putExtra("synthetic-claim-test", code)
                clipData = ClipData.newPlainText("synthetic connection", code)
            }
            launchScreen(launch)

            onMain {
                val field = screen.findViewById<EditText>(R.id.claim_input)
                assertNotNull("deep link did not open the entry page", field)
                assertTrue("deep link was not staged for confirmation", field.text.toString() == code)
                assertEquals("preview shows the wrong server", claimUrl.authority,
                    screen.findViewById<TextView>(R.id.server_host).text.toString())
                assertTrue("valid preview cannot be confirmed", screen.findViewById<View>(R.id.check_code).isEnabled)
                assertCleanIntent()
            }
            assertCounts(server, 0, 0)

            val saved = awaitState(action = {
                assertTrue("confirmation action was not handled", screen.findViewById<View>(R.id.check_code).performClick())
            }) { it.phase == ClaimCoordinator.Phase.SAVED || it.phase == ClaimCoordinator.Phase.ERROR }
            assertEquals("UI claim did not save the fixture connection", ClaimCoordinator.Phase.SAVED, saved.phase)
            onMain { assertSavedPage() }
            assertCounts(server, 1, 1)
            saveSuccessScreenshot()
            assertReadOnlyConnectionDetails()

            recreateScreen()
            onMain { assertSavedPage() }
            assertCounts(server, 1, 1)

            backgroundAndReturn()
            onMain { assertSavedPage() }
            assertCounts(server, 1, 1)
        }
    }

    fun testSystemVpnSettingsEntryIsExplicitAndDoesNotChangeConnection() {
        ClaimTlsServer(instrumentation.context).use { server ->
            code = server.claimUri()
            token = Uri.parse(Uri.parse(code).getQueryParameter("u")).lastPathSegment!!
            val saved = awaitState(action = { coordinator.preview(code); coordinator.claim() }) {
                it.phase == ClaimCoordinator.Phase.SAVED || it.phase == ClaimCoordinator.Phase.ERROR
            }
            assertEquals("fixture connection was not saved", ClaimCoordinator.Phase.SAVED, saved.phase)
            launchScreen(Intent(instrumentation.targetContext, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            })
            onMain { assertSavedPage() }
            val before = app.testStore.recordFile.readBytes()
            val monitor = instrumentation.addMonitor(IntentFilter(Settings.ACTION_VPN_SETTINGS), null, true)
            try {
                assertTrue("settings monitor must block the real system Activity", monitor.isBlocking)
                assertEquals("settings opened without an explicit action", 0, monitor.hits)
                onMain { assertTrue(screen.findViewById<View>(R.id.manage_connection).performClick()) }
                clickDialogText(screen.getString(R.string.system_vpn_settings))
                instrumentation.waitForIdleSync()
                assertEquals("settings action was not launched exactly once", 1, monitor.hits)
                onMain { assertSavedPage() }
                assertTrue("opening settings changed the saved connection", before.contentEquals(app.testStore.recordFile.readBytes()))
                assertEquals(saved.saved, app.testStore.load())
                assertCounts(server, 1, 1)
            } finally {
                instrumentation.removeMonitor(monitor)
            }
        }
    }

    fun testCatalogDialogReplacementCopyAndReopenUseFreshAuthorizedRows() {
        ClaimTlsServer(instrumentation.context, catalog = ClaimTlsServer.CatalogMode.SUCCESS).use { server ->
            code = server.claimUri()
            token = Uri.parse(Uri.parse(code).getQueryParameter("u")).lastPathSegment!!
            val saved = awaitState(action = { coordinator.preview(code); coordinator.claim() }) {
                it.phase == ClaimCoordinator.Phase.SAVED || it.phase == ClaimCoordinator.Phase.ERROR
            }
            assertEquals(ClaimCoordinator.Phase.SAVED, saved.phase)
            launchScreen(Intent(instrumentation.targetContext, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            })
            onMain { assertSavedPage(catalogSupported = true) }
            saveSuccessScreenshot("catalog-home-test.png")
            val automation = instrumentation.uiAutomation
            val originalFlags = automation.serviceInfo.flags
            automation.serviceInfo = automation.serviceInfo.apply {
                flags = flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
            }
            try {
                // Dialog dismissal posts its callback. The old callback must not
                // cancel the replacement request created before that post runs.
                onMain {
                    val open = screen.findViewById<View>(R.id.open_catalog)
                    assertTrue(open.performClick())
                    assertTrue(open.performClick())
                }
                val rowId = "local.lazywolf.client:id/catalog_service_row"
                val root = awaitDialogRoot("replacement catalog rows") {
                    it.findAccessibilityNodeInfosByViewId(rowId).size == 2
                }
                val rows = root.findAccessibilityNodeInfosByViewId(rowId)
                assertTrue(rows[0].contentDescription.toString().contains("家中电脑"))
                assertTrue(rows[0].contentDescription.toString().contains("10.66.67.2:3389"))
                assertTrue(rows[1].contentDescription.toString().contains("文件服务器"))
                assertFalse(root.findAccessibilityNodeInfosByText("private_key").isNotEmpty())
                assertFalse(root.findAccessibilityNodeInfosByText("preshared_key").isNotEmpty())
                saveSuccessScreenshot("catalog-services-test.png")
                val clipboard = instrumentation.targetContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                var previous: ClipData? = null
                onMain { previous = clipboard.primaryClip }
                try {
                    assertTrue(rows[0].performAction(AccessibilityNodeInfo.ACTION_CLICK))
                    val deadline = SystemClock.uptimeMillis() + 5_000
                    var copied = false
                    do {
                        onMain { copied = clipboard.primaryClip?.getItemAt(0)?.text?.toString() == "10.66.67.2:3389" }
                        if (!copied) SystemClock.sleep(50)
                    } while (!copied && SystemClock.uptimeMillis() < deadline)
                    assertTrue("catalog row did not copy its virtual address", copied)
                } finally {
                    onMain { if (previous == null) clipboard.clearPrimaryClip() else clipboard.setPrimaryClip(previous!!) }
                }
                val firstCount = server.catalogCount
                assertTrue("replacement request unexpectedly repeated", firstCount in 1..2)
                instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
                awaitDialogRoot("home after catalog close") {
                    it.findAccessibilityNodeInfosByViewId("local.lazywolf.client:id/open_catalog").size == 1
                }
                onMain { assertTrue(screen.findViewById<View>(R.id.open_catalog).performClick()) }
                awaitDialogRoot("fresh catalog rows") { it.findAccessibilityNodeInfosByViewId(rowId).size == 2 }
                assertEquals("reopen reused a stale authorization list", firstCount + 1, server.catalogCount)
                instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
                assertCounts(server, 1, 1)
            } finally { automation.serviceInfo = automation.serviceInfo.apply { flags = originalFlags } }
        }
    }

    fun testAdvancedSettingsValidateAndSurviveRecreationWithoutReclaiming() {
        ClaimTlsServer(instrumentation.context, catalog = ClaimTlsServer.CatalogMode.SUCCESS).use { server ->
            code = server.claimUri()
            token = Uri.parse(Uri.parse(code).getQueryParameter("u")).lastPathSegment!!
            val original = awaitState(action = { coordinator.preview(code); coordinator.claim() }) {
                it.phase == ClaimCoordinator.Phase.SAVED || it.phase == ClaimCoordinator.Phase.ERROR
            }.saved ?: throw AssertionError("fixture claim was not saved")
            launchScreen(Intent(instrumentation.targetContext, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            })
            val automation = instrumentation.uiAutomation
            val originalFlags = automation.serviceInfo.flags
            automation.serviceInfo = automation.serviceInfo.apply {
                flags = flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
            }
            try {
                onMain { screen.findViewById<View>(R.id.manage_connection).performClick() }
                clickDialogText(screen.getString(R.string.advanced_settings))
                setSettingsField("settings_endpoints", "192.0.2.11:51888\n127.0.0.1:51820")
                setSettingsField("settings_resolver", "bad.example:53")
                val before = app.testStore.recordFile.readBytes()
                clickDialogText(screen.getString(R.string.save_settings))
                val rejected = awaitState { !it.updatingSettings && it.settingsError != null }
                assertEquals("storage_invalid_settings", rejected.settingsError)
                assertTrue("invalid settings wrote a record", before.contentEquals(app.testStore.recordFile.readBytes()))
                awaitDialogRoot("invalid settings feedback") {
                    it.findAccessibilityNodeInfosByText(screen.getString(R.string.settings_invalid)).isNotEmpty()
                }
                setSettingsField("settings_resolver", "192.0.2.53:53")
                saveSuccessScreenshot("settings-edit-test.png")
                clickDialogText(screen.getString(R.string.save_settings))
                val updated = awaitState { !it.updatingSettings && it.saved?.endpoint == "192.0.2.11:51888" }
                assertNull(updated.settingsError)
                val updatedProfile = updated.saved ?: throw AssertionError("updated profile missing")
                assertEquals(listOf("192.0.2.11:51888", "127.0.0.1:51820"), ConnectionSettings.fromProfile(updatedProfile).endpoints)
                val oldJson = JSONObject(original.profileJson)
                val newJson = JSONObject(updatedProfile.profileJson)
                for (field in listOf("device_id", "server_public_key", "console_origin", "console_spki_sha256", "catalog_version")) {
                    assertEquals("settings modified fixed identity field $field", oldJson.get(field), newJson.get(field))
                }
                awaitDialogRoot("saved settings home") {
                    it.findAccessibilityNodeInfosByViewId("local.lazywolf.client:id/connection_status").isNotEmpty()
                }
                saveSuccessScreenshot("settings-saved-test.png")
                recreateScreen()
                onMain {
                    assertNull("saved home still shows the server host", screen.findViewById<View>(R.id.server_host))
                    assertNull("saved home still shows traffic", screen.findViewById<View>(R.id.connection_traffic))
                    assertNotNull(screen.findViewById<View>(R.id.connect))
                    assertNull("settings unexpectedly started VPN", screen.findViewById<View>(R.id.disconnect))
                }
                assertEquals(updated.saved, app.testStore.load())
                assertCounts(server, 1, 1)
            } finally { automation.serviceInfo = automation.serviceInfo.apply { flags = originalFlags } }
        }
    }

    private fun setSettingsField(id: String, text: String) {
        val viewId = "local.lazywolf.client:id/$id"
        val root = awaitDialogRoot("settings field $id") { it.findAccessibilityNodeInfosByViewId(viewId).size == 1 }
        val field = root.findAccessibilityNodeInfosByViewId(viewId).single()
        assertTrue("settings field could not be edited", field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT,
            Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text) }))
        awaitDialogRoot("updated settings field $id") {
            it.findAccessibilityNodeInfosByViewId(viewId).any { node -> node.text?.toString() == text }
        }
    }

    private fun assertSavedPage(catalogSupported: Boolean = false) {
        assertEquals(screen.getString(R.string.vpn_disconnected), screen.findViewById<TextView>(R.id.connection_status).text.toString())
        assertEquals("Test phone", screen.findViewById<TextView>(R.id.device_name).text.toString())
        assertNull("saved home shows the server host", screen.findViewById<View>(R.id.server_host))
        assertNull("saved home shows traffic", screen.findViewById<View>(R.id.connection_traffic))
        assertNotNull("saved connection has no management action", screen.findViewById<View>(R.id.manage_connection))
        assertNotNull("saved connection has no connect action", screen.findViewById<View>(R.id.connect))
        assertNull("claim started a VPN without explicit confirmation", screen.findViewById<View>(R.id.disconnect))
        assertNull("saved page retained the code input", screen.findViewById<View>(R.id.claim_input))
        assertNull("saved page permits another claim", screen.findViewById<View>(R.id.check_code))
        if (catalogSupported) assertNotNull(screen.findViewById<View>(R.id.open_catalog))
        else assertNull("legacy profile exposes a catalog action", screen.findViewById<View>(R.id.open_catalog))
        assertFalse("saved page exposes the connection code", containsCode(screen.window.decorView))
        assertCleanIntent()
    }

    private fun assertReadOnlyConnectionDetails() {
        val automation = instrumentation.uiAutomation
        val originalFlags = automation.serviceInfo.flags
        automation.serviceInfo = automation.serviceInfo.apply {
            flags = flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        }
        try {
            onMain { screen.findViewById<View>(R.id.manage_connection).performClick() }
            clickDialogText(screen.getString(R.string.connection_details))
            val fieldIds = listOf("details_device", "details_endpoint", "details_address", "details_handshake", "details_traffic")
            // A handled accessibility click can return before the menu callback publishes
            // the replacement window. Wait for its fields, not an idle gap in the old menu.
            val root = awaitDialogRoot("all connection details fields") { candidate ->
                fieldIds.all { candidate.findAccessibilityNodeInfosByViewId("local.lazywolf.client:id/$it").size == 1 }
            }
            fun field(id: String) = root.findAccessibilityNodeInfosByViewId("local.lazywolf.client:id/$id").singleOrNull()
                ?: throw AssertionError("details field is missing: $id")
            assertEquals("Test phone", field("details_device").text.toString())
            assertEquals("127.0.0.1:51820", field("details_endpoint").text.toString())
            assertEquals("10.66.66.20/32", field("details_address").text.toString())
            assertEquals(screen.getString(R.string.handshake_never), field("details_handshake").text.toString())
            assertEquals(screen.getString(R.string.traffic_summary, "0 B", "0 B"), field("details_traffic").text.toString())
            fun checkPublic(node: AccessibilityNodeInfo) {
                assertFalse("details exposes a claim capability", hasCode(node.text) || hasCode(node.contentDescription))
                assertFalse("details exposes raw key fields", node.text?.contains("private_key") == true ||
                    node.text?.contains("preshared_key") == true || node.text?.contains("server_public_key") == true)
                assertFalse("details allows configuration editing", node.isEditable)
                for (i in 0 until node.childCount) node.getChild(i)?.let { checkPublic(it) }
            }
            checkPublic(root)
            clickDialogText(screen.getString(R.string.close))
        } finally {
            automation.serviceInfo = automation.serviceInfo.apply { flags = originalFlags }
        }
    }

    private fun clickDialogText(text: String) {
        val root = awaitDialogRoot("dialog action: $text") { candidate ->
            candidate.findAccessibilityNodeInfosByText(text).any { it.text?.toString() == text }
        }
        var node = root.findAccessibilityNodeInfosByText(text).firstOrNull { it.text?.toString() == text }
            ?: throw AssertionError("dialog action is missing: $text")
        while (!node.isClickable) node = node.parent ?: throw AssertionError("dialog action cannot be clicked")
        assertTrue("dialog action was not handled", node.performAction(AccessibilityNodeInfo.ACTION_CLICK))
    }

    private fun awaitDialogRoot(description: String, ready: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo {
        val deadline = SystemClock.uptimeMillis() + 10_000
        do {
            val root = instrumentation.uiAutomation.rootInActiveWindow
            if (root != null && root.packageName?.toString() == instrumentation.targetContext.packageName &&
                root.refresh() && ready(root)) return root
            SystemClock.sleep(50)
        } while (SystemClock.uptimeMillis() < deadline)
        throw AssertionError("timed out waiting for $description")
    }

    private fun assertCleanIntent() {
        assertNull("Activity retained deep-link data", screen.intent.data)
        assertNull("Activity retained deep-link extras", screen.intent.extras)
        assertNull("Activity retained deep-link ClipData", screen.intent.clipData)
    }

    private fun launchScreen(launch: Intent) {
        // Match the Activity class, not its Intent: MainActivity deliberately
        // removes deep-link credentials as soon as it receives them. Unlike
        // startActivitySync, this also has an explicit failure deadline.
        val monitor = instrumentation.addMonitor(MainActivity::class.java.name, null, false)
        try {
            onMain { instrumentation.targetContext.startActivity(launch) }
            val started = monitor.waitForActivityWithTimeout(10_000)
            assertNotNull("deep-link Activity was not created", started)
            screen = started as MainActivity
            instrumentation.waitForIdleSync()
        } finally {
            instrumentation.removeMonitor(monitor)
        }
    }

    private fun recreateScreen() {
        // Exercises the same Activity destruction/recreation path as rotation,
        // without changing the phone's orientation or any system setting.
        val monitor = instrumentation.addMonitor(MainActivity::class.java.name, null, false)
        try {
            onMain { screen.recreate() }
            val replacement = monitor.waitForActivityWithTimeout(10_000)
            assertNotNull("Activity was not recreated", replacement)
            screen = replacement as MainActivity
            instrumentation.waitForIdleSync()
        } finally {
            instrumentation.removeMonitor(monitor)
        }
    }

    private fun backgroundAndReturn() {
        val signal = LifecycleSignal(screen)
        onMain { app.registerActivityLifecycleCallbacks(signal) }
        try {
            onMain { assertTrue("could not put the test Activity in background", screen.moveTaskToBack(true)) }
            try {
                assertTrue("Activity did not stop in background", signal.stopped.await(10, TimeUnit.SECONDS))
            } finally {
                // Return the same saved Activity even if the stop assertion fails.
                onMain {
                    instrumentation.targetContext.startActivity(Intent(instrumentation.targetContext, MainActivity::class.java)
                        .setAction(Intent.ACTION_MAIN)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_REORDER_TO_FRONT))
                }
            }
            assertTrue("Activity did not return to foreground", signal.resumed.await(10, TimeUnit.SECONDS))
            instrumentation.waitForIdleSync()
        } finally {
            onMain { app.unregisterActivityLifecycleCallbacks(signal) }
        }
    }

    private fun saveSuccessScreenshot(filename: String = SCREENSHOT) {
        instrumentation.uiAutomation.waitForIdle(200, 5_000)
        // Accessibility can be idle while the compositor is still animating an
        // Activity transition. Wait for repeated identical frames without
        // changing the phone's animation settings.
        val deadline = SystemClock.uptimeMillis() + 5_000
        var stable = 0
        var image = instrumentation.uiAutomation.takeScreenshot()
            ?: throw AssertionError("could not capture the synthetic success page")
        while (stable < 3 && SystemClock.uptimeMillis() < deadline) {
            SystemClock.sleep(120)
            val next = instrumentation.uiAutomation.takeScreenshot()
                ?: run { image.recycle(); throw AssertionError("could not capture a stable page") }
            stable = if (image.sameAs(next)) stable + 1 else 0
            image.recycle()
            image = next
        }
        try {
            assertEquals("page was still animating at screenshot deadline", 3, stable)
            File(instrumentation.targetContext.cacheDir, filename).outputStream().use {
                assertTrue("could not encode the success screenshot", image.compress(Bitmap.CompressFormat.PNG, 100, it))
            }
        } finally {
            image.recycle()
        }
    }

    private fun containsCode(view: View): Boolean {
        if (hasCode(view.contentDescription)) return true
        if (view is TextView && (hasCode(view.text) || hasCode(view.hint))) return true
        if (view is ViewGroup) {
            for (index in 0 until view.childCount) if (containsCode(view.getChildAt(index))) return true
        }
        return false
    }

    private fun hasCode(value: CharSequence?): Boolean = value != null &&
        (value.contains(token) || value.contains("lazywolf://claim"))

    private fun assertCounts(server: ClaimTlsServer, gets: Int, posts: Int) {
        assertFalse("test TLS fixture rejected the protocol", server.protocolFailed)
        assertEquals("unexpected probe count", gets, server.getCount)
        assertEquals("claim was repeated or not submitted", posts, server.postCount)
    }

    private fun ClaimCoordinator.State.isBusy() =
        phase == ClaimCoordinator.Phase.LOADING || phase == ClaimCoordinator.Phase.CLAIMING || updatingSettings

    private fun awaitState(
        action: () -> Unit = {},
        predicate: (ClaimCoordinator.State) -> Boolean
    ): ClaimCoordinator.State {
        val latch = CountDownLatch(1)
        val result = AtomicReference<ClaimCoordinator.State?>()
        val observer: (ClaimCoordinator.State) -> Unit = {
            if (predicate(it)) {
                result.compareAndSet(null, it)
                latch.countDown()
            }
        }
        try {
            onMain { action(); coordinator.observe(observer) }
            assertTrue("claim coordinator did not reach the expected state", latch.await(35, TimeUnit.SECONDS))
            return result.get() ?: throw AssertionError("Claim state is missing")
        } finally {
            onMain { coordinator.removeObserver(observer) }
        }
    }

    private fun onMain(operation: () -> Unit) {
        var failure: Throwable? = null
        instrumentation.runOnMainSync {
            try { operation() } catch (error: Throwable) { failure = error }
        }
        instrumentation.waitForIdleSync()
        failure?.let { throw it }
    }

    private class LifecycleSignal(private val target: Activity) : Application.ActivityLifecycleCallbacks {
        val stopped = CountDownLatch(1)
        val resumed = CountDownLatch(1)
        override fun onActivityStopped(activity: Activity) { if (activity === target) stopped.countDown() }
        override fun onActivityResumed(activity: Activity) { if (activity === target) resumed.countDown() }
        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }

    companion object {
        private const val SCREENSHOT = "claim-success-test.png"
    }
}
