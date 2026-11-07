@file:Suppress("DEPRECATION")
package local.lazywolf.client

import android.test.ActivityInstrumentationTestCase2
import android.view.View
import android.view.WindowManager
import android.widget.EditText
import android.widget.Spinner
import local.lazywolf.client.filter.AppFilterSettings
import local.lazywolf.client.filter.FilterAppGroup
import java.io.File
import java.util.concurrent.TimeUnit

/** Edits an in-memory production view only; no profile, rules, VPN or AppOps writes. */
class PrivacyAcceptanceUiTest : ActivityInstrumentationTestCase2<PrivacyAcceptanceActivity>(PrivacyAcceptanceActivity::class.java) {
    fun testPreviewDoesNotSaveRulesAndKeepsOnlyItsWindowAwake() {
        val directory = instrumentation.targetContext.noBackupFilesDir
        val before = snapshot(directory)
        setActivityInitialTouchMode(true)
        val screen = activity
        assertTrue("inventory did not finish", screen.ready.await(20, TimeUnit.SECONDS))
        assertFalse("inventory failed", screen.loadFailed)
        assertNotNull(screen.preview)
        instrumentation.runOnMainSync {
            assertTrue(screen.window.attributes.flags and WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON != 0)
            val panel = screen.preview!!
            assertTrue(panel.value().privacyBlock.isEmpty())
            panel.findViewById<Spinner>(R.id.filter_scope).setSelection(2)
            panel.findViewById<View>(R.id.filter_domains_advanced).performClick()
            panel.findViewById<EditText>(R.id.filter_domains).setText("Metrics.Example.com\n*.tracking.example.com")
            assertEquals(setOf("metrics.example.com", "*.tracking.example.com"), panel.value().blockedDomains)
            assertTrue("candidate preselected", panel.value().privacyBlock.isEmpty())
            val partial = AppFilterSettingsView(screen, AppFilterSettings(enabled = true), listOf(
                FilterAppGroup(10001, listOf("Visible synthetic app"), setOf("com.example.visible"), inventoryLimited = true)))
            assertEquals(View.VISIBLE, partial.findViewById<View>(R.id.filter_inventory_limited).visibility)
            val consistent = AppFilterSettingsView(screen, AppFilterSettings(enabled = true), listOf(
                FilterAppGroup(10001, listOf("Visible synthetic app"), setOf("com.example.visible"))))
            assertEquals(View.GONE, consistent.findViewById<View>(R.id.filter_inventory_limited).visibility)
        }
        assertEquals("preview wrote saved app rules", before, snapshot(directory))
    }

    private fun snapshot(directory: File): Map<String, String?> = listOf("app-filter.json", "app-filter-undo.json").associateWith { name ->
        File(directory, name).takeIf { it.isFile }?.readText()
    }
}
