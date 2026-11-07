@file:Suppress("DEPRECATION")
package local.lazywolf.client

import android.test.InstrumentationTestCase
import android.view.View
import android.widget.EditText
import android.widget.Switch
import local.lazywolf.client.filter.AppFilterSettings

/** Uses the production view in memory only; no app-rule store, VPN or device configuration writes. */
class AppFilterSettingsViewTest : InstrumentationTestCase() {
    fun testDomainRulesAreReachableWithoutSuggestionsAndEditsStayDrafts() {
        instrumentation.runOnMainSync {
            var edits = 0
            val original = AppFilterSettings(enabled = true, blockedDomains = setOf("metrics.example.com"))
            val panel = AppFilterSettingsView(instrumentation.targetContext, original, emptyList(), onEdited = { edits++ })
            assertFalse(panel.hasChanges())
            assertEquals(FilterEditorState.Status.SAVED_ENABLED, panel.editorState().status)
            val expand = panel.findViewById<View>(R.id.filter_domains_advanced)
            assertEquals(View.VISIBLE, expand.visibility)
            expand.performClick()
            val domains = panel.findViewById<EditText>(R.id.filter_domains)
            assertEquals(View.VISIBLE, domains.visibility)
            domains.setText("Metrics.Example.com")
            assertFalse("canonical-equivalent edit should not request a write", panel.hasChanges())
            domains.setText("https://not-a-rule.example")
            assertTrue("invalid edits still need explicit correction or discard", panel.hasChanges())
            assertTrue(panel.editorState().canSave)
            expand.performClick()
            panel.showMessage(R.string.filter_domains_invalid)
            assertEquals("invalid fields must reopen for correction", View.VISIBLE, domains.visibility)
            assertNotNull(domains.error)
            domains.setText("tracking.example.com")
            assertNull(domains.error)
            assertEquals(setOf("metrics.example.com"), original.blockedDomains)
            assertEquals(setOf("tracking.example.com"), panel.value().blockedDomains)
            assertTrue(edits >= 3)
            panel.updateEditable(false, false)
            assertFalse(domains.isEnabled)
            assertFalse(panel.editorState(true).canRestore)
            assertEquals(FilterEditorState.Status.READ_ONLY, panel.editorState().status)
        }
    }

    fun testTurningRulesOffPreservesTheRulesAndRequiresSave() {
        instrumentation.runOnMainSync {
            val original = AppFilterSettings(enabled = true, privacyBlock = setOf("com.example.background"),
                blockedDomains = setOf("metrics.example.com"))
            val panel = AppFilterSettingsView(instrumentation.targetContext, original, emptyList())
            panel.findViewById<Switch>(R.id.filter_enabled).isChecked = false
            val draft = panel.value()
            assertFalse(draft.enabled)
            assertEquals(original.privacyBlock, draft.privacyBlock)
            assertEquals(original.blockedDomains, draft.blockedDomains)
            assertEquals(FilterEditorState.Status.UNSAVED, panel.editorState().status)
            panel.updateEditable(false, true)
            assertFalse(panel.editorState(true).canClose)
        }
    }
}
