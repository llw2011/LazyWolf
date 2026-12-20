@file:Suppress("DEPRECATION")
package local.lazywolf.client

import android.content.res.Configuration
import android.test.InstrumentationTestCase
import android.view.View
import android.widget.EditText
import android.widget.ListView
import android.widget.Spinner
import android.widget.Switch
import local.lazywolf.client.filter.AppFilterSettings
import local.lazywolf.client.filter.FilterAppGroup
import local.lazywolf.client.filter.PrivacyBlockStatus
import local.lazywolf.client.filter.PrivacyCatalog
import java.util.Locale

/** Uses the production view in memory only; no app-rule store, VPN or device configuration writes. */
class AppFilterSettingsViewTest : InstrumentationTestCase() {
    fun testEmptySuggestionsGuideUsersToCommonAppsUntilTheySearch() {
        val base = instrumentation.targetContext
        instrumentation.runOnMainSync {
            for (locale in listOf(Locale.SIMPLIFIED_CHINESE, Locale.ENGLISH)) {
                val context = base.createConfigurationContext(Configuration(base.resources.configuration).apply { setLocale(locale) })
                val panel = AppFilterSettingsView(context, AppFilterSettings(enabled = true), emptyList())
                val list = panel.getChildAt(0) as ListView
                val header = list.adapter.getView(0, null, list)
                val scope = header.findViewById<Spinner>(R.id.filter_scope)
                val search = header.findViewById<EditText>(R.id.filter_search)
                fun shows(message: Int): Boolean {
                    val matches = arrayListOf<View>()
                    header.findViewsWithText(matches, context.getString(message), View.FIND_VIEWS_WITH_TEXT)
                    return matches.any { it.visibility == View.VISIBLE }
                }
                scope.onItemSelectedListener!!.onItemSelected(scope, null, 2, 2L)
                assertTrue(shows(R.string.filter_no_suggestions))
                assertTrue(context.getString(R.string.filter_no_suggestions).contains(context.getString(R.string.filter_common)))
                search.setText("Example")
                assertTrue(shows(R.string.filter_no_apps))
                search.setText("")
                assertTrue(shows(R.string.filter_no_suggestions))
            }
        }
    }

    fun testAppDetailsShowImpactWithoutResearchMetadataOrSettingChanges() {
        val context = instrumentation.targetContext
        val catalog = PrivacyCatalog.load(context)
        val matched = catalog.rules.first { it.packageName.isNotEmpty() }
        val group = FilterAppGroup(10191, listOf("Example app"), setOf(matched.packageName))
        instrumentation.runOnMainSync {
            val view = AppFilterSettingsView(context, AppFilterSettings(enabled = true), listOf(group), catalog)
            val locale = context.resources.configuration.locales[0]
            val impacts = catalog.matching(group.packages).map { it.impact.localized(locale) }.distinct()
            assertEquals((listOf(context.getString(R.string.filter_privacy_scope)) + impacts).joinToString("\n\n"),
                view.restrictionSummary(group))
            assertFalse(view.hasChanges())
        }
    }

    fun testDetailsOnlyDescribeAnObservedBlockForTheMatchingAppOrGroup() {
        val base = instrumentation.targetContext
        val app = FilterAppGroup(10191, listOf("Example"), setOf("com.example.app"))
        val group = FilterAppGroup(10192, listOf("One", "Two"), setOf("com.example.one", "com.example.two"))
        instrumentation.runOnMainSync {
            for (language in listOf(Locale.ENGLISH, Locale.SIMPLIFIED_CHINESE)) {
                val context = base.createConfigurationContext(Configuration(base.resources.configuration).apply { setLocale(language) })
                val panel = AppFilterSettingsView(context, AppFilterSettings(enabled = true, privacyBlock = app.packages), listOf(app, group))
                for ((item, waiting, blocked) in listOf(
                    Triple(app, R.string.filter_app_waiting, R.string.filter_app_blocked),
                    Triple(group, R.string.filter_group_waiting, R.string.filter_group_blocked)
                )) {
                    val inactive = panel.restrictionSummary(item, PrivacyBlockStatus.INACTIVE)
                    assertFalse(inactive.contains(context.getString(waiting)))
                    assertFalse(inactive.contains(context.getString(blocked)))
                    assertEquals(context.getString(waiting) + "\n\n" + inactive,
                        panel.restrictionSummary(item, PrivacyBlockStatus.WAITING))
                    assertEquals(context.getString(blocked) + "\n\n" + inactive,
                        panel.restrictionSummary(item, PrivacyBlockStatus.BLOCKED))
                }
                for (uncertain in listOf(group.copy(complete = false), group.copy(inventoryLimited = true))) {
                    val noHit = panel.restrictionSummary(uncertain, PrivacyBlockStatus.INACTIVE)
                    assertEquals(noHit, panel.restrictionSummary(uncertain, PrivacyBlockStatus.WAITING))
                    assertEquals(noHit, panel.restrictionSummary(uncertain, PrivacyBlockStatus.BLOCKED))
                }
                assertFalse(panel.hasChanges())
            }
        }
    }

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
