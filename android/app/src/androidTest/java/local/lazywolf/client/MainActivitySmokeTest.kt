package local.lazywolf.client

import android.test.ActivityInstrumentationTestCase2
import android.os.Build
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inspector.WindowInspector
import android.widget.Button
import android.widget.EditText
import android.widget.ScrollView
import android.widget.TextView
import java.net.URLEncoder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Verifies the local preview flow and credential handling, not visual styling. */
@Suppress("DEPRECATION")
class MainActivitySmokeTest : ActivityInstrumentationTestCase2<MainActivity>(MainActivity::class.java) {
    private lateinit var screen: MainActivity

    override fun setUp() {
        super.setUp()
        val app = instrumentation.targetContext.applicationContext as TestApplication
        app.testStore.delete()
        val ready = CountDownLatch(1)
        lateinit var observer: (ClaimCoordinator.State) -> Unit
        observer = { state ->
            if (state.phase == ClaimCoordinator.Phase.EMPTY) ready.countDown()
        }
        instrumentation.runOnMainSync {
            app.coordinator.observe(observer)
            app.coordinator.reload()
        }
        try { assertTrue("isolated store did not load", ready.await(10, TimeUnit.SECONDS)) }
        finally { instrumentation.runOnMainSync { app.coordinator.removeObserver(observer) } }
        setActivityInitialTouchMode(true)
        screen = activity
        instrumentation.waitForIdleSync()
    }

    override fun tearDown() {
        try {
            if (::screen.isInitialized) {
                onMain {
                    screen.findViewById<View>(R.id.back)?.performClick()
                    // recreate() replaces the Activity cached by this legacy test case.
                    screen.finish()
                }
            }
        } finally {
            super.tearDown()
        }
    }

    fun testOfflineLicensesBeforeJoiningANetwork() {
        if (Build.VERSION.SDK_INT < 29) return // WindowInspector requires Android 10.
        onMain { assertTrue(screen.findViewById<View>(R.id.about).performClick()) }
        for ((label, asset) in listOf(
            R.string.open_source_license to "LICENSE",
            R.string.third_party_notices to "THIRD-PARTY-NOTICES.txt"
        )) {
            val expected = screen.assets.open("licenses/$asset").bufferedReader().use { it.readText() }
            assertTrue(expected.isNotBlank())
            onMain {
                val controls = arrayListOf<View>()
                WindowInspector.getGlobalWindowViews().forEach {
                    it.findViewsWithText(controls, screen.getString(label), View.FIND_VIEWS_WITH_TEXT)
                }
                assertTrue(controls.single { it is Button && it.isShown }.performClick())
            }
            onMain {
                val matches = arrayListOf<View>()
                WindowInspector.getGlobalWindowViews().forEach {
                    it.findViewsWithText(matches, expected.trim().take(24), View.FIND_VIEWS_WITH_TEXT)
                }
                val content = matches.filterIsInstance<TextView>().single { it.text.toString() == expected }
                assertTrue(content.isTextSelectable)
                assertTrue((content.parent as ScrollView).canScrollVertically(1))
                assertTrue(content.rootView.findViewById<Button>(android.R.id.button1).performClick())
            }
        }
    }

    fun testValidCodePreviewsWithoutClaimAndBackClearsInput() {
        onMain {
            openAdd()
            assertSecureEntry()
            val field = screen.findViewById<EditText>(R.id.claim_input)
            assertNotNull("connection input is missing", field)
            field.setText(claimUri)
            val host = screen.findViewById<TextView>(R.id.server_host)
            assertNotNull("a valid code did not show the server preview", host)
            assertEquals("127.0.0.1:1", host.text.toString())
            assertTrue("valid code did not enable explicit confirmation", screen.findViewById<View>(R.id.check_code).isEnabled)
            assertEquals(View.VISIBLE, screen.findViewById<View>(R.id.add_without_connecting).visibility)
            assertTrue(screen.findViewById<View>(R.id.add_without_connecting).isEnabled)
            // Merely parsing a code never calls the server or consumes its token.
            returnHome()
            assertTrue("returning home restored a credential", field.text.isEmpty())
        }
    }

    fun testInvalidCodeShowsFixedErrorAndBackClearsInput() {
        onMain {
            openAdd()
            assertSecureEntry()
            val field = screen.findViewById<EditText>(R.id.claim_input)
            assertNotNull("connection input is missing", field)
            field.setText("$claimUri&unexpected=1")
            val feedback = screen.findViewById<TextView>(R.id.claim_feedback)
            assertNotNull("invalid-code feedback is missing", feedback)
            assertEquals(View.VISIBLE, feedback.visibility)
            assertEquals(screen.getString(R.string.invalid_code), feedback.text.toString())
            assertFalse("invalid-code feedback echoed the credential", hasCode(feedback.text))
            assertFalse("invalid code permits a claim", screen.findViewById<View>(R.id.check_code).isEnabled)
            assertEquals(View.GONE, screen.findViewById<View>(R.id.add_without_connecting).visibility)
            assertSecureEntry()

            returnHome()
            assertTrue("leaving the entry page did not wipe its input", field.text.isEmpty())
        }
    }

    fun testRecreationClearsUnsubmittedCodeAndConfirmation() {
        lateinit var oldInput: EditText
        onMain {
            openAdd()
            oldInput = screen.findViewById(R.id.claim_input)
            oldInput.setText(claimUri)
            assertTrue("valid code did not enable confirmation",
                screen.findViewById<View>(R.id.check_code).isEnabled)
        }

        val monitor = instrumentation.addMonitor(MainActivity::class.java.name, null, false)
        try {
            onMain { screen.recreate() }
            val replacement = monitor.waitForActivityWithTimeout(10_000)
            assertNotNull("Activity was not recreated", replacement)
            screen = replacement as MainActivity
            onMain {
                assertTrue("recreation retained the previous input", oldInput.text.isEmpty())
                assertNotNull("recreation did not clear the pending preview",
                    screen.findViewById<View>(R.id.add_connection))
                assertNull("recreation retained the server preview",
                    screen.findViewById<View>(R.id.server_host))
                assertFalse("recreation exposed the original code", containsCode(screen.window.decorView))
                openAdd()
                assertTrue("reopened entry restored the code",
                    screen.findViewById<EditText>(R.id.claim_input).text.isEmpty())
                assertFalse("empty input retained an enabled confirmation",
                    screen.findViewById<View>(R.id.check_code).isEnabled)
            }
        } finally {
            instrumentation.removeMonitor(monitor)
        }
    }

    private fun openAdd() {
        val button = screen.findViewById<View>(R.id.add_connection)
        assertNotNull("home has no add-connection action", button)
        assertTrue("native core did not enable adding a connection", button.isEnabled)
        assertTrue("add-connection action was not handled", button.performClick())
    }

    private fun assertSecureEntry() {
        assertTrue("credential entry can appear in screenshots",
            screen.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
    }

    private fun returnHome() {
        val back = screen.findViewById<View>(R.id.back)
        assertNotNull("return action is missing", back)
        assertTrue("return action was not handled", back.performClick())
        assertNotNull("return did not reach home", screen.findViewById<View>(R.id.add_connection))
        assertNull("home retained the connection input", screen.findViewById<View>(R.id.claim_input))
        assertNull("home retained the preview", screen.findViewById<View>(R.id.server_host))
        assertFalse("home exposes the original code", containsCode(screen.window.decorView))
    }

    private fun containsCode(view: View): Boolean {
        if (hasCode(view.contentDescription)) return true
        if (view is TextView && (hasCode(view.text) || hasCode(view.hint))) return true
        if (view is ViewGroup) {
            for (index in 0 until view.childCount) {
                if (containsCode(view.getChildAt(index))) return true
            }
        }
        return false
    }

    private fun hasCode(value: CharSequence?): Boolean = value != null &&
        (value.contains(token) || value.contains("lazywolf://claim"))

    private fun onMain(operation: () -> Unit) {
        // Keep view access on the UI thread, but report assertion failures on
        // the instrumentation thread instead of crashing the Activity thread.
        var failure: Throwable? = null
        instrumentation.runOnMainSync {
            try {
                operation()
            } catch (error: Throwable) {
                failure = error
            }
        }
        instrumentation.waitForIdleSync()
        failure?.let { throw it }
    }

    companion object {
        private val token = "B".repeat(43)
        private val claimUri = "lazywolf://claim?v=1&u=" +
            URLEncoder.encode("https://127.0.0.1:1/claim/$token", "UTF-8") +
            "&spki=" + "ab".repeat(32)
    }
}
