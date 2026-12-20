@file:Suppress("DEPRECATION")
package local.lazywolf.client

import android.app.Activity
import android.app.Application
import android.content.Context
import android.os.Bundle

/** Refuses accidental broad suites; this runner never starts VPN or changes app permissions. */
class PrivacyAcceptanceTestRunner : LazyWolfTestRunner() {
    override fun newApplication(cl: ClassLoader?, className: String?, context: Context?): Application {
        return super.newApplication(cl, className, context).also(PrivacyAcceptanceScreen::attach)
    }

    override fun onCreate(arguments: Bundle?) {
        val scoped = Bundle(arguments ?: Bundle())
        val tests = scoped.getString("class") ?: STORE
        if (targetContext.packageName != "local.lazywolf.client.privacycheck" ||
            tests.split(',').any { it !in setOf(STORE, UI) } ||
            scoped.containsKey("package") || scoped.containsKey("suite")) {
            finish(Activity.RESULT_CANCELED, Bundle().apply { putString("stream", "Privacy acceptance requires an isolated package and a permitted read-only suite.\n") })
            return
        }
        scoped.putString("class", tests)
        super.onCreate(scoped)
    }

    companion object {
        private const val STORE = "local.lazywolf.client.filter.AppFilterStoreTest"
        private const val UI = "local.lazywolf.client.PrivacyAcceptanceUiTest"
    }
}
