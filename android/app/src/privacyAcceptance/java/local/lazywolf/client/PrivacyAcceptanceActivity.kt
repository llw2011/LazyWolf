package local.lazywolf.client

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import local.lazywolf.client.filter.AppFilterMode
import local.lazywolf.client.filter.AppFilterSettings
import local.lazywolf.client.filter.AppFilterStore
import local.lazywolf.client.filter.PrivacyCatalog
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

/** Real inventory and production filter UI; changes stay in this view's memory. */
class PrivacyAcceptanceActivity : Activity() {
    internal val ready = CountDownLatch(1)
    internal var preview: AppFilterSettingsView? = null
    internal var loadFailed = false
    private val worker = Executors.newSingleThreadExecutor { Thread(it, "privacy-check-inventory") }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        require(packageName == "local.lazywolf.client.privacycheck")
        title = getString(R.string.privacy_acceptance_preview)
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(TextView(context).apply {
                setText(R.string.privacy_acceptance_preview_hint)
                gravity = Gravity.CENTER
                setPadding(16, 16, 16, 16)
            })
            addView(ProgressBar(context), LinearLayout.LayoutParams(-2, -2))
        }
        setContentView(container)
        worker.execute {
            val groups = try { AppFilterStore(this).installedApps() } catch (_: Exception) { null }
            val catalog = PrivacyCatalog.load(this)
            runOnUiThread {
                if (isFinishing || isDestroyed) { ready.countDown(); return@runOnUiThread }
                container.removeViewAt(1)
                if (groups == null) {
                    loadFailed = true
                    container.addView(TextView(this).apply { setText(R.string.filter_load_failed) })
                } else {
                    preview = AppFilterSettingsView(this, AppFilterSettings(true, AppFilterMode.ALLOW_BY_DEFAULT), groups, catalog)
                    container.addView(preview, LinearLayout.LayoutParams(-1, -1))
                }
                ready.countDown()
            }
        }
    }

    override fun onDestroy() {
        worker.shutdown()
        super.onDestroy()
    }
}
