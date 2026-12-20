package local.lazywolf.client

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.res.Configuration
import android.os.Bundle
import android.view.ContextThemeWrapper
import android.view.WindowManager
import android.widget.ScrollView
import local.lazywolf.client.storage.ConnectionSettings
import local.lazywolf.client.vpn.VpnDetails

/** Explicit, synthetic UI-only fixture; it never creates a profile or starts VPN. */
class UiAcceptanceActivity : Activity() {
    private var dialog: AlertDialog? = null
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN)
        showScenario(intent)
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        showScenario(intent)
    }
    private fun showScenario(intent: Intent) {
        dialog?.setOnDismissListener(null)
        dialog?.dismiss()
        val scene = intent.getStringExtra("screen") ?: "details"
        val scale = intent.getFloatExtra("fontScale", 1f)
        if (scene !in setOf("details", "settings", "catalog", "purpose") || scale !in setOf(1f, 1.5f)) {
            finish()
            return
        }
        // This themed Activity context keeps the window token; the override is local to this fixture.
        val config = Configuration(resources.configuration).apply {
            if (intent.hasExtra("fontScale")) fontScale = scale
        }
        val ui = ContextThemeWrapper(this, R.style.Theme_LazyWolf).apply { applyOverrideConfiguration(config) }
        val content = when (scene) {
            "details" -> ConnectionDetailsView(ui, "Sample device", "192.0.2.25:51820", "10.66.66.20/32").apply {
                update(VpnDetails(2048, 1024, "192.0.2.25:51820", 1793008800000))
            }
            "settings" -> ConnectionSettingsView(ui, ConnectionSettings(listOf("192.0.2.25:51820", "192.0.2.26:51820"), ""))
            "purpose" -> ConnectionPurposeView(ui).apply {
                update(ConnectionPurpose("home", true, null, ""))
            }
            else -> ServiceCatalogView(ui).apply {
                update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY,
                    listOf(ServiceCatalogCoordinator.Service("svc_sample_one", "Sample service with a longer name",
                        "192.0.2.25", 3389, "tcp"),
                        ServiceCatalogCoordinator.Service("svc_sample_two", "Sample web service", "192.0.2.26", 7861, "tcp"))))
            }
        }
        val title = when (scene) {
            "details" -> R.string.connection_details
            "settings" -> R.string.advanced_settings
            "purpose" -> R.string.connection_purpose
            else -> R.string.catalog_title
        }
        val builder = AlertDialog.Builder(ui).setTitle(title).setView(ScrollView(ui).apply { addView(content) })
        if (scene == "settings") builder.setNegativeButton(R.string.cancel, null).setPositiveButton(R.string.save_settings, null)
        else builder.setPositiveButton(R.string.close, null)
        dialog = builder.create().also { current ->
            current.setOnDismissListener { if (dialog === current) { dialog = null; finish() } }
            current.show()
        }
    }
    override fun onDestroy() {
        dialog?.setOnDismissListener(null)
        dialog?.dismiss()
        dialog = null
        super.onDestroy()
    }
}
