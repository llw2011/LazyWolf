package local.lazywolf.client

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Explicit, test-only controls. The read-only instrumentation runner never opens this activity. */
class PrivacyNetworkActivity : Activity() {
    private lateinit var output: TextView
    private var pending: String? = null
    private val changed: (String) -> Unit = { output.text = it }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        require(packageName == PrivacyNetworkService.PACKAGE)
        pending = savedInstanceState?.getString("pending")?.takeIf { it in PrivacyNetworkService.PHASES }
        title = getString(R.string.privacy_network_title)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val padding = (16 * resources.displayMetrics.density).toInt()
            setPadding(padding, padding, padding, padding)
        }
        val observation = try { BackgroundObservation.load(this) } catch (_: Exception) { null }
        box.addView(TextView(this).apply {
            text = if (resources.getBoolean(R.bool.privacy_dns_lab)) getString(R.string.privacy_network_lab_scope)
                else if (observation == null) getString(R.string.privacy_network_scope)
                else getString(R.string.privacy_observation_scope, observation.name)
        })
        fun button(text: Int, action: () -> Unit) {
            box.addView(Button(this).apply { setText(text); setOnClickListener { action() } }, LinearLayout.LayoutParams(-1, -2))
        }
        if (observation == null) {
            button(R.string.privacy_network_allow) { request("allow") }
            button(R.string.privacy_network_deny) { request("deny") }
            button(R.string.privacy_network_domains) { request("domains") }
        } else {
            button(R.string.privacy_observation_allow) { request("observe_allow") }
            button(R.string.privacy_observation_deny) { request("observe_deny") }
            button(R.string.privacy_observation_restore) { request("observe_restore") }
        }
        button(R.string.privacy_network_stop) {
            PrivacyNetworkService.stopCurrent()
            output.text = PrivacyNetworkService.report(this)
        }
        button(R.string.privacy_network_report) { output.text = PrivacyNetworkService.report(this) }
        output = TextView(this).apply { setTextIsSelectable(true) }
        box.addView(output)
        setContentView(ScrollView(this).apply { addView(box) })
        output.text = PrivacyNetworkService.report(this)
    }

    override fun onStart() {
        super.onStart()
        PrivacyNetworkService.listeners.add(changed)
        output.text = PrivacyNetworkService.report(this)
    }
    override fun onStop() {
        PrivacyNetworkService.listeners.remove(changed)
        super.onStop()
    }
    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("pending", pending)
        super.onSaveInstanceState(outState)
    }

    @Suppress("DEPRECATION")
    private fun request(phase: String) {
        if (PrivacyNetworkService.running() || !PrivacyNetworkService.noVpn(this)) {
            output.setText(R.string.privacy_network_existing)
            return
        }
        pending = phase
        val consent = VpnService.prepare(this)
        if (consent != null) startActivityForResult(consent, CONSENT) else launch()
    }
    @Deprecated("Framework result API is intentional for the dependency-free test variant")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != CONSENT) return
        if (resultCode == RESULT_OK) launch() else {
            pending = null
            output.setText(R.string.privacy_network_cancelled)
        }
    }
    private fun launch() {
        val phase = pending ?: return
        pending = null
        // Recheck after consent; never intentionally replace another active VPN.
        if (!PrivacyNetworkService.noVpn(this)) { output.setText(R.string.privacy_network_existing); return }
        startForegroundService(Intent(this, PrivacyNetworkService::class.java)
            .setAction(PrivacyNetworkService.START).putExtra("phase", phase))
    }
    companion object { private const val CONSENT = 7614 }
}
