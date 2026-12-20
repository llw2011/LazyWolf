package local.lazywolf.client.usage

import android.app.Activity
import android.app.AlertDialog
import android.app.AppOpsManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.res.ColorStateList
import android.database.ContentObserver
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.*
import local.lazywolf.client.R
import java.util.concurrent.Executors

/** Local-only, independent of connection setup and VPN state. */
class UsageActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var store: UsageStore
    private lateinit var panel: LinearLayout
    private var generation = 0
    private var resumed = false
    private var dialog: AlertDialog? = null
    private var statusView: TextView? = null
    private var serviceButton: Button? = null
    private var serviceHint: TextView? = null
    private var serviceSetupAttempted = false
    private var serviceNavigationFailed = false
    private val statusChanged: () -> Unit = { if (resumed) updateServiceUi() }
    private val main = Handler(Looper.getMainLooper())
    private var serviceObserverRegistered = false
    private val serviceSettingsChanged = object : ContentObserver(main) {
        override fun onChange(selfChange: Boolean) { if (resumed) updateServiceUi() }
    }
    private val midnight = Runnable { refresh() }
    private val accessChanged = AppOpsManager.OnOpChangedListener { op, pkg ->
        if (op == AppOpsManager.OPSTR_GET_USAGE_STATS && pkg == packageName) main.post { refresh() }
    }
    private val clockChanged = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) { refresh() }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        serviceSetupAttempted = savedInstanceState?.getBoolean("service_setup_attempted") ?: false
        serviceNavigationFailed = savedInstanceState?.getBoolean("service_navigation_failed") ?: false
        store = UsageStore(this)
        val frame = FrameLayout(this).apply { setBackgroundColor(getColor(R.color.page_background)) }
        val scroll = ScrollView(this).apply { isFillViewport = true }
        panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(32))
        }
        scroll.addView(panel)
        frame.addView(scroll, FrameLayout.LayoutParams(-1, -1, Gravity.CENTER_HORIZONTAL))
        frame.addOnLayoutChangeListener { view, _, _, _, _, _, _, _, _ ->
            val width = minOf(view.width - view.paddingLeft - view.paddingRight, dp(600))
            if (width > 0 && scroll.layoutParams.width != width) scroll.layoutParams =
                (scroll.layoutParams as FrameLayout.LayoutParams).apply { this.width = width }
        }
        frame.setOnApplyWindowInsetsListener { view, insets ->
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                val safe = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
            } else {
                @Suppress("DEPRECATION")
                view.setPadding(insets.systemWindowInsetLeft, insets.systemWindowInsetTop, insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
            }
            insets
        }
        setContentView(frame)
    }
    override fun onResume() {
        super.onResume(); resumed = true; UsageRuntime.observe(statusChanged)
        UsageLimitNotice.cancel(this)
        serviceObserverRegistered = try {
            contentResolver.registerContentObserver(Settings.Secure.getUriFor(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES), false, serviceSettingsChanged)
            true
        } catch (_: Exception) { false }
        getSystemService(AppOpsManager::class.java).startWatchingMode(AppOpsManager.OPSTR_GET_USAGE_STATS, packageName, accessChanged)
        val filter = IntentFilter().apply { addAction(Intent.ACTION_TIME_CHANGED); addAction(Intent.ACTION_TIMEZONE_CHANGED); addAction(Intent.ACTION_DATE_CHANGED) }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(clockChanged, filter, RECEIVER_NOT_EXPORTED)
        else { @Suppress("UnspecifiedRegisterReceiverFlag") registerReceiver(clockChanged, filter) }
        UsagePackageCleanup.reconcile(this) { main.post { if (resumed) refresh() } }
        refresh()
    }
    override fun onPause() {
        resumed = false; generation++; UsageRuntime.remove(statusChanged); main.removeCallbacks(midnight)
        if (serviceObserverRegistered) {
            try { contentResolver.unregisterContentObserver(serviceSettingsChanged) } catch (_: Exception) { }
            serviceObserverRegistered = false
        }
        getSystemService(AppOpsManager::class.java).stopWatchingMode(accessChanged)
        unregisterReceiver(clockChanged)
        dialog?.dismiss(); dialog = null; super.onPause()
    }
    override fun onDestroy() { worker.shutdownNow(); super.onDestroy() }
    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("service_setup_attempted", serviceSetupAttempted)
        outState.putBoolean("service_navigation_failed", serviceNavigationFailed)
        super.onSaveInstanceState(outState)
    }

    private fun refresh() {
        if (!resumed) return
        main.removeCallbacks(midnight)
        val version = ++generation
        serviceButton = null; serviceHint = null
        panel.removeAllViews()
        panel.addView(button(getString(R.string.back), quiet = true) { finish() })
        panel.addView(text(getString(R.string.usage_title), 28, true), space(18))
        val ruleSnapshot = store.snapshot()
        val rules = ruleSnapshot.value
        val toggle = Switch(this).apply {
            text = getString(R.string.usage_enable)
            textSize = 17f; minHeight = dp(56)
            isChecked = rules?.enabled == true
            setOnCheckedChangeListener { _, checked ->
                if (checked) {
                    dialog = AlertDialog.Builder(this@UsageActivity).setTitle(R.string.usage_title)
                        .setMessage(R.string.usage_consent).setNegativeButton(R.string.cancel) { _, _ -> refresh() }
                        .setPositiveButton(R.string.usage_enable_action) { _, _ ->
                            save(UsageRules(true, rules?.minutes ?: emptyMap()), ruleSnapshot.epoch)
                        }.setOnCancelListener { refresh() }.show()
                } else save(UsageRules(false, rules?.minutes ?: emptyMap()), ruleSnapshot.epoch)
            }
        }
        panel.addView(toggle, space(12))
        val permission = UsageAccess.granted(this)
        val status = text(getString(statusText()), 15).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        statusView = status
        panel.addView(status, space(8))
        panel.addView(button(getString(R.string.usage_about), quiet = true) {
            dialog = AlertDialog.Builder(this).setTitle(R.string.usage_title).setMessage(R.string.usage_consent)
                .setPositiveButton(android.R.string.ok, null).show()
        }, space(8))
        if (rules?.enabled != true) return
        if (UsageTotalsStore(this).read() == null) panel.addView(button(getString(R.string.usage_retry_timing)) {
            val ok = UsageTotalsStore(this).retry()
            if (ok) UsageRuntime.status = R.string.usage_waiting
            Toast.makeText(this, if (ok) R.string.usage_saved else R.string.usage_save_failed, Toast.LENGTH_SHORT).show()
            refresh()
        }, space(8))
        if (!permission) panel.addView(button(getString(R.string.usage_grant), primary = true) {
            openSettings(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS, Uri.parse("package:$packageName")))
        }, space(12))
        serviceButton = button(getString(R.string.usage_enable_service)) {
            dialog = AlertDialog.Builder(this).setTitle(R.string.usage_enable_service)
                .setMessage(getString(R.string.usage_service_steps, getString(R.string.usage_service_label)))
                .setNegativeButton(R.string.cancel, null).setPositiveButton(R.string.usage_open_settings) { _, _ -> openServiceSettings() }.show()
        }.also { panel.addView(it, space(8)) }
        serviceHint = text("", 14).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
            .also { panel.addView(it, space(4)) }
        updateServiceUi()
        if (!permission) return
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        panel.addView(text(getString(R.string.usage_today), 20, true), space(24))
        panel.addView(text(getString(R.string.usage_list_hint), 13), space(4))
        panel.addView(list, space(12))
        list.addView(text(getString(R.string.usage_loading), 15))
        worker.execute {
            val snapshot = UsageAccess.read(this)
            val savedTotals = UsageTotalsStore(this).read()
            val apps = try { UsageAccess.apps(this) } catch (_: Exception) { emptyList() }
            runOnUiThread {
                if (!resumed || version != generation) return@runOnUiThread
                main.postDelayed(midnight, (snapshot.nextDay - System.currentTimeMillis()).coerceAtLeast(1))
                list.removeAllViews()
                // A delayed stats result must not hide the authorization/retry state.
                if (savedTotals == null && serviceState() == ServiceState.RUNNING) status.setText(R.string.usage_timing_save_failed)
                if (apps.isEmpty()) list.addView(text(getString(R.string.usage_no_apps), 15))
                for (app in apps.sortedByDescending { UsageDisplay.millis(snapshot.used(it.pkg), savedTotals?.used(snapshot.day, it.pkg) ?: 0) ?: -1 }) {
                    val row = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                        setPadding(dp(14), dp(12), dp(10), dp(12))
                        background = GradientDrawable().apply { setColor(getColor(R.color.surface)); cornerRadius = dp(16).toFloat() }
                    }
                    val label = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
                    label.addView(text(app.label, 16, true).apply { maxLines = 2; ellipsize = android.text.TextUtils.TruncateAt.END })
                    val systemUsed = snapshot.used(app.pkg)
                    val localUsed = savedTotals?.used(snapshot.day, app.pkg) ?: 0
                    val used = UsageDisplay.millis(systemUsed, localUsed)
                    val partial = snapshot.partial(app.pkg) || systemUsed == null || localUsed > systemUsed
                    label.addView(text(when {
                        used == null || partial && used == 0L -> getString(R.string.usage_unknown)
                        partial -> getString(R.string.usage_used_at_least_minutes, (used / 60_000).toInt())
                        else -> getString(R.string.usage_used_minutes, (used / 60_000).toInt())
                    }, 14))
                    row.addView(label, LinearLayout.LayoutParams(0, -2, 1f))
                    if (app.canLimit) row.addView(button(rules.minutes[app.pkg]?.let { getString(R.string.usage_limit_minutes, it) }
                        ?: getString(R.string.usage_set_limit)) { edit(app) }.apply { minWidth = dp(100) },
                        LinearLayout.LayoutParams(-2, -2).apply { marginStart = dp(8) })
                    else row.addView(text(getString(R.string.usage_protected), 13), LinearLayout.LayoutParams(-2, -2).apply { marginStart = dp(8) })
                    list.addView(row, space(8))
                }
            }
        }
    }

    private fun edit(app: UsageApp) {
        if (!UsageAccess.canLimit(this, app.pkg)) { Toast.makeText(this, R.string.usage_protected, Toast.LENGTH_SHORT).show(); refresh(); return }
        val choices = intArrayOf(0, 1, 15, 30, 60, 120)
        val names = choices.map { if (it == 0) getString(R.string.usage_no_limit) else getString(R.string.usage_limit_minutes, it) }
        dialog = AlertDialog.Builder(this).setTitle(app.label).setItems(names.toTypedArray()) { _, which ->
            val currentSnapshot = store.snapshot()
            val current = currentSnapshot.value
            if (current == null || !UsageAccess.canLimit(this, app.pkg)) { refresh(); return@setItems }
            val limits = current.minutes.toMutableMap()
            if (choices[which] == 0) limits.remove(app.pkg) else limits[app.pkg] = choices[which]
            try { save(UsageRules(current.enabled, limits), currentSnapshot.epoch) }
            catch (_: IllegalArgumentException) { Toast.makeText(this, R.string.usage_save_failed, Toast.LENGTH_SHORT).show() }
        }.setNegativeButton(R.string.cancel, null).show()
    }
    private fun save(rules: UsageRules, expectedEpoch: Long) {
        val ok = store.write(rules, expectedEpoch)
        Toast.makeText(this, if (ok) R.string.usage_saved else R.string.usage_save_failed, Toast.LENGTH_SHORT).show()
        refresh()
    }
    private fun statusText(service: ServiceState = serviceState()): Int {
        val rules = store.read()
        return when {
            rules == null -> R.string.usage_unavailable
            !rules.enabled -> R.string.usage_off
            !UsageAccess.granted(this) -> R.string.usage_need_access
            service == ServiceState.STARTING -> R.string.usage_service_starting
            service == ServiceState.UNKNOWN -> R.string.usage_service_unknown
            service == ServiceState.OFF -> if (serviceSetupAttempted) R.string.usage_service_not_enabled else R.string.usage_need_service
            else -> UsageRuntime.status
        }
    }
    private enum class ServiceState { OFF, STARTING, RUNNING, UNKNOWN }
    private fun serviceComponent() = ComponentName(this, AppLimitService::class.java)
    private fun serviceState(): ServiceState {
        val configured = try {
            // The public manager list contains bound services, not configured ones.
            // Read only whether our own component is present; never retain/log the list.
            Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
                .orEmpty().split(':').asSequence().mapNotNull { ComponentName.unflattenFromString(it) }
                .any { it == serviceComponent() }
        } catch (_: Exception) { null }
        return when {
            configured == false -> ServiceState.OFF
            UsageRuntime.connected -> ServiceState.RUNNING
            configured == true -> ServiceState.STARTING
            else -> ServiceState.UNKNOWN
        }
    }
    private fun updateServiceUi() {
        val state = serviceState()
        val status = statusText(state)
        statusView?.setText(status)
        serviceButton?.visibility = if (state == ServiceState.RUNNING) View.GONE else View.VISIBLE
        serviceButton?.setText(when {
            state == ServiceState.STARTING -> R.string.usage_service_check_settings
            serviceSetupAttempted -> R.string.usage_service_retry
            else -> R.string.usage_enable_service
        })
        // Only one primary action per screen: access first, then the service.
        val servicePrimary = state != ServiceState.RUNNING && UsageAccess.granted(this) && store.read()?.enabled == true
        style(serviceButton, servicePrimary)
        val hint = when {
            state == ServiceState.RUNNING -> null
            serviceNavigationFailed -> getString(R.string.usage_service_settings_failed, getString(R.string.usage_service_label))
            state == ServiceState.STARTING -> if (status == R.string.usage_service_starting) null else getString(R.string.usage_service_starting)
            serviceSetupAttempted -> getString(R.string.usage_service_return_hint, getString(R.string.usage_service_label))
            else -> null
        }
        serviceHint?.text = hint.orEmpty()
        serviceHint?.visibility = if (hint == null) View.GONE else View.VISIBLE
    }
    private fun openServiceSettings() {
        serviceSetupAttempted = true
        serviceNavigationFailed = false
        // Optional navigation only: not a public SDK constant, and some devices reject it.
        // AOSP's details page reads the component as a flattened String, not a Parcelable.
        val details = Intent("android.settings.ACCESSIBILITY_DETAILS_SETTINGS")
            .putExtra(Intent.EXTRA_COMPONENT_NAME, serviceComponent().flattenToString())
        if (!tryOpenSettings(details) && !tryOpenSettings(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))) {
            serviceNavigationFailed = true
            updateServiceUi()
        }
    }
    private fun tryOpenSettings(intent: Intent): Boolean = try { startActivity(intent); true } catch (_: Exception) { false }
    private fun openSettings(intent: Intent) {
        try { startActivity(intent) }
        catch (_: Exception) {
            try { startActivity(Intent(if (intent.action == Settings.ACTION_USAGE_ACCESS_SETTINGS) Settings.ACTION_USAGE_ACCESS_SETTINGS else Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
            catch (_: Exception) { Toast.makeText(this, R.string.usage_settings_failed, Toast.LENGTH_LONG).show() }
        }
    }
    private fun text(value: String, size: Int, bold: Boolean = false) = TextView(this).apply {
        text = value; textSize = size.toFloat(); setTextColor(getColor(if (bold) R.color.ink else R.color.muted))
        if (bold) setTypeface(typeface, Typeface.BOLD)
    }
    private fun button(value: String, primary: Boolean = false, quiet: Boolean = false, click: () -> Unit) =
        Button(this).apply {
            text = value
            isAllCaps = false
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setPadding(dp(20), dp(10), dp(20), dp(10))
            backgroundTintList = ColorStateList.valueOf(if (quiet) android.graphics.Color.TRANSPARENT
                else getColor(if (primary) R.color.accent else R.color.accent_soft))
            stateListAnimator = null
            style(this, primary)
            setOnClickListener { click() }
        }
    private fun style(button: Button?, primary: Boolean) {
        if (button == null) return
        button.setTextColor(getColor(if (primary) R.color.on_accent else R.color.accent))
        button.textSize = if (primary) 16f else 15f
        button.minHeight = dp(if (primary) 52 else 48)
        button.minimumHeight = dp(if (primary) 52 else 48)
    }
    private fun space(top: Int) = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(top) }
    private fun dp(value: Int) = (resources.displayMetrics.density * value).toInt()
}
