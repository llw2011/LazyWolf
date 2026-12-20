package local.lazywolf.client

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.app.AlertDialog
import android.content.ClipboardManager
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.ActivityNotFoundException
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.VpnService
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.text.Editable
import android.text.InputFilter
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.TextureView
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import android.window.OnBackInvokedDispatcher
import local.lazywolf.client.scan.QrCameraScanner
import local.lazywolf.client.vpn.AtomicDesiredConnectionStorage
import local.lazywolf.client.vpn.DeadSessionReconnect
import local.lazywolf.client.vpn.PreviousProcessExit
import local.lazywolf.client.vpn.ProcessExit
import local.lazywolf.client.vpn.ProcessExitHistory
import local.lazywolf.client.vpn.VpnController
import local.lazywolf.client.vpn.VpnState
import local.lazywolf.client.storage.ConnectionSettings
import local.lazywolf.go.lwmobile.Lwmobile

/** The Activity renders state; the application owns the one background claim task. */
class MainActivity : Activity() {
    private lateinit var safeArea: FrameLayout
    private lateinit var scroll: ScrollView
    private lateinit var coordinator: ClaimCoordinator
    private lateinit var vpn: VpnController
    private lateinit var catalog: ServiceCatalogCoordinator
    private lateinit var purposeFeed: PurposeCoordinator
    private lateinit var appFilter: AppFilterEditor
    private var state = ClaimCoordinator.State(ClaimCoordinator.Phase.LOADING)
    private var vpnState = VpnState(VpnState.Phase.STOPPED)
    private var awaitingVpnPermission = false
    private var awaitingNotificationPermission = false
    private var connectAfterPermission = false
    private val access get() = (application as LazyWolfApplication).access
    private var vpnFeedback: Int? = null
    private var page = Page.HOME
    private var input: EditText? = null
    private var feedback: TextView? = null
    private var server: TextView? = null
    private var serverLabel: TextView? = null
    private var claimButton: Button? = null
    private var saveOnlyButton: Button? = null
    private var pendingLink: String? = null
    private var suppressInput = false
    private var observing = false
    private var nativeVersion: String? = null
    private var traffic: TextView? = null
    private var detailsDialog: AlertDialog? = null
    private var detailsView: ConnectionDetailsView? = null
    private var catalogDialog: AlertDialog? = null
    private var catalogNetworkChanged: ((VpnState.Phase?) -> Unit)? = null
    private var purposeDialog: AlertDialog? = null
    private var serviceActionDialog: AlertDialog? = null
    private var homeWindow: HomeWindowDialog? = null
    private var settingsDialog: AlertDialog? = null
    private var settingsView: ConnectionSettingsView? = null
    private var scanDialog: AlertDialog? = null
    private var aboutDialog: AlertDialog? = null
    private var licenseDialog: AlertDialog? = null
    private var scanCamera: QrCameraScanner? = null
    private var cameraPermissionPending = false
    private var openScanOnResume = false
    private var activityResumed = false
    private val observer: (ClaimCoordinator.State) -> Unit = { render(it) }
    private val accessObserver: (DeviceAccessCoordinator.State) -> Unit = { status ->
        if (status.denied) {
            connectAfterPermission = false
            closeSettings()
            closeServiceCatalog()
            purposeDialog?.dismiss()
        }
        if (state.phase == ClaimCoordinator.Phase.SAVED) {
            showSaved()
            if (!status.checking && !status.denied) connectWhenReady()
        }
    }
    private val vpnObserver: (VpnState) -> Unit = {
        val changed = !vpnState.sameStatus(it)
        val networkChanged = vpnState.phase != it.phase
        vpnState = it
        if (networkChanged) catalogNetworkChanged?.invoke(it.phase)
        appFilter.update()
        if (it.phase != VpnState.Phase.STOPPED && it.phase != VpnState.Phase.ERROR) vpnFeedback = null
        if (state.phase == ClaimCoordinator.Phase.SAVED) {
            if (changed) showSaved() else updateTraffic()
        }
        detailsView?.update(it.details)
    }

    private enum class Page { HOME, ADD, BUSY }

    override fun onCreate(savedInstanceState: Bundle?) {
        // A VIEW Intent contains a one-time capability. Remove it before any
        // framework state save or later Activity recreation can retain it.
        pendingLink = takeConnectionIntent(intent)
        super.onCreate(savedInstanceState)
        coordinator = (application as LazyWolfApplication).coordinator
        vpn = (application as LazyWolfApplication).vpn
        catalog = (application as LazyWolfApplication).catalog
        purposeFeed = (application as LazyWolfApplication).purpose
        appFilter = AppFilterEditor(this, vpn) {
            state.phase in setOf(ClaimCoordinator.Phase.EMPTY, ClaimCoordinator.Phase.SAVED) &&
                !state.deletingConnection && !state.updatingSettings && !awaitingVpnPermission && !awaitingNotificationPermission
        }
        awaitingVpnPermission = savedInstanceState?.getBoolean(STATE_VPN_PERMISSION) ?: false
        awaitingNotificationPermission = savedInstanceState?.getBoolean(STATE_NOTIFICATION_PERMISSION) ?: false
        connectAfterPermission = savedInstanceState?.getBoolean(STATE_CONNECT_AFTER_PERMISSION) ?: false
        configureWindow()
        safeArea = FrameLayout(this).apply { setBackgroundColor(color(R.color.page_background)) }
        scroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            clipToPadding = false
        }
        safeArea.addView(scroll, FrameLayout.LayoutParams(-1, -1, Gravity.CENTER_HORIZONTAL))
        safeArea.addOnLayoutChangeListener { view, _, _, _, _, _, _, _, _ ->
            val width = minOf(view.width - view.paddingLeft - view.paddingRight, dp(560))
            if (width > 0 && scroll.layoutParams.width != width) {
                scroll.layoutParams = (scroll.layoutParams as FrameLayout.LayoutParams).apply { this.width = width }
            }
        }
        safeArea.setOnApplyWindowInsetsListener { view, insets ->
            if (Build.VERSION.SDK_INT >= 30) {
                val safe = insets.getInsets(WindowInsets.Type.systemBars() or
                    WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
            } else {
                @Suppress("DEPRECATION")
                view.setPadding(insets.systemWindowInsetLeft, insets.systemWindowInsetTop,
                    insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
            }
            insets
        }
        setContentView(safeArea)
        safeArea.requestApplyInsets()
        nativeVersion = try { Lwmobile.version() } catch (_: LinkageError) { null }
        showBusy(R.string.loading_connection)
    }

    @Suppress("DEPRECATION")
    private fun configureWindow() {
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
        } else {
            window.decorView.systemUiVisibility = window.decorView.systemUiVisibility or
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE or View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
        }
        if (Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT
            ) { goBack() }
            setRecentsScreenshotEnabled(false)
        }
    }

    override fun onStart() {
        super.onStart()
        observing = true
        (application as LazyWolfApplication).onHomeStarted()
        // A session left ACTIVE by a force-stopped process ends here; other exits keep it for the sticky restart.
        vpn.reconcileEndedSession(::previousProcessForceStopped, ::deadSessionReconnectAllowed)
        vpn.observe(vpnObserver)
        coordinator.observe(observer)
        access.observe(accessObserver)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        closeScan()
        val code = takeConnectionIntent(intent)
        // Never replace an in-flight claim or a saved/recoverable connection.
        if (state.phase == ClaimCoordinator.Phase.CLAIMING || state.saved != null || state.canDeleteLocal ||
            state.recovery == ClaimCoordinator.Recovery.CONFIRM_INTERRUPTED) return
        pendingLink = code
        if (observing) render(state)
    }

    private fun takeConnectionIntent(incoming: Intent): String? {
        val view = incoming.action == Intent.ACTION_VIEW
        val raw = if (view) incoming.dataString else null
        incoming.data = null
        incoming.clipData = null
        incoming.replaceExtras(null as Bundle?)
        setIntent(Intent(this, MainActivity::class.java).setAction(Intent.ACTION_MAIN))
        // Bound even malformed external input without preserving its contents.
        return raw?.let { if (it.length <= 512) it else "invalid" }
    }

    private fun render(next: ClaimCoordinator.State) {
        val finishedSettings = state.updatingSettings && !next.updatingSettings
        val justClaimed = observing &&
            state.phase == ClaimCoordinator.Phase.CLAIMING &&
            next.phase == ClaimCoordinator.Phase.SAVED
        if (next.deletingConnection || next.updatingSettings) connectAfterPermission = false
        if (next.saved?.profileJson != state.saved?.profileJson) {
            closeServiceCatalog()
            purposeDialog?.dismiss()
            detailsDialog?.dismiss()
            if (!finishedSettings) closeSettings()
        }
        state = next
        if (next.phase !in setOf(ClaimCoordinator.Phase.EMPTY, ClaimCoordinator.Phase.SAVED)) appFilter.close()
        else appFilter.update()
        if (!canScan()) closeScan()
        updateSettingsDialog()
        if (finishedSettings && next.settingsError == null) {
            closeSettings()
            if (observing) Toast.makeText(this, R.string.settings_saved, Toast.LENGTH_SHORT).show()
        }
        if (next.phase == ClaimCoordinator.Phase.EMPTY || next.phase == ClaimCoordinator.Phase.ERROR) {
            connectAfterPermission = false
        }
        val code = pendingLink
        if (code != null && next.phase != ClaimCoordinator.Phase.LOADING) {
            pendingLink = null
            if (next.phase != ClaimCoordinator.Phase.CLAIMING && next.saved == null && !next.canDeleteLocal &&
                next.recovery != ClaimCoordinator.Recovery.CONFIRM_INTERRUPTED) {
                showAdd()
                suppressInput = true
                input?.setText(code)
                suppressInput = false
                // Local parsing only. The user must explicitly confirm.
                coordinator.preview(code)
                return
            }
        }
        when (next.phase) {
            ClaimCoordinator.Phase.LOADING -> showBusy(R.string.loading_connection)
            ClaimCoordinator.Phase.CLAIMING -> showBusy(if (next.recovery == ClaimCoordinator.Recovery.RETRY_SAVE)
                R.string.saving_connection else R.string.claiming_connection)
            ClaimCoordinator.Phase.SAVED -> {
                showSaved()
                if (justClaimed && next.connectOnClaim) requestConnection()
                connectWhenReady()
            }
            ClaimCoordinator.Phase.READY -> {
                if (page != Page.ADD) showAdd()
                updateAdd()
            }
            ClaimCoordinator.Phase.EMPTY -> {
                if (page == Page.ADD) updateAdd() else showHome()
            }
            ClaimCoordinator.Phase.ERROR -> {
                if (page == Page.ADD && next.recovery == ClaimCoordinator.Recovery.REENTER && !next.canDeleteLocal) {
                    updateAdd()
                } else {
                    showFailure()
                }
            }
        }
    }

    private fun showHome() {
        page = Page.HOME
        clearInput()
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val content = newPage()
        addHeader(content)
        val center = hero(content)
        center.addView(label(getString(R.string.empty_title), 27, true).apply {
            gravity = Gravity.CENTER
            isAccessibilityHeading = true
        }, spaced(-1, -2, 28))
        center.addView(message(R.string.empty_help), spaced(-1, -2, 12))
        if (nativeVersion == null) {
            center.addView(message(R.string.core_unavailable), spaced(-1, -2, 10))
        }
        center.addView(action(R.string.scan_code, true) { requestScan() }.apply {
            id = R.id.scan_code
            isEnabled = nativeVersion != null
            alpha = if (isEnabled) 1f else 0.5f
        }, spaced(-1, -2, 28))
        center.addView(action(R.string.add_connection, false) { openAdd() }.apply {
            id = R.id.add_connection
            isEnabled = nativeVersion != null
            alpha = if (isEnabled) 1f else 0.5f
        }, spaced(-1, -2, 10))
        content.addView(action(R.string.about, false, quiet = true) { showAbout() }.apply { id = R.id.about },
            LinearLayout.LayoutParams(-1, -2))
    }

    private fun openAdd() {
        if (state.phase == ClaimCoordinator.Phase.LOADING || state.phase == ClaimCoordinator.Phase.CLAIMING ||
            state.saved != null || state.canDeleteLocal || state.recovery == ClaimCoordinator.Recovery.CONFIRM_INTERRUPTED) return
        showAdd()
        coordinator.clearPreview()
    }

    private fun showAdd() {
        page = Page.ADD
        clearInput()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val content = newPage()
        content.addView(backButton(), LinearLayout.LayoutParams(dp(48), dp(48)))
        content.addView(label(getString(R.string.enter_code), 28, true).apply {
            isAccessibilityHeading = true
        }, spaced(-1, -2, 24))
        content.addView(label(getString(R.string.enter_code_help), 14).apply {
            setTextColor(color(R.color.muted))
        }, spaced(-1, -2, 10))
        val field = EditText(this).apply {
            id = R.id.claim_input
            hint = getString(R.string.paste_code)
            contentDescription = getString(R.string.paste_code)
            textSize = 16f
            setTextColor(color(R.color.ink))
            setHintTextColor(color(R.color.muted))
            gravity = Gravity.TOP or Gravity.START
            minLines = 3
            maxLines = 5
            // Keep one extra character so an overlong code is rejected, never
            // silently truncated into another valid one-time connection code.
            filters = arrayOf(InputFilter.LengthFilter(513))
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or EditorInfo.IME_FLAG_NO_EXTRACT_UI
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            if (Build.VERSION.SDK_INT >= 30) {
                importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
            }
            setPadding(dp(18), dp(18), dp(18), dp(18))
            background = rounded(R.color.surface, 18, R.color.outline)
        }
        input = field
        content.addView(field, spaced(-1, -2, 28))
        field.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                if (!suppressInput) coordinator.preview(s?.toString().orEmpty().trim())
            }
            override fun afterTextChanged(s: Editable?) = Unit
        })
        feedback = label("", 14).apply {
            id = R.id.claim_feedback
            setTextColor(color(R.color.error))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
        }
        content.addView(feedback, spaced(-1, -2, 10))
        val tools = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        tools.addView(action(R.string.scan_code, false, compact = true) { requestScan() }.apply {
            id = R.id.scan_code
        }, LinearLayout.LayoutParams(0, -2, 1f))
        tools.addView(action(R.string.paste, false, compact = true) {
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = clipboard.primaryClip
            val value = if (clip != null && clip.itemCount > 0) clip.getItemAt(0).text else null
            if (value.isNullOrBlank()) {
                feedback?.setText(R.string.empty_clipboard)
                feedback?.visibility = View.VISIBLE
            } else {
                field.setText(value.take(513))
                field.setSelection(field.length())
            }
        }.apply { id = R.id.paste_code }, LinearLayout.LayoutParams(0, -2, 1f).apply { marginStart = dp(10) })
        content.addView(tools, spaced(-1, -2, 14))
        serverLabel = label(getString(R.string.server_preview_label), 13).apply {
            setTextColor(color(R.color.muted))
            visibility = View.GONE
        }
        content.addView(serverLabel, spaced(-1, -2, 18))
        server = label("", 19, true).apply {
            id = R.id.server_host
            setTextColor(color(R.color.accent))
            setPadding(dp(20), dp(16), dp(20), dp(16))
            background = rounded(R.color.accent_soft, 20)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
        }
        content.addView(server, spaced(-1, -2, 6))
        claimButton = action(R.string.add_and_connect, true) {
            if (state.phase == ClaimCoordinator.Phase.READY) coordinator.claim()
        }.apply { id = R.id.check_code }
        content.addView(claimButton, spaced(-1, -2, 24))
        saveOnlyButton = action(R.string.add_without_connecting, false) {
            if (state.phase == ClaimCoordinator.Phase.READY) {
                connectAfterPermission = false
                awaitingVpnPermission = false
                awaitingNotificationPermission = false
                coordinator.claim(vpn)
            }
        }.apply { id = R.id.add_without_connecting }
        content.addView(saveOnlyButton, spaced(-1, -2, 4))
        updateAdd()
    }

    private fun canScan(): Boolean = (page == Page.ADD || page == Page.HOME) &&
        state.phase in setOf(ClaimCoordinator.Phase.EMPTY, ClaimCoordinator.Phase.READY, ClaimCoordinator.Phase.ERROR) &&
        state.saved == null && !state.canDeleteLocal &&
        (state.phase != ClaimCoordinator.Phase.ERROR || state.recovery == ClaimCoordinator.Recovery.REENTER)

    private fun requestScan() {
        if (!canScan() || !activityResumed || cameraPermissionPending) return
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            showScan()
        } else {
            cameraPermissionPending = true
            requestPermissions(arrayOf(Manifest.permission.CAMERA), CAMERA_PERMISSION_REQUEST)
        }
    }

    private fun showScan() {
        if (!canScan() || !activityResumed || scanDialog != null ||
            checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return
        if (page == Page.ADD) updateAdd()
        input?.let {
            (getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager).hideSoftInputFromWindow(it.windowToken, 0)
            it.clearFocus()
        }
        val preview = object : TextureView(this) {
            override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
                val limit = minOf(dp(340), dp(resources.configuration.screenHeightDp / 2))
                val side = minOf(resolveSize(limit, widthMeasureSpec), resolveSize(limit, heightMeasureSpec))
                setMeasuredDimension(side, side)
            }
        }.apply { id = R.id.scan_preview }
        val message = label("", 14).apply {
            id = R.id.scan_feedback
            setTextColor(color(R.color.error))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), dp(8))
            addView(preview, LinearLayout.LayoutParams(-2, -2).apply { gravity = Gravity.CENTER_HORIZONTAL })
            addView(message, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) })
        }
        val dialog = AlertDialog.Builder(this).setTitle(R.string.scan_code).setView(content)
            .setNegativeButton(R.string.cancel) { owner, _ ->
                // Retire the camera before AlertDialog destroys the preview surface.
                if (scanDialog === owner) closeScan()
            }.create()
        val scanner = QrCameraScanner(this, preview, onResult = { value ->
            if (!activityResumed || !canScan() || scanDialog !== dialog ||
                checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                closeScan()
                true
            } else if (!QrClaimPolicy.accepts(value, true) { Lwmobile.resolveClaimInput(it, "") }) {
                message.setText(R.string.scan_invalid)
                message.visibility = View.VISIBLE
                false
            } else if (!activityResumed || !canScan() || scanDialog !== dialog ||
                checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                closeScan()
                true
            } else {
                closeScan()
                // Home has no input; open the paste page so the preview can parse.
                if (page == Page.HOME) showAdd()
                input?.setText(value)
                input?.setSelection(input?.length() ?: 0)
                true
            }
        }, onFailure = {
            if (scanDialog === dialog && dialog.isShowing) {
                closeScan()
                showCameraUnavailable()
            }
        })
        scanDialog = dialog
        scanCamera = scanner
        dialog.setOnCancelListener { if (scanDialog === dialog) closeScan() }
        dialog.setOnDismissListener {
            if (scanDialog === dialog) {
                scanDialog = null
                scanCamera = null
                scanner.stop()
            }
        }
        try {
            // A dialog has its own window; protect the camera frame before it is shown.
            val secureWindow = dialog.window ?: throw IllegalStateException("Scanner window unavailable")
            secureWindow.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            dialog.show()
            scanner.start()
        } catch (_: Exception) {
            closeScan()
            showCameraUnavailable()
        }
    }

    private fun showCameraUnavailable() {
        if (page == Page.ADD) {
            feedback?.setText(R.string.scan_unavailable)
            feedback?.visibility = View.VISIBLE
        } else if (activityResumed) {
            Toast.makeText(this, R.string.scan_unavailable, Toast.LENGTH_SHORT).show()
        }
    }

    private fun closeScan() {
        val camera = scanCamera
        val dialog = scanDialog
        scanCamera = null
        scanDialog = null
        camera?.stop()
        dialog?.dismiss()
    }

    private fun updateAdd() {
        val ready = state.phase == ClaimCoordinator.Phase.READY
        server?.text = if (ready) state.host.orEmpty() else ""
        server?.visibility = if (ready) View.VISIBLE else View.GONE
        serverLabel?.visibility = if (ready) View.VISIBLE else View.GONE
        claimButton?.isEnabled = ready
        claimButton?.alpha = if (ready) 1f else 0.45f
        saveOnlyButton?.visibility = if (ready) View.VISIBLE else View.GONE
        saveOnlyButton?.isEnabled = ready
        val error = state.errorCode
        feedback?.visibility = if (state.phase == ClaimCoordinator.Phase.ERROR && error != null) View.VISIBLE else View.GONE
        if (error != null) feedback?.setText(errorMessage(error))
    }

    private fun showBusy(text: Int) {
        page = Page.BUSY
        clearInput()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val content = newPage()
        addHeader(content)
        val center = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
        }
        center.addView(ProgressBar(this), LinearLayout.LayoutParams(dp(40), dp(40)))
        center.addView(label(getString(text), 21, true).apply {
            id = R.id.connection_status
            gravity = Gravity.CENTER
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }, spaced(-1, -2, 24))
        content.addView(center, LinearLayout.LayoutParams(-1, 0, 1f))
    }

    private fun showSaved() {
        page = Page.HOME
        clearInput()
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val saved = state.saved ?: return showFailure()
        val content = newPage()
        addHeader(content)
        val center = hero(content)
        center.addView(label(getString(vpnStatusText()), 27, true).apply {
            id = R.id.connection_status
            gravity = Gravity.CENTER
            isAccessibilityHeading = true
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }, spaced(-1, -2, 28))
        center.addView(label(saved.deviceName.ifBlank { getString(R.string.home_connection) }, 19, true).apply {
            id = R.id.device_name
            gravity = Gravity.CENTER
        }, spaced(-1, -2, 18))
        traffic = null
        if (awaitingVpnPermission) {
            center.addView(message(R.string.vpn_permission_hint).apply {
                id = R.id.vpn_feedback
                accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            }, spaced(-1, -2, 16))
        }
        val auth = access.state
        val retryCleanup = vpnState.phase == VpnState.Phase.ERROR && vpnState.errorCode == "vpn_cleanup"
        val detail = when {
            state.deleteBlocked -> deleteBlockedMessage()
            retryCleanup -> R.string.vpn_cleanup_failed
            auth.denied && auth.unavailable -> R.string.access_still_locked
            auth.denied -> R.string.access_denied_hint
            vpnFeedback != null -> vpnFeedback
            auth.unavailable -> R.string.access_unavailable
            vpnState.phase == VpnState.Phase.ERROR -> vpnErrorMessage(vpnState.errorCode)
            vpnState.routesLimited -> R.string.vpn_routes_limited
            else -> null
        }
        if (detail != null && !awaitingVpnPermission) {
            center.addView(message(detail).apply {
                id = R.id.vpn_feedback
                accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            }, spaced(-1, -2, 16))
        }
        val canConnect = !retryCleanup && !auth.denied &&
            (vpnState.phase == VpnState.Phase.STOPPED || vpnState.phase == VpnState.Phase.ERROR)
        val stopping = vpnState.phase == VpnState.Phase.STOPPING
        val systemVpn = !canConnect && !retryCleanup && !auth.denied && vpn.systemAlwaysOnConfirmed()
        val catalogReady = saved.catalogVersion == 1 && !auth.denied
        val catalogPrimary = !retryCleanup && !canConnect && !systemVpn && catalogReady &&
            vpnState.phase == VpnState.Phase.CONNECTED
        val actionText = when {
            retryCleanup -> R.string.retry
            auth.checking && (auth.denied || canConnect) -> R.string.access_checking
            auth.denied -> R.string.access_recheck
            canConnect && auth.unavailable -> R.string.access_try_connect
            canConnect -> R.string.connect
            systemVpn -> R.string.system_vpn_settings
            catalogPrimary -> R.string.catalog_title
            else -> R.string.disconnect
        }
        if (catalogPrimary) {
            center.addView(message(R.string.saved_catalog_hint), spaced(-1, -2, 14))
        }
        center.addView(action(actionText, true) {
            if (retryCleanup) vpn.disconnect()
            else if (auth.denied) access.check()
            else if (canConnect) {
                // This screen can stay open while disconnected for hours.
                // Check again before asking Android for VPN consent.
                if (catalogReady && !auth.unavailable) {
                    access.check { if (observing && state.saved == saved) requestConnection() }
                } else requestConnection()
            } else if (systemVpn) openSystemVpnSettings()
            else if (catalogPrimary) showServiceCatalog()
            else disconnectFromApp()
        }.apply {
            id = when {
                auth.denied && !retryCleanup -> R.id.access_recheck
                canConnect -> R.id.connect
                catalogPrimary -> R.id.open_catalog
                else -> R.id.disconnect
            }
            isEnabled = !awaitingVpnPermission && !awaitingNotificationPermission && !state.deletingConnection &&
                !(auth.checking && (canConnect || auth.denied && !retryCleanup)) &&
                !stopping && !state.updatingSettings && (retryCleanup || nativeVersion != null)
            alpha = if (isEnabled) 1f else 0.45f
        }, spaced(-1, -2, 28))
        if (catalogPrimary) {
            // Keep disconnecting one tap away even when the primary action opens the app list.
            center.addView(action(R.string.disconnect, false) { disconnectFromApp() }.apply {
                id = R.id.disconnect
                isEnabled = !awaitingVpnPermission && !awaitingNotificationPermission && !state.deletingConnection &&
                    !stopping && !state.updatingSettings
                alpha = if (isEnabled) 1f else 0.45f
            }, spaced(-1, -2, 8))
        }
        if (state.deleteBlocked && vpn.systemAlwaysOnConfirmed()) {
            // Retrying cannot succeed until the user turns always-on off.
            if (!systemVpn) center.addView(action(R.string.system_vpn_settings, false) { openSystemVpnSettings() }.apply {
                isEnabled = !state.deletingConnection && !state.updatingSettings
                alpha = if (isEnabled) 1f else 0.45f
            }, spaced(-1, -2, 8))
        } else if (state.deleteBlocked) {
            // A refused deletion stays retryable, but never takes over the
            // connection action: the connection itself is still usable.
            center.addView(action(R.string.retry_delete, false) { coordinator.deleteSavedAfterDisconnect(vpn) }.apply {
                id = R.id.retry_delete
                isEnabled = !awaitingVpnPermission && !awaitingNotificationPermission && !state.deletingConnection &&
                    !stopping && !state.updatingSettings
                alpha = if (isEnabled) 1f else 0.45f
            }, spaced(-1, -2, 8))
        }
        if (auth.denied && !state.deleteBlocked && !retryCleanup) {
            center.addView(action(R.string.delete_connection, false) { confirmDelete() }.apply {
                isEnabled = !stopping && !state.deletingConnection && !state.updatingSettings
            }, spaced(-1, -2, 8))
        } else if (auth.unavailable && !auth.denied && !retryCleanup) {
            center.addView(action(R.string.access_recheck, false) { access.check() }.apply {
                id = R.id.access_recheck
                isEnabled = !stopping && !state.deletingConnection && !state.updatingSettings
            }, spaced(-1, -2, 8))
        }
        if (catalogReady && !catalogPrimary) {
            center.addView(action(R.string.catalog_title, false) { showServiceCatalog() }.apply {
                id = R.id.open_catalog
                isEnabled = !awaitingVpnPermission && !awaitingNotificationPermission && !state.deletingConnection && !stopping && !state.updatingSettings
            }, spaced(-1, -2, 8))
        }
        content.addView(action(R.string.manage_connection, false) { showManage() }.apply {
            id = R.id.manage_connection
            isEnabled = !awaitingVpnPermission && !awaitingNotificationPermission && !state.deletingConnection && !stopping && !state.updatingSettings
        }, LinearLayout.LayoutParams(-1, -2))
    }

    /** Deletion is refused while system always-on owns the connection; say so and where to change it. */
    private fun deleteBlockedMessage(): Int =
        if (vpn.systemAlwaysOnConfirmed()) R.string.delete_blocked_always_on else R.string.delete_blocked

    private fun vpnStatusText(): Int = when {
        vpnState.phase == VpnState.Phase.ERROR && vpnState.errorCode == "vpn_cleanup" -> R.string.vpn_cleanup_title
        access.state.denied -> R.string.access_denied
        awaitingVpnPermission || awaitingNotificationPermission -> R.string.vpn_authorizing
        // The system or another VPN app took the VPN away: a disconnect, not a failure.
        vpnState.phase == VpnState.Phase.ERROR && vpnState.errorCode == "vpn_revoked" -> R.string.vpn_disconnected
        // The app was stopped while connected (e.g. force-stopped): also a disconnect.
        vpnState.phase == VpnState.Phase.ERROR && vpnState.errorCode == "vpn_ended" -> R.string.vpn_disconnected
        vpnState.phase == VpnState.Phase.ERROR && vpnState.errorCode == "vpn_interrupted" -> R.string.vpn_disconnected
        else -> when (vpnState.phase) {
            VpnState.Phase.STOPPED -> R.string.vpn_disconnected
            VpnState.Phase.STARTING, VpnState.Phase.CONNECTING -> R.string.vpn_connecting
            VpnState.Phase.WAITING_NETWORK -> R.string.vpn_waiting_network
            VpnState.Phase.CONNECTED -> R.string.vpn_connected
            VpnState.Phase.STOPPING -> R.string.vpn_disconnecting
            VpnState.Phase.ERROR -> R.string.vpn_failed
        }
    }

    /**
     * Asked only when the app finds a killed process's session: reconnect by
     * itself only as the always-on VPN in lockdown with consent already granted
     * (DeadSessionReconnect). Read once per app start, no observer or polling;
     * an unreadable setting or a missing consent leaves "not connected".
     * API 30+ only, like the reconcile itself (PreviousProcessExit.MIN_SDK).
     */
    private fun deadSessionReconnectAllowed(): Boolean {
        if (Build.VERSION.SDK_INT < PreviousProcessExit.MIN_SDK) return false
        if (awaitingVpnPermission || awaitingNotificationPermission) return false
        val lockdown = try {
            Settings.Secure.getInt(contentResolver, DeadSessionReconnect.LOCKDOWN_SETTING, 0)
        } catch (_: Exception) { null }
        return DeadSessionReconnect.allowed(Build.VERSION.SDK_INT, lockdown) { VpnService.prepare(this) == null }
    }

    /**
     * Asked only when the app finds a killed process's ACTIVE session: true
     * only if the exit history (API 30+) shows the previous main process was
     * force-stopped after that session was written (PreviousProcessExit).
     * API 28/29 and every other or unknown exit leave the journal untouched.
     */
    private fun previousProcessForceStopped(): Boolean {
        if (Build.VERSION.SDK_INT < PreviousProcessExit.MIN_SDK) return false
        val processStart = System.currentTimeMillis() -
            (SystemClock.elapsedRealtime() - Process.getStartElapsedRealtime())
        return PreviousProcessExit.endedByUser(
            Build.VERSION.SDK_INT, ProcessExitHistory { processExits() }, applicationInfo.processName ?: packageName,
            Process.myPid(), processStart, AtomicDesiredConnectionStorage.lastWriteMillis(this)
        )
    }

    private fun processExits(): List<ProcessExit> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return emptyList()
        val manager = getSystemService(ActivityManager::class.java) ?: return emptyList()
        return manager.getHistoricalProcessExitReasons(packageName, 0, PreviousProcessExit.MAX_RECORDS).map {
            ProcessExit(it.processName, it.pid, it.timestamp, it.reason == ApplicationExitInfo.REASON_USER_REQUESTED)
        }
    }

    @Suppress("DEPRECATION")
    private fun requestConnection() {
        if (access.state.denied || access.state.checking ||
            state.phase != ClaimCoordinator.Phase.SAVED || awaitingVpnPermission || awaitingNotificationPermission ||
            state.deletingConnection || state.updatingSettings ||
            (vpnState.phase != VpnState.Phase.STOPPED && vpnState.phase != VpnState.Phase.ERROR)) return
        vpnFeedback = null
        // Connecting answers an earlier refused deletion; its notice must not hide connection feedback.
        coordinator.clearDeleteBlocked()
        try {
            val permission = VpnService.prepare(this)
            if (permission == null) {
                connectAfterPermission = true
                connectWhenReady()
            } else {
                awaitingVpnPermission = true
                showSaved()
                startActivityForResult(permission, VPN_PERMISSION_REQUEST)
            }
        } catch (_: Exception) {
            awaitingVpnPermission = false
            connectAfterPermission = false
            vpnFeedback = R.string.vpn_permission_unavailable
            showSaved()
        }
    }

    private fun connectWhenReady() {
        if (access.state.denied) { connectAfterPermission = false; return }
        if (access.state.checking) return
        if (!connectAfterPermission || state.phase != ClaimCoordinator.Phase.SAVED || state.deletingConnection || state.updatingSettings ||
            awaitingVpnPermission || awaitingNotificationPermission) return
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            val preferences = getSharedPreferences(PERMISSION_PREFERENCES, Context.MODE_PRIVATE)
            if (!preferences.getBoolean(NOTIFICATION_ASKED, false)) {
                // This follows an explicit connect action and granted VPN consent.
                // Record the one-time prompt before launching it, including denial.
                preferences.edit().putBoolean(NOTIFICATION_ASKED, true).apply()
                awaitingNotificationPermission = true
                showSaved()
                try {
                    requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATION_PERMISSION_REQUEST)
                    return
                } catch (_: Exception) {
                    // Notification visibility is optional; a denied or unavailable
                    // prompt must not prevent the already requested connection.
                    awaitingNotificationPermission = false
                }
            }
        }
        connectAfterPermission = false
        vpn.connect()
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != VPN_PERMISSION_REQUEST || !awaitingVpnPermission) return
        awaitingVpnPermission = false
        connectAfterPermission = resultCode == RESULT_OK && !access.state.denied
        vpnFeedback = if (connectAfterPermission) null else R.string.vpn_permission_denied
        if (state.phase == ClaimCoordinator.Phase.SAVED) {
            showSaved()
            connectWhenReady()
        }
    }

    @Suppress("DEPRECATION")
    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == CAMERA_PERMISSION_REQUEST) {
            val requested = cameraPermissionPending
            cameraPermissionPending = false
            if (requested && grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED && canScan()) {
                if (activityResumed) showScan() else openScanOnResume = true
            } else if (requested && canScan()) {
                feedback?.setText(R.string.scan_permission_denied)
                feedback?.visibility = View.VISIBLE
            }
            return
        }
        if (requestCode != NOTIFICATION_PERMISSION_REQUEST || !awaitingNotificationPermission) return
        awaitingNotificationPermission = false
        // Grant, denial and dismissal all resume only the user's pending action.
        // The Boolean survives Activity recreation without retaining credentials.
        if (state.phase == ClaimCoordinator.Phase.SAVED) {
            showSaved()
            connectWhenReady()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        // Only an explicit system-permission interaction is restored, never a
        // connection code, profile, key, or claim request.
        outState.putBoolean(STATE_VPN_PERMISSION, awaitingVpnPermission)
        outState.putBoolean(STATE_NOTIFICATION_PERMISSION, awaitingNotificationPermission)
        outState.putBoolean(STATE_CONNECT_AFTER_PERMISSION, connectAfterPermission)
        super.onSaveInstanceState(outState)
    }

    private fun vpnErrorMessage(code: String?): Int = when (code) {
        "vpn_permission" -> R.string.vpn_permission_denied
        "vpn_revoked" -> R.string.vpn_revoked
        "device_unauthorized" -> R.string.access_denied_hint
        "vpn_ended" -> R.string.vpn_ended
        "vpn_interrupted" -> R.string.vpn_interrupted
        "vpn_foreground" -> R.string.vpn_service_unavailable
        "route", "profile", "loop", "priv", "psk", "psk_mismatch" -> R.string.vpn_profile_unavailable
        "storage_corrupt", "storage_invalid_profile", "storage_invalid_key" -> R.string.error_storage_corrupt
        "storage_key_unavailable" -> R.string.error_key_unavailable
        "storage_io" -> R.string.error_storage
        "vpn_cleanup" -> R.string.vpn_cleanup_failed
        "vpn_core" -> R.string.core_unavailable
        "vpn_filter" -> R.string.vpn_filter_failed
        else -> R.string.vpn_error
    }

    private fun showFailure() {
        page = Page.HOME
        clearInput()
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val content = newPage()
        addHeader(content)
        val center = hero(content)
        center.addView(label(getString(R.string.needs_attention), 25, true).apply {
            gravity = Gravity.CENTER
            isAccessibilityHeading = true
        }, spaced(-1, -2, 28))
        center.addView(message(if (state.deleteBlocked) deleteBlockedMessage() else errorMessage(state.errorCode)), spaced(-1, -2, 16))
        val actionTitle = when (state.recovery) {
            ClaimCoordinator.Recovery.RETRY_SAVE -> R.string.retry_save
            ClaimCoordinator.Recovery.RETRY_LOAD -> R.string.retry
            ClaimCoordinator.Recovery.CONFIRM_INTERRUPTED -> R.string.claim_checked
            else -> R.string.enter_again
        }
        if (state.recovery != ClaimCoordinator.Recovery.NONE) {
            center.addView(action(actionTitle, true) {
                if (state.recovery == ClaimCoordinator.Recovery.REENTER) openAdd() else coordinator.retry()
            }.apply { id = R.id.retry }, spaced(-1, -2, 28))
        }
        if (state.canDeleteLocal) {
            content.addView(action(R.string.manage_connection, false) { showManage() }.apply {
                id = R.id.manage_connection
                isEnabled = !state.deletingConnection
                alpha = if (isEnabled) 1f else 0.45f
            }, LinearLayout.LayoutParams(-1, -2))
        } else {
            content.addView(action(R.string.about, false, quiet = true) { showAbout() }.apply { id = R.id.about },
                LinearLayout.LayoutParams(-1, -2))
        }
    }

    private fun showManage() {
        if (state.updatingSettings || state.deletingConnection) return
        val actions = mutableListOf<Pair<Int, () -> Unit>>()
        if (state.saved != null) {
            actions += R.string.app_filter to { appFilter.show() }
            actions += R.string.usage_title to {
                startActivity(Intent(this, local.lazywolf.client.usage.UsageActivity::class.java))
            }
            if (!access.state.denied) actions += R.string.connection_purpose to { showConnectionPurpose() }
            actions += R.string.connection_details to { showConnectionDetails() }
            if (!access.state.denied) actions += R.string.advanced_settings to { showSettings() }
            actions += R.string.system_vpn_settings to { openSystemVpnSettings() }
            val connected = vpnState.phase == VpnState.Phase.CONNECTED ||
                vpnState.phase == VpnState.Phase.STARTING ||
                vpnState.phase == VpnState.Phase.CONNECTING ||
                vpnState.phase == VpnState.Phase.WAITING_NETWORK
            if (connected && !vpn.systemAlwaysOnConfirmed()) {
                actions += R.string.disconnect to { disconnectFromApp() }
            }
        }
        actions += R.string.delete_connection to { confirmDelete() }
        actions += R.string.about to { showAbout() }
        AlertDialog.Builder(this)
            .setTitle(R.string.manage_connection)
            .setItems(actions.map { getString(it.first) }.toTypedArray()) { _, which -> actions[which].second() }
            .setNegativeButton(R.string.close, null)
            .show()
    }

    private fun filterAction() = action(R.string.app_filter, false) { appFilter.show() }.apply {
        id = R.id.open_app_filter
    }

    private fun usageAction() = action(R.string.usage_title, false) {
        startActivity(Intent(this, local.lazywolf.client.usage.UsageActivity::class.java))
    }

    /**
     * Android 9 has no VpnService.isAlwaysOn(), so the app cannot hide the
     * button for a system always-on session. Warn before an in-app disconnect
     * that lockdown may then block all traffic. Android 10+ is unchanged.
     */
    private fun disconnectFromApp() {
        if (Build.VERSION.SDK_INT >= 29) { vpn.disconnect(); return }
        AlertDialog.Builder(this)
            .setMessage(R.string.disconnect_lockdown_warning)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.disconnect) { _, _ ->
                // The session may have ended while the dialog was open.
                if (vpnState.phase != VpnState.Phase.STOPPED && vpnState.phase != VpnState.Phase.STOPPING) vpn.disconnect()
            }
            .show()
    }

    private fun openSystemVpnSettings() {
        try {
            startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        } catch (_: Exception) {
            Toast.makeText(this, R.string.system_vpn_settings_unavailable, Toast.LENGTH_SHORT).show()
        }
    }

    private fun showSettings() {
        if (access.state.denied) return
        val saved = state.saved ?: return
        if (state.updatingSettings || state.deletingConnection || awaitingVpnPermission || awaitingNotificationPermission) return
        if (vpnState.phase !in setOf(VpnState.Phase.STOPPED, VpnState.Phase.ERROR)) {
            Toast.makeText(this, R.string.settings_disconnect_first, Toast.LENGTH_SHORT).show()
            return
        }
        closeSettings()
        coordinator.clearSettingsError()
        val content = ConnectionSettingsView(this, ConnectionSettings.fromProfile(saved))
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.advanced_settings)
            .setView(ScrollView(this).apply { addView(content) })
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.save_settings, null)
            .create()
        settingsView = content
        settingsDialog = dialog
        dialog.setOnDismissListener {
            content.clear()
            if (settingsDialog === dialog) { settingsDialog = null; settingsView = null }
        }
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                try { coordinator.updateSettings(saved, content.value(), vpn) }
                catch (_: Exception) { content.update(false, R.string.settings_invalid) }
            }
            updateSettingsDialog()
        }
        dialog.show()
    }

    private fun updateSettingsDialog() {
        val dialog = settingsDialog ?: return
        val error = when (state.settingsError) {
            null -> null
            "vpn_active" -> R.string.settings_disconnect_first
            "storage_invalid_settings" -> R.string.settings_invalid
            "storage_changed" -> R.string.settings_changed
            "storage_key_unavailable" -> R.string.error_key_unavailable
            "storage_corrupt", "storage_invalid_profile" -> R.string.error_storage_corrupt
            else -> R.string.settings_save_failed
        }
        settingsView?.update(state.updatingSettings, error)
        dialog.getButton(AlertDialog.BUTTON_POSITIVE)?.apply {
            isEnabled = !state.updatingSettings
            setText(if (state.updatingSettings) R.string.saving_connection else R.string.save_settings)
        }
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE)?.isEnabled = !state.updatingSettings
        dialog.setCanceledOnTouchOutside(!state.updatingSettings)
    }

    private fun closeSettings() {
        val dialog = settingsDialog ?: return
        settingsDialog = null
        settingsView?.clear()
        settingsView = null
        dialog.dismiss()
    }

    private fun updateTraffic() {
        val details = vpnState.details
        traffic?.visibility = if (details == null) View.GONE else View.VISIBLE
        if (details != null) traffic?.text = getString(R.string.traffic_summary,
            ConnectionFormat.bytes(details.rxBytes, resources.configuration.locales[0]),
            ConnectionFormat.bytes(details.txBytes, resources.configuration.locales[0]))
    }

    private fun showConnectionDetails() {
        val saved = state.saved ?: return
        detailsDialog?.dismiss()
        val content = ConnectionDetailsView(this,
            saved.deviceName.ifBlank { getString(R.string.home_connection) }, saved.endpoint, saved.address)
        content.update(vpnState.details)
        detailsView = content
        detailsDialog = AlertDialog.Builder(this)
            .setTitle(R.string.connection_details)
            .setView(ScrollView(this).apply { addView(content) })
            .setPositiveButton(R.string.close, null)
            .create().also { dialog ->
                dialog.setOnDismissListener { detailsDialog = null; detailsView = null }
                dialog.show()
            }
    }

    private fun showConnectionPurpose() {
        val saved = state.saved ?: return
        if (access.state.denied || !activityResumed || state.updatingSettings || state.deletingConnection) return
        purposeDialog?.dismiss()
        val content = ConnectionPurposeView(this)
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.connection_purpose)
            .setView(ScrollView(this).apply { addView(content) })
            .setPositiveButton(R.string.close, null)
            .create()
        purposeDialog = dialog
        var retire: () -> Unit = {}
        var shown = false
        fun current() = observing && purposeDialog === dialog && dialog.isShowing &&
            saved.profileJson == state.saved?.profileJson && !state.deletingConnection && !state.updatingSettings
        // The live purpose stream pushes every decision. An already loaded
        // snapshot is shown at once; only an absent one falls back to a read.
        val purposeObserver: (PurposeCoordinator.State) -> Unit = { snapshot ->
            if (current()) {
                val value = snapshot.purpose
                if (value != null) {
                    shown = true
                    content.update(value)
                } else if (snapshot.errorCode != null) {
                    shown = true
                    content.error(snapshot.errorCode)
                }
            }
        }
        content.onAction = { target, cancelID ->
            if (activityResumed && current()) {
                retire()
                content.loading()
                retire = catalog.requestPurpose(saved, target, cancelID) { value, error ->
                    if (current()) {
                        if (value != null) {
                            shown = true
                            content.update(value)
                        } else {
                            content.error(error)
                        }
                    }
                }
            }
        }
        dialog.setOnDismissListener {
            retire()
            purposeFeed.removeObserver(purposeObserver)
            if (purposeDialog === dialog) purposeDialog = null
        }
        dialog.show()
        purposeFeed.observe(purposeObserver)
        if (!shown) content.onAction("", "")
    }

    private fun showServiceCatalog() {
        val saved = state.saved ?: return
        if (access.state.denied || saved.catalogVersion != 1 || state.deletingConnection) return
        closeServiceCatalog()
        var displayed = ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.IDLE)
        var owner: AlertDialog? = null
        val content = ServiceCatalogView(this)
        // A short-lived hint belongs only to this foreground catalog. It is
        // never a saved window, a replayable gesture or permission to connect.
        var interrupted: Pair<String, ServiceCatalogCoordinator.Service>? = null
        // Only switch after the previous window has released its native handle.
        var afterPreview: (() -> Unit)? = null
        fun showRows() {
            val preview = homeWindow?.preview
            val available = vpnState.phase == VpnState.Phase.CONNECTED && (homeWindow == null || preview != null)
            val waiting = when (vpnState.phase) {
                VpnState.Phase.WAITING_NETWORK -> R.string.vpn_waiting_network
                VpnState.Phase.CONNECTING -> R.string.vpn_connecting
                else -> null
            }
            content.update(displayed, available, interrupted?.second, waiting, preview)
        }
        fun recheck() {
            if (interrupted != null && vpnState.phase == VpnState.Phase.CONNECTED) {
                catalog.recheckWindow()
            }
            showRows()
        }
        catalogNetworkChanged = { phase ->
            if (phase != VpnState.Phase.CONNECTED) afterPreview = null
            when (phase) {
                VpnState.Phase.CONNECTED -> recheck()
                // An already authorized window uses its own pinned channel.
                // A tunnel rekey alone cannot invalidate that live grant.
                // Keep new opens disabled until the hub confirms the path.
                VpnState.Phase.CONNECTING -> {
                    homeWindow?.takeIf { it.preview != null }?.dismiss()
                    showRows()
                }
                VpnState.Phase.WAITING_NETWORK -> {
                    homeWindow?.finishWith("disconnected")
                    showRows()
                }
                else -> {
                    interrupted = null
                    homeWindow?.dismiss()
                    homeWindow = null
                    showRows()
                }
            }
        }
        fun current(service: ServiceCatalogCoordinator.Service): Boolean =
            observing && activityResumed && catalogDialog === owner && owner?.isShowing == true &&
                state.saved?.profileJson == saved.profileJson && !state.updatingSettings &&
                !state.deletingConnection && displayed.phase == ServiceCatalogCoordinator.Phase.READY &&
                service in displayed.services
        fun copy(service: ServiceCatalogCoordinator.Service) {
            if (service.browser || !current(service)) return
            (getSystemService(CLIPBOARD_SERVICE) as ClipboardManager)
                .setPrimaryClip(ClipData.newPlainText(getString(R.string.catalog_address), service.destination))
            val hint = when {
                service.protocol == "tcp" && service.port == 3389 -> R.string.catalog_paste_rdp
                service.protocol == "tcp" && service.port == 22 -> R.string.catalog_paste_ssh
                Build.VERSION.SDK_INT < 33 -> R.string.catalog_copied
                else -> return
            }
            Toast.makeText(this, hint, Toast.LENGTH_SHORT).show()
        }
        fun connected(): Boolean {
            if (vpnState.phase == VpnState.Phase.CONNECTED) return true
            Toast.makeText(this, R.string.catalog_connect_first, Toast.LENGTH_LONG).show()
            closeServiceCatalog()
            return false
        }
        fun open(service: ServiceCatalogCoordinator.Service, secure: Boolean, choose: Boolean = false) {
            if (service.browser || !current(service) || !connected()) return
            val url = ServiceLaunchPolicy.webUrl(service.address, service.port, service.protocol, secure) ?: run {
                Toast.makeText(this, R.string.catalog_open_failed, Toast.LENGTH_LONG).show()
                return
            }
            try {
                val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE)
                startActivity(if (choose) Intent.createChooser(intent, getString(R.string.catalog_open_with)) else intent)
            } catch (_: ActivityNotFoundException) {
                Toast.makeText(this, R.string.catalog_no_browser, Toast.LENGTH_LONG).show()
            } catch (_: SecurityException) {
                Toast.makeText(this, R.string.catalog_open_failed, Toast.LENGTH_LONG).show()
            }
        }
        fun openWindow(service: ServiceCatalogCoordinator.Service, preview: Boolean = false) {
            if (!current(service) || !connected() || displayed.errorCode != null || preview && !service.dashboard) return
            homeWindow?.let { viewer ->
                if (viewer.preview == null) return
                if (viewer.service == service && !preview) {
                    viewer.expandPreview()
                } else {
                    if (viewer.service != service) afterPreview = { openWindow(service, preview) }
                    viewer.dismiss()
                }
                showRows()
                return
            }
            if (preview) {
                val secure = owner?.window ?: return
                secure.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            val open = catalog.windowOpener(saved, service) ?: run {
                Toast.makeText(this, R.string.catalog_offline, Toast.LENGTH_SHORT).show()
                catalog.refresh()
                return
            }
            val dialog = HomeWindowDialog(this, service, open)
            val purpose = displayed.purpose
            val reopening = interrupted == (purpose to service)
            interrupted = null
            homeWindow = dialog
            dialog.onReleased = released@{ reason ->
                if (homeWindow !== dialog) return@released
                homeWindow = null
                val next = afterPreview
                afterPreview = null
                if (BrowserRecovery.offerReopen(reopening, reason) && current(service) && displayed.purpose == purpose) {
                    interrupted = purpose to service
                    recheck()
                } else showRows()
                if (reason == null && displayed.purpose == purpose) next?.invoke()
            }
            if (preview) dialog.startPreview(safeArea) else dialog.show()
            showRows()
        }
        content.apply {
            onRetry = { catalog.retry() }
            onRefresh = { catalog.refresh() }
            onCopy = ::copy
            onPreview = { openWindow(it, preview = true) }
            onOpenWith = { service ->
                when (ServiceLaunchPolicy.action(service.protocol, service.port)) {
                    ServiceLaunchPolicy.Action.HTTP -> open(service, false, choose = true)
                    ServiceLaunchPolicy.Action.HTTPS -> open(service, true, choose = true)
                    else -> Unit
                }
            }
            onOpen = openService@{ service ->
                if (!current(service)) return@openService
                if (service.browser) return@openService openWindow(service)
                when (ServiceLaunchPolicy.action(service.protocol, service.port)) {
                    ServiceLaunchPolicy.Action.HTTP -> open(service, false)
                    ServiceLaunchPolicy.Action.HTTPS -> open(service, true)
                    ServiceLaunchPolicy.Action.COPY -> copy(service)
                    ServiceLaunchPolicy.Action.CHOOSE_WEB -> {
                        if (connected()) {
                            serviceActionDialog?.dismiss()
                            serviceActionDialog = AlertDialog.Builder(this@MainActivity)
                                .setTitle(R.string.catalog_open_with)
                                .setItems(arrayOf(getString(R.string.catalog_web), getString(R.string.catalog_secure_web),
                                    getString(R.string.catalog_copy_address))) { _, which ->
                                    when (which) { 0 -> open(service, false); 1 -> open(service, true); 2 -> copy(service) }
                                }
                                .setNegativeButton(R.string.cancel, null)
                                .create().also { choice ->
                                    choice.setOnDismissListener { if (serviceActionDialog === choice) serviceActionDialog = null }
                                    choice.show()
                                }
                        }
                    }
                }
            }
        }
        val catalogObserver: (ServiceCatalogCoordinator.State) -> Unit = snapshot@{
            if (catalogDialog !== owner) return@snapshot
            // A decision elsewhere may advance the cursor without changing this list.
            if (displayed.copy(revision = it.revision) == it) return@snapshot
            homeWindow?.let { viewer ->
                when {
                    it.errorCode == "catalog_auth" -> viewer.finishWith("denied")
                    it.errorCode == "catalog_throttled" -> viewer.finishWith("throttled")
                    it.errorCode == "pin_mismatch" -> viewer.finishWith("pin_mismatch")
                    it.errorCode != null || it.phase != ServiceCatalogCoordinator.Phase.READY ->
                        viewer.finishWith("disconnected")
                    it.purpose != displayed.purpose || viewer.service !in it.services ->
                        viewer.finishWith("denied")
                }
            }
            if (it.phase != ServiceCatalogCoordinator.Phase.READY || it.services != displayed.services ||
                it.purpose != displayed.purpose || it.errorCode != null) {
                afterPreview = null
                serviceActionDialog?.dismiss()
            }
            val retry = interrupted
            val networkError = it.phase == ServiceCatalogCoordinator.Phase.ERROR &&
                it.errorCode == "catalog_unavailable"
            if (retry != null && ((it.phase == ServiceCatalogCoordinator.Phase.ERROR && !networkError) ||
                    it.phase == ServiceCatalogCoordinator.Phase.IDLE ||
                    (it.phase == ServiceCatalogCoordinator.Phase.READY &&
                        (it.purpose != retry.first || retry.second !in it.services)))) {
                interrupted = null
            }
            displayed = it
            showRows()
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.catalog_title)
            .setView(ScrollView(this).apply { addView(content) })
            .setPositiveButton(R.string.close, null)
            .create()
        owner = dialog
        catalogDialog = dialog
        dialog.setOnDismissListener {
            catalog.removeObserver(catalogObserver)
            // An old dialog's asynchronous dismiss callback must not cancel its replacement.
            if (catalogDialog === dialog) {
                catalogNetworkChanged = null
                homeWindow?.dismiss()
                homeWindow = null
                serviceActionDialog?.dismiss()
                catalogDialog = null
                // Closing the dialog only removes its observer. The catalog
                // stream stays open for the connected session so presence,
                // grants and purpose changes arrive without a refresh.
            }
        }
        catalog.observe(catalogObserver)
        catalog.open(saved)
        dialog.show()
    }

    private fun closeServiceCatalog() {
        catalogNetworkChanged = null
        homeWindow?.dismiss()
        homeWindow = null
        serviceActionDialog?.dismiss()
        serviceActionDialog = null
        val dialog = catalogDialog ?: return
        catalogDialog = null
        dialog.dismiss()
    }

    private fun confirmDelete() {
        AlertDialog.Builder(this)
            .setTitle(R.string.delete_connection_question)
            .setMessage(R.string.delete_connection_message)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.delete_action) { _, _ ->
                closeServiceCatalog()
                catalog.cancel()
                connectAfterPermission = false
                // The application coordinator owns the reservation across Activity recreation.
                coordinator.deleteSavedAfterDisconnect(vpn)
            }
            .show()
    }

    private fun showAbout() {
        if (aboutDialog?.isShowing == true) return
        @Suppress("DEPRECATION")
        val version = packageManager.getPackageInfo(packageName, 0).versionName ?: ""
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(12), dp(24), 0)
            addView(label(getString(R.string.about_body, version,
                nativeVersion ?: getString(R.string.core_unavailable)), 16))
            addView(action(R.string.open_source_license, false, compact = true) {
                showLicense(R.string.open_source_license, "LICENSE")
            }, spaced(-1, -2, 16))
            addView(action(R.string.third_party_notices, false, compact = true) {
                showLicense(R.string.third_party_notices, "THIRD-PARTY-NOTICES.txt")
            }, spaced(-1, -2, 8))
        }
        aboutDialog = AlertDialog.Builder(this)
            .setTitle(R.string.about_brand)
            .setView(ScrollView(this).apply { addView(content) })
            .setNeutralButton(R.string.update_check) { _, _ ->
                startActivity(Intent(this, local.lazywolf.client.update.UpdateActivity::class.java))
            }
            .setPositiveButton(R.string.close, null)
            .setOnDismissListener { if (aboutDialog === it) aboutDialog = null }
            .show()
    }

    private fun showLicense(title: Int, file: String) {
        if (licenseDialog?.isShowing == true) return
        val text = try {
            assets.open("licenses/$file").bufferedReader().use { it.readText() }
        } catch (_: java.io.IOException) {
            Toast.makeText(this, R.string.license_unavailable, Toast.LENGTH_LONG).show()
            return
        }
        val document = label(text, 14).apply {
            setPadding(dp(24), dp(12), dp(24), dp(12))
            if (android.os.Build.VERSION.SDK_INT >= 29) {
                breakStrategy = android.graphics.text.LineBreaker.BREAK_STRATEGY_SIMPLE
            }
            setTextIsSelectable(true)
        }
        licenseDialog = AlertDialog.Builder(this)
            .setTitle(title)
            .setView(ScrollView(this).apply { addView(document) })
            .setPositiveButton(R.string.back, null)
            .setOnDismissListener { if (licenseDialog === it) licenseDialog = null }
            .show()
    }

    private fun errorMessage(code: String?): Int {
        if (state.recovery == ClaimCoordinator.Recovery.RETRY_SAVE) return R.string.error_save
        return when (code) {
        "claim_input", "pin_conflict", "name" -> R.string.invalid_code
        "save_only_failed" -> R.string.save_only_failed
        "claim_unavailable" -> R.string.error_unavailable
        "claim_uncertain", "claim" -> R.string.error_uncertain
        "claim_interrupted" -> R.string.error_claim_interrupted
        "claim_gone" -> R.string.error_gone
        "claim_throttled" -> R.string.error_throttled
        "claim_old_server" -> R.string.error_old_server
        "claim_reply" -> R.string.error_reply
        "pin_mismatch" -> R.string.error_pin
        "storage_corrupt", "storage_invalid_profile", "storage_invalid_key" -> R.string.error_storage_corrupt
        "storage_key_unavailable" -> R.string.error_key_unavailable
        "storage_exists" -> R.string.error_exists
        "storage_io" -> R.string.error_storage
        else -> R.string.error_unknown
        }
    }

    private fun addHeader(content: LinearLayout) {
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(label(getString(R.string.app_name), 24, true), LinearLayout.LayoutParams(0, -2, 1f))
        }, LinearLayout.LayoutParams(-1, -2))
    }

    private fun hero(content: LinearLayout): LinearLayout {
        val center = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(0, dp(36), 0, dp(36))
        }
        center.addView(ImageView(this).apply {
            setImageResource(R.drawable.ic_mark)
            background = rounded(R.color.accent_soft, 36)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LinearLayout.LayoutParams(dp(112), dp(112)))
        content.addView(center, LinearLayout.LayoutParams(-1, -2, 1f))
        return center
    }

    private fun message(text: Int) = label(getString(text), 16).apply {
        gravity = Gravity.CENTER
        setTextColor(color(R.color.muted))
    }

    private fun newPage(): LinearLayout {
        traffic = null
        scroll.removeAllViews()
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(28), dp(20), dp(28), dp(20))
            isFocusableInTouchMode = true
        }
        scroll.addView(content, FrameLayout.LayoutParams(-1, -2))
        scroll.scrollTo(0, 0)
        return content
    }

    private fun backButton() = ImageButton(this).apply {
        id = R.id.back
        contentDescription = getString(R.string.back)
        setImageResource(R.drawable.ic_back)
        setPadding(dp(12), dp(12), dp(12), dp(12))
        background = RippleDrawable(ColorStateList.valueOf(color(R.color.accent_soft)),
            rounded(R.color.page_background, 24), rounded(R.color.surface, 24))
        setOnClickListener { goBack() }
    }

    private fun action(textId: Int, primary: Boolean, quiet: Boolean = false, compact: Boolean = false, click: () -> Unit) =
        Button(this).apply {
            setText(textId)
            textSize = if (compact) 15f else 16f
            isAllCaps = false
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setTextColor(color(if (primary) R.color.on_accent else R.color.accent))
            val height = if (compact) 48 else 56
            minHeight = dp(height)
            minimumHeight = dp(height)
            setPadding(dp(if (compact) 12 else 20), dp(if (compact) 10 else 14),
                dp(if (compact) 12 else 20), dp(if (compact) 10 else 14))
            val fill = when {
                primary -> R.color.accent
                quiet -> R.color.page_background
                else -> R.color.accent_soft
            }
            background = RippleDrawable(
                ColorStateList.valueOf(if (primary) 0x40FFFFFF else color(R.color.outline)),
                rounded(fill, 18), rounded(R.color.surface, 18))
            stateListAnimator = null
            setOnClickListener { click() }
        }

    private fun label(value: String, size: Int, strong: Boolean = false) = TextView(this).apply {
        text = value
        textSize = size.toFloat()
        setTextColor(color(R.color.ink))
        typeface = Typeface.create(if (strong) "sans-serif-medium" else "sans-serif", Typeface.NORMAL)
        setLineSpacing(dp(3).toFloat(), 1f)
    }

    private fun clearInput() {
        suppressInput = true
        input?.let {
            (getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager).hideSoftInputFromWindow(it.windowToken, 0)
            it.text.clear()
        }
        input = null
        feedback = null
        server = null
        serverLabel = null
        claimButton = null
        saveOnlyButton = null
        suppressInput = false
    }

    private fun goBack() {
        if (scanDialog != null) { closeScan(); return }
        if (page == Page.ADD) {
            page = Page.HOME
            clearInput()
            coordinator.clearPreview()
            render(state)
        } else {
            finish() // An already submitted task remains owned by the application.
        }
    }

    @Deprecated("Used on Android 9-12; Android 13+ uses OnBackInvokedDispatcher")
    override fun onBackPressed() { goBack() }

    override fun onResume() {
        super.onResume()
        activityResumed = true
        if (openScanOnResume) { openScanOnResume = false; showScan() }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        safeArea.requestApplyInsets()
        catalogDialog?.window?.decorView?.requestApplyInsets()
        homeWindow?.onScreenChanged(newConfig)
    }

    override fun onPause() {
        activityResumed = false
        catalogNetworkChanged?.invoke(null)
        closeScan()
        super.onPause()
    }

    override fun onStop() {
        cameraPermissionPending = false
        openScanOnResume = false
        closeScan()
        licenseDialog?.dismiss()
        aboutDialog?.dismiss()
        detailsDialog?.dismiss()
        closeServiceCatalog()
        purposeDialog?.dismiss()
        closeSettings()
        appFilter.close()
        observing = false
        access.removeObserver(accessObserver)
        (application as LazyWolfApplication).onHomeStopped()
        coordinator.removeObserver(observer)
        vpn.removeObserver(vpnObserver)
        pendingLink = null
        // Never persist an unsubmitted one-time code; an in-flight task keeps
        // its own bounded copy and is not cancelled by Activity lifecycle events.
        suppressInput = true
        input?.text?.clear()
        suppressInput = false
        coordinator.clearPreview()
        super.onStop()
    }

    override fun onDestroy() {
        appFilter.destroy()
        closeScan()
        clearInput()
        super.onDestroy()
    }

    private fun spaced(width: Int, height: Int, top: Int) = LinearLayout.LayoutParams(width, height).apply { topMargin = dp(top) }
    private fun rounded(fill: Int, radius: Int, stroke: Int? = null) = GradientDrawable().apply {
        setColor(color(fill))
        cornerRadius = dp(radius).toFloat()
        if (stroke != null) setStroke(dp(1), color(stroke))
    }
    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
    private fun color(id: Int) = getColor(id)

    companion object {
        private const val VPN_PERMISSION_REQUEST = 2001
        private const val NOTIFICATION_PERMISSION_REQUEST = 2002
        private const val CAMERA_PERMISSION_REQUEST = 2003
        private const val STATE_VPN_PERMISSION = "vpn_permission_pending"
        private const val STATE_NOTIFICATION_PERMISSION = "notification_permission_pending"
        private const val STATE_CONNECT_AFTER_PERMISSION = "vpn_connect_after_permission"
        private const val PERMISSION_PREFERENCES = "permission_prompts"
        private const val NOTIFICATION_ASKED = "notification_asked"
    }
}
