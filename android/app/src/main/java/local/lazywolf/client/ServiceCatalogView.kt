package local.lazywolf.client

import android.annotation.SuppressLint
import android.content.Context
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Rect
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView

internal class ServiceCatalogView(context: Context) : LinearLayout(context) {
    var onRetry: () -> Unit = {}
    var onRefresh: () -> Unit = {}
    var onCopy: (ServiceCatalogCoordinator.Service) -> Unit = {}
    var onOpen: (ServiceCatalogCoordinator.Service) -> Unit = {}
    var onOpenWith: (ServiceCatalogCoordinator.Service) -> Unit = {}
    var onPreview: (ServiceCatalogCoordinator.Service) -> Unit = {}

    init {
        id = R.id.service_catalog
        orientation = VERTICAL
        setPadding(dp(24), dp(8), dp(24), dp(8))
        // One thin rule between entries keeps long catalogs scannable without
        // changing the single-child-per-service layout contract.
        showDividers = SHOW_DIVIDER_MIDDLE
        dividerDrawable = GradientDrawable().apply {
            setColor(context.getColor(R.color.outline))
            setSize(1, dp(1))
        }
    }

    fun update(
        state: ServiceCatalogCoordinator.State,
        browserReady: Boolean = true,
        interrupted: ServiceCatalogCoordinator.Service? = null,
        waiting: Int? = null,
        preview: DashboardPreview? = null
    ) {
        removeAllViews()
        when (state.phase) {
            ServiceCatalogCoordinator.Phase.IDLE, ServiceCatalogCoordinator.Phase.LOADING -> {
                addView(LinearLayout(context).apply {
                    orientation = VERTICAL
                    gravity = Gravity.CENTER
                    setPadding(0, dp(24), 0, dp(24))
                    addView(ProgressBar(context).apply {
                        contentDescription = context.getString(R.string.catalog_loading)
                    }, LayoutParams(dp(32), dp(32)))
                    addView(TextView(context).apply {
                        setText(R.string.catalog_loading)
                        textSize = 15f
                        setTextColor(context.getColor(R.color.muted))
                        setPadding(0, dp(12), 0, 0)
                        accessibilityLiveRegion = ACCESSIBILITY_LIVE_REGION_POLITE
                    }, LayoutParams(-2, -2))
                }, LayoutParams(-1, -2))
            }
            ServiceCatalogCoordinator.Phase.READY -> {
                if (state.services.isEmpty()) addMessage(R.string.catalog_empty)
                state.services.forEach { service ->
                    val enabled = !service.browser || (browserReady && state.errorCode == null)
                    val visible = preview?.takeIf { enabled && service == it.service }
                    addService(service, enabled, enabled && service.browser && service == interrupted,
                        waiting?.takeIf { !enabled && service.browser }, visible != null)
                    if (visible != null) {
                        visible.setOnClickListener {
                            if (visible.parent === this) onOpen(service)
                        }
                        addView(visible, LayoutParams(-1, visible.previewHeight()))
                    }
                }
                if (state.errorCode == "offline" || state.services.isEmpty()) {
                    addView(secondaryButton(
                        if (state.errorCode == "offline") R.string.catalog_offline else R.string.catalog_refresh
                    ) { onRefresh() }, LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
                }
            }
            ServiceCatalogCoordinator.Phase.ERROR -> {
                val text = when (state.errorCode) {
                    "catalog_unsupported" -> R.string.catalog_unsupported
                    "catalog_auth" -> R.string.catalog_auth
                    "device_unauthorized" -> R.string.access_denied_hint
                    "catalog_storage" -> R.string.vpn_profile_unavailable
                    "pin_mismatch" -> R.string.catalog_pin
                    "catalog_throttled" -> R.string.error_throttled
                    else -> R.string.catalog_unavailable
                }
                addMessage(text)
                if (state.errorCode != "catalog_unsupported" && state.errorCode != "device_unauthorized") {
                    addView(secondaryButton(R.string.retry) { onRetry() }.apply { id = R.id.catalog_retry },
                        LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
                }
            }
        }
    }

    private fun addMessage(text: Int) {
        addView(TextView(context).apply {
            id = R.id.catalog_message
            setText(text)
            textSize = 16f
            setTextColor(context.getColor(R.color.muted))
            gravity = Gravity.CENTER
            setPadding(0, dp(24), 0, dp(16))
            accessibilityLiveRegion = ACCESSIBILITY_LIVE_REGION_POLITE
        }, LayoutParams(-1, -2))
    }

    private fun secondaryButton(label: Int, click: () -> Unit) = Button(context).apply {
        setText(label)
        textSize = 15f
        isAllCaps = false
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        setTextColor(context.getColor(R.color.accent))
        minHeight = dp(48)
        minimumHeight = dp(48)
        setPadding(dp(18), dp(10), dp(18), dp(10))
        background = RippleDrawable(ColorStateList.valueOf(context.getColor(R.color.outline)),
            rounded(R.color.accent_soft, 16), rounded(R.color.surface, 16))
        stateListAnimator = null
        setOnClickListener { click() }
    }

    private fun rounded(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(context.getColor(color))
        cornerRadius = dp(radius).toFloat()
    }

    private fun addService(
        service: ServiceCatalogCoordinator.Service, enabled: Boolean, reopen: Boolean, waiting: Int?,
        previewing: Boolean
    ) {
        val action = ServiceLaunchPolicy.action(service.protocol, service.port)
        val opens = service.browser || action != ServiceLaunchPolicy.Action.COPY
        val directWeb = !service.browser &&
            (action == ServiceLaunchPolicy.Action.HTTP || action == ServiceLaunchPolicy.Action.HTTPS)
        val line = LinearLayout(context).apply { gravity = Gravity.CENTER_VERTICAL }
        fun active() = line.parent === this
        val row = LinearLayout(context).apply {
            id = R.id.catalog_service_row
            orientation = HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(72)
            setPadding(0, dp(14), 0, dp(14))
            background = RippleDrawable(ColorStateList.valueOf(context.getColor(R.color.accent_soft)),
                null, ColorDrawable(-1))
            contentDescription = when {
                waiting != null -> "${service.name}, ${context.getString(waiting)}"
                service.dashboard -> context.getString(R.string.dashboard_open, service.name)
                service.browser -> context.getString(
                    if (reopen) R.string.browser_reopen_description else R.string.browser_open, service.name)
                else -> context.getString(if (opens) R.string.catalog_open_description else R.string.catalog_copy_description,
                    service.name, service.destination)
            }
            isEnabled = enabled
            isFocusable = enabled
            if (!enabled) alpha = 0.55f
            else setOnClickListener {
                if (active()) {
                    if (opens) onOpen(service) else onCopy(service)
                }
            }
            if (opens && !service.browser) {
                tooltipText = context.getString(R.string.catalog_hold_copy)
                setOnLongClickListener { if (active()) onCopy(service); true }
            }
        }
        row.addView(TextView(context).apply {
            id = R.id.catalog_service_badge
            setText(badgeLabel(service, action))
            textSize = 11f
            gravity = Gravity.CENTER
            maxLines = 1
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setTextColor(context.getColor(R.color.accent))
            background = rounded(R.color.accent_soft, 10)
            setPadding(dp(2), 0, dp(2), 0)
            importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LayoutParams(dp(40), dp(40)).apply { marginEnd = dp(12) })
        row.addView(LinearLayout(context).apply {
            orientation = VERTICAL
            importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
            addView(TextView(context).apply {
                text = service.name
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
                textSize = 17f
                typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
                setTextColor(context.getColor(R.color.ink))
            }, LayoutParams(-1, -2))
            val description = service.description.trim()
            if (description.isNotEmpty()) addView(TextView(context).apply {
                text = description
                maxLines = 3
                ellipsize = TextUtils.TruncateAt.END
                textSize = 14f
                setTextColor(context.getColor(R.color.ink))
            }, LayoutParams(-1, -2).apply { topMargin = dp(4) })
            val detail = when {
                service.dashboard -> context.getString(R.string.dashboard_label)
                service.browser -> context.getString(R.string.browser_label)
                directWeb -> context.getString(R.string.catalog_default_browser)
                else -> service.destination
            }
            if (service.name != detail) addView(TextView(context).apply {
                text = detail
                textSize = 14f
                setTextColor(context.getColor(R.color.muted))
            }, LayoutParams(-1, -2).apply { topMargin = dp(4) })
        }, LayoutParams(0, -2, 1f))
        row.addView(TextView(context).apply {
            setText(when {
                waiting != null -> waiting
                reopen -> R.string.browser_reopen
                previewing -> R.string.dashboard_expand
                opens -> R.string.catalog_open
                else -> R.string.catalog_copy
            })
            textSize = 14f
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            gravity = Gravity.CENTER
            setTextColor(context.getColor(if (waiting == null) R.color.accent else R.color.muted))
            background = rounded(if (waiting == null) R.color.accent_soft else R.color.outline, 14)
            setPadding(dp(12), dp(6), dp(12), dp(6))
            importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LayoutParams(-2, -2).apply { marginStart = dp(8) })
        line.addView(row, LayoutParams(0, -2, 1f))
        if (enabled && (service.dashboard || directWeb)) {
            line.addView(Button(context, null, android.R.attr.borderlessButtonStyle).apply {
                minWidth = dp(48)
                minimumWidth = dp(48)
                minHeight = dp(48)
                setPadding(dp(8), 0, dp(8), 0)
                isAllCaps = false
                setTextColor(context.getColor(R.color.accent))
                if (service.dashboard) {
                    id = R.id.dashboard_preview
                    setText(if (previewing) R.string.dashboard_collapse else R.string.dashboard_preview)
                    contentDescription = context.getString(
                        if (previewing) R.string.dashboard_close_description else R.string.dashboard_preview_description,
                        service.name)
                    setOnClickListener { if (active()) onPreview(service) }
                } else {
                    id = R.id.catalog_choose_browser
                    textSize = 22f
                    text = "\u22ef"
                    contentDescription = context.getString(R.string.catalog_choose_browser, service.name)
                    tooltipText = contentDescription
                    setOnClickListener { if (active()) onOpenWith(service) }
                }
            }, LayoutParams(-2, -2).apply { marginStart = dp(4) })
        }
        addView(line, LayoutParams(-1, -2))
    }

    private fun badgeLabel(service: ServiceCatalogCoordinator.Service, action: ServiceLaunchPolicy.Action): Int = when {
        service.dashboard -> R.string.catalog_badge_dashboard
        service.browser -> R.string.catalog_badge_web
        action != ServiceLaunchPolicy.Action.COPY -> R.string.catalog_badge_web
        service.port == 3389 -> R.string.catalog_badge_desktop
        service.port == 22 -> R.string.catalog_badge_terminal
        else -> R.string.catalog_badge_address
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
}

/** A single on-demand frame surface in the secure catalog. The full viewer
 * owns the live stream and clears both views when its grant ends. */
@SuppressLint("ViewConstructor") // Only constructed for a specific live grant. Never inflated from XML.
internal class DashboardPreview(
    context: Context, val service: ServiceCatalogCoordinator.Service
) : FrameLayout(context) {
    private val frame = ImageView(context).apply { scaleType = ImageView.ScaleType.FIT_CENTER }
    private val loading = ProgressBar(context)
    private var reveal = true
    private val showInList = Runnable {
        if (isAttachedToWindow) requestRectangleOnScreen(Rect(0, 0, width, height))
    }

    init {
        require(service.dashboard)
        id = R.id.dashboard_thumbnail
        contentDescription = context.getString(R.string.dashboard_open, service.name)
        isFocusable = true
        isSaveEnabled = false
        background = GradientDrawable().apply {
            setColor(context.getColor(R.color.page_background))
            cornerRadius = 12 * resources.displayMetrics.density
        }
        clipToOutline = true
        addView(frame, -1, -1)
        val side = (30 * resources.displayMetrics.density).toInt()
        addView(loading, LayoutParams(side, side, Gravity.CENTER))
    }

    fun previewHeight(): Int = ((resources.configuration.screenHeightDp / 3).coerceIn(96, 192) *
        resources.displayMetrics.density).toInt()

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        layoutParams = layoutParams.apply { height = previewHeight() }
    }

    override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
        super.onLayout(changed, left, top, right, bottom)
        // Reveal a preview below the last visible row only on the first layout.
        // Subsequent live repaints should never move the user's scroll position.
        if (reveal && width > 0 && height > 0) {
            reveal = false
            post(showInList)
        }
    }

    fun render(bitmap: Bitmap) {
        loading.visibility = View.GONE
        frame.setImageBitmap(bitmap)
    }

    fun clear() {
        removeCallbacks(showInList)
        setOnClickListener(null)
        frame.setImageDrawable(null)
    }
}
