package local.lazywolf.client

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.RippleDrawable
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView

internal class ServiceCatalogView(context: Context) : LinearLayout(context) {
    var onRetry: () -> Unit = {}
    var onCopy: (ServiceCatalogCoordinator.Service) -> Unit = {}
    var onOpen: (ServiceCatalogCoordinator.Service) -> Unit = {}

    init {
        id = R.id.service_catalog
        orientation = VERTICAL
        setPadding(dp(24), dp(8), dp(24), dp(8))
    }

    fun update(state: ServiceCatalogCoordinator.State) {
        removeAllViews()
        when (state.phase) {
            ServiceCatalogCoordinator.Phase.IDLE, ServiceCatalogCoordinator.Phase.LOADING -> {
                addView(ProgressBar(context).apply { contentDescription = context.getString(R.string.catalog_loading) },
                    LayoutParams(dp(32), dp(32)).apply { gravity = Gravity.CENTER; setMargins(0, dp(24), 0, dp(24)) })
            }
            ServiceCatalogCoordinator.Phase.READY -> {
                if (state.services.isEmpty()) addMessage(R.string.catalog_empty)
                state.services.forEach { service -> addService(service) }
            }
            ServiceCatalogCoordinator.Phase.ERROR -> {
                val text = when (state.errorCode) {
                    "catalog_unsupported" -> R.string.catalog_unsupported
                    "catalog_auth" -> R.string.catalog_auth
                    "catalog_storage" -> R.string.vpn_profile_unavailable
                    "pin_mismatch" -> R.string.catalog_pin
                    "catalog_throttled" -> R.string.error_throttled
                    else -> R.string.catalog_unavailable
                }
                addMessage(text)
                if (state.errorCode != "catalog_unsupported" && state.errorCode != "catalog_auth") {
                    addView(Button(context).apply {
                        id = R.id.catalog_retry
                        setText(R.string.retry)
                        isAllCaps = false
                        setTextColor(context.getColor(R.color.accent))
                        setOnClickListener { onRetry() }
                    }, LayoutParams(-1, -2))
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
            setPadding(0, dp(24), 0, dp(24))
            accessibilityLiveRegion = ACCESSIBILITY_LIVE_REGION_POLITE
        }, LayoutParams(-1, -2))
    }

    private fun addService(service: ServiceCatalogCoordinator.Service) {
        val opens = ServiceLaunchPolicy.action(service.protocol, service.port) != ServiceLaunchPolicy.Action.COPY
        val row = LinearLayout(context).apply {
            id = R.id.catalog_service_row
            orientation = HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(72)
            setPadding(0, dp(14), 0, dp(14))
            background = RippleDrawable(ColorStateList.valueOf(context.getColor(R.color.accent_soft)),
                null, ColorDrawable(-1))
            contentDescription = context.getString(if (opens) R.string.catalog_open_description else R.string.catalog_copy_description,
                service.name, service.destination)
            isFocusable = true
            setOnClickListener { if (opens) onOpen(service) else onCopy(service) }
            if (opens) {
                tooltipText = context.getString(R.string.catalog_hold_copy)
                setOnLongClickListener { onCopy(service); true }
            }
        }
        row.addView(LinearLayout(context).apply {
            orientation = VERTICAL
            importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
            addView(TextView(context).apply {
                text = service.name
                textSize = 17f
                typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
                setTextColor(context.getColor(R.color.ink))
            }, LayoutParams(-1, -2))
            addView(TextView(context).apply {
                text = service.destination
                textSize = 14f
                setTextColor(context.getColor(R.color.muted))
            }, LayoutParams(-1, -2).apply { topMargin = dp(4) })
        }, LayoutParams(0, -2, 1f))
        row.addView(TextView(context).apply {
            setText(if (opens) R.string.catalog_open else R.string.catalog_copy)
            textSize = 14f
            setTextColor(context.getColor(R.color.accent))
            setPadding(dp(16), 0, 0, 0)
            importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LayoutParams(-2, -2))
        addView(row, LayoutParams(-1, -2))
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
}
