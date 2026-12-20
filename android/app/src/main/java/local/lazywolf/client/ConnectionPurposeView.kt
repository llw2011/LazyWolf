package local.lazywolf.client

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.text.format.DateUtils
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import org.json.JSONObject
import java.time.Instant

/** Display-only snapshot from the authenticated device API. Never saved to the profile. */
internal data class ConnectionPurpose(
    val current: String, val canOffice: Boolean, val pending: Pending?, val result: String
) {
    data class Pending(val id: String, val target: String, val expires: Instant)

    companion object {
        fun parse(json: String): ConnectionPurpose {
            // Native code validates the wire schema before serializing this small response.
            val root = JSONObject(json)
            val current = root.getString("purpose")
            val canOffice = root.get("can_office") as Boolean
            val result = root.optString("result")
            require(current in setOf("legacy", "home", "office"))
            require(result in setOf("", "approved", "rejected", "cancelled", "expired"))
            val pending = if (root.has("purpose_request")) {
                val request = root.getJSONObject("purpose_request")
                val id = request.getString("id")
                val target = request.getString("target")
                require(result.isEmpty() && id.isNotBlank() && target != current)
                require(target == "home" || target == "office" && canOffice)
                Pending(id, target, Instant.parse(request.getString("expires_at")))
            } else null
            return ConnectionPurpose(current, canOffice, pending, result)
        }
    }
}

internal class ConnectionPurposeView(context: Context) : LinearLayout(context) {
    var onAction: (target: String, cancelID: String) -> Unit = { _, _ -> }

    init {
        orientation = VERTICAL
        accessibilityLiveRegion = ACCESSIBILITY_LIVE_REGION_POLITE
        setPadding(dp(24), dp(12), dp(24), dp(4))
    }

    fun loading() {
        removeAllViews()
        addView(ProgressBar(context).apply { contentDescription = context.getString(R.string.purpose_loading) },
            LayoutParams(dp(32), dp(32)).apply { gravity = Gravity.CENTER; setMargins(0, dp(16), 0, dp(16)) })
    }

    fun error(code: String?) {
        removeAllViews()
        val message = when (code) {
            "catalog_unsupported" -> R.string.purpose_unsupported
            "catalog_auth" -> R.string.catalog_auth
            "catalog_storage" -> R.string.vpn_profile_unavailable
            "pin_mismatch" -> R.string.purpose_pin
            "catalog_throttled" -> R.string.error_throttled
            else -> R.string.purpose_unavailable
        }
        line(context.getString(message))
        // A timed-out write might already have succeeded. Only offer a GET.
        if (code !in setOf("catalog_unsupported", "catalog_auth", "catalog_storage", "pin_mismatch")) {
            action(R.string.purpose_refresh, primary = true)
        }
    }

    fun update(state: ConnectionPurpose) {
        removeAllViews()
        val current = when (state.current) {
            "home" -> R.string.purpose_home
            "office" -> R.string.purpose_office
            else -> R.string.purpose_legacy
        }
        val hint = when (state.current) {
            "home" -> R.string.purpose_home_hint
            "office" -> R.string.purpose_office_hint
            else -> R.string.purpose_legacy_hint
        }
        line(context.getString(R.string.purpose_current, context.getString(current)), heading = true)
        line(context.getString(hint))
        if (!state.canOffice) line(context.getString(R.string.purpose_office_paused))
        val pending = state.pending
        if (pending != null) {
            val target = if (pending.target == "home") R.string.purpose_home else R.string.purpose_office
            val until = DateUtils.formatDateTime(context, pending.expires.toEpochMilli(),
                DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME)
            line(context.getString(R.string.purpose_pending, context.getString(target), until))
            action(R.string.purpose_refresh, primary = true)
            action(R.string.purpose_withdraw, cancelID = pending.id, quiet = true)
            return
        }
        val result = when (state.result) {
            "approved" -> R.string.purpose_approved
            "rejected" -> R.string.purpose_rejected
            "cancelled" -> R.string.purpose_cancelled
            "expired" -> R.string.purpose_expired
            else -> null
        }
        if (result != null) line(context.getString(result))
        if (state.canOffice) line(context.getString(R.string.purpose_access_hint))
        if (state.current != "home") action(R.string.purpose_request_home, target = "home")
        if (state.canOffice && state.current != "office") action(R.string.purpose_request_office, target = "office")
    }

    private fun line(value: String, heading: Boolean = false) {
        addView(TextView(context).apply {
            text = value
            textSize = if (heading) 18f else 15f
            if (heading) typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setTextColor(context.getColor(if (heading) R.color.ink else R.color.muted))
            isAccessibilityHeading = heading
            setPadding(0, 0, 0, dp(12))
        }, LayoutParams(-1, -2))
    }

    private fun action(label: Int, target: String = "", cancelID: String = "", primary: Boolean = false, quiet: Boolean = false) {
        addView(Button(context).apply {
            setText(label)
            textSize = 16f
            isAllCaps = false
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setTextColor(context.getColor(if (primary) R.color.on_accent else R.color.accent))
            minHeight = dp(52)
            minimumHeight = dp(52)
            setPadding(dp(20), dp(12), dp(20), dp(12))
            val fill = when {
                primary -> R.color.accent
                quiet -> R.color.page_background
                else -> R.color.accent_soft
            }
            background = RippleDrawable(
                ColorStateList.valueOf(if (primary) 0x40FFFFFF else context.getColor(R.color.outline)),
                rounded(fill, 18), rounded(R.color.surface, 18))
            stateListAnimator = null
            setOnClickListener {
                if (parent === this@ConnectionPurposeView) onAction(target, cancelID)
            }
        }, LayoutParams(-1, -2).apply { bottomMargin = dp(10) })
    }

    private fun rounded(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(context.getColor(color))
        cornerRadius = dp(radius).toFloat()
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
}
