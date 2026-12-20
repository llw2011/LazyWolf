package local.lazywolf.client

import android.content.Context
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.text.InputFilter
import android.text.InputType
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import local.lazywolf.client.storage.ConnectionSettings

/** Public connection options only; never receives profile JSON or key material. */
class ConnectionSettingsView @JvmOverloads constructor(
    context: Context,
    settings: ConnectionSettings = ConnectionSettings(emptyList(), "")
) : LinearLayout(context) {
    private val endpoints: EditText
    private val resolver: EditText
    private val feedback: TextView

    init {
        id = R.id.connection_settings
        orientation = VERTICAL
        setPadding(dp(24), dp(8), dp(24), dp(8))
        addView(title(R.string.settings_endpoints))
        endpoints = field(R.id.settings_endpoints, true).apply {
            setText(settings.endpoints.joinToString("\n"))
            minLines = 2
            maxLines = 5
            filters = arrayOf(InputFilter.LengthFilter(16 * 1024 + 1))
            contentDescription = context.getString(R.string.settings_endpoints)
        }
        addView(endpoints, LayoutParams(-1, -2))
        addView(hint(R.string.settings_endpoint_order))
        addView(title(R.string.settings_resolver), LayoutParams(-1, -2).apply { topMargin = dp(20) })
        resolver = field(R.id.settings_resolver, false).apply {
            setText(settings.resolver)
            setHint(R.string.settings_system_resolver)
            filters = arrayOf(InputFilter.LengthFilter(65))
            contentDescription = context.getString(R.string.settings_resolver)
        }
        addView(resolver, LayoutParams(-1, -2))
        addView(hint(R.string.settings_resolver_format))
        feedback = TextView(context).apply {
            id = R.id.settings_feedback
            textSize = 14f
            setTextColor(context.getColor(R.color.error))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = GONE
        }
        addView(feedback, LayoutParams(-1, -2).apply { topMargin = dp(16) })
        val edited = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                feedback.text = ""
                feedback.visibility = GONE
            }
            override fun afterTextChanged(s: Editable?) = Unit
        }
        endpoints.addTextChangedListener(edited)
        resolver.addTextChangedListener(edited)
    }

    fun value(): ConnectionSettings = ConnectionSettings.fromInput(endpoints.text.toString(), resolver.text.toString())

    fun update(busy: Boolean, error: Int? = null) {
        endpoints.isEnabled = !busy
        resolver.isEnabled = !busy
        feedback.visibility = if (error != null) VISIBLE else GONE
        if (error != null) feedback.setText(error) else feedback.text = ""
    }

    fun clear() { endpoints.text.clear(); resolver.text.clear(); feedback.text = "" }

    private fun title(text: Int) = TextView(context).apply {
        setText(text)
        textSize = 15f
        setTextColor(context.getColor(R.color.ink))
        isAccessibilityHeading = true
    }

    private fun hint(text: Int) = TextView(context).apply {
        setText(text)
        textSize = 12f
        setTextColor(context.getColor(R.color.muted))
        setPadding(0, dp(4), 0, 0)
    }

    private fun field(viewId: Int, multiline: Boolean) = EditText(context).apply {
        id = viewId
        textSize = 16f
        setTextColor(context.getColor(R.color.ink))
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
            InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or
            (if (multiline) InputType.TYPE_TEXT_FLAG_MULTI_LINE else 0)
        imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or EditorInfo.IME_FLAG_NO_EXTRACT_UI
        isSingleLine = !multiline
        isSaveEnabled = false
        importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= 30) importantForContentCapture = IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        setPadding(dp(14), dp(12), dp(14), dp(12))
        background = GradientDrawable().apply {
            setColor(context.getColor(R.color.page_background))
            setStroke(dp(1), context.getColor(R.color.outline))
            cornerRadius = dp(14).toFloat()
        }
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
}
