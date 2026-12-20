package local.lazywolf.client.update

import android.app.Activity
import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.text.format.Formatter
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import local.lazywolf.client.LazyWolfApplication
import local.lazywolf.client.R

/** A single dialog from About. Leaving it explicitly cancels this attempt;
 * temporary loss of focus never starts an installer in the background. */
class UpdateActivity : Activity() {
    private val updates get() = (application as LazyWolfApplication).updates
    private val observer: (UpdateState) -> Unit = { if (!isFinishing) render(it) }
    private lateinit var message: TextView
    private lateinit var progress: ProgressBar
    private lateinit var positive: Button
    private lateinit var close: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setFinishOnTouchOutside(false)
        val inset = (24 * resources.displayMetrics.density).toInt()
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(getColor(R.color.surface))
            setPadding(inset, inset, inset, inset / 2)
        }
        content.addView(TextView(this).apply {
            setText(R.string.update_title)
            textSize = 20f
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setTextColor(getColor(R.color.ink))
        })
        message = TextView(this).apply {
            textSize = 16f
            setTextColor(getColor(R.color.ink))
            setPadding(0, inset / 2, 0, inset / 2)
        }
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal)
        content.addView(message)
        content.addView(progress, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = inset / 2 })
        close = actionButton().apply { setOnClickListener { finish() } }
        positive = primaryButton()
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.END
            addView(close)
            addView(positive, LinearLayout.LayoutParams(-2, -2).apply { marginStart = (12 * resources.displayMetrics.density).toInt() })
        })
        setContentView(ScrollView(this).apply { addView(content) })
    }

    private fun actionButton() = Button(this, null, android.R.attr.borderlessButtonStyle).apply {
        isAllCaps = false
        textSize = 15f
        minHeight = (48 * resources.displayMetrics.density).toInt()
        setTextColor(getColor(R.color.accent))
    }

    private fun primaryButton() = Button(this).apply {
        isAllCaps = false
        textSize = 16f
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        setTextColor(getColor(R.color.on_accent))
        minHeight = (48 * resources.displayMetrics.density).toInt()
        minimumHeight = (48 * resources.displayMetrics.density).toInt()
        val inset = (20 * resources.displayMetrics.density).toInt()
        setPadding(inset, inset / 2, inset, inset / 2)
        backgroundTintList = android.content.res.ColorStateList.valueOf(getColor(R.color.accent))
        stateListAnimator = null
    }

    override fun onResume() { super.onResume(); updates.observe(observer) }
    override fun onPause() { updates.detach(observer); super.onPause() }
    override fun onDestroy() {
        if (isFinishing) updates.close()
        super.onDestroy()
    }

    private fun action(label: Int, click: () -> Unit) {
        positive.setText(label)
        positive.setOnClickListener { click() }
        positive.visibility = View.VISIBLE
    }

    private fun render(state: UpdateState) {
        progress.visibility = if (state is UpdateState.Downloading) View.VISIBLE else View.GONE
        positive.visibility = View.GONE
        close.setText(if (state is UpdateState.Result) R.string.close else R.string.cancel)
        when (state) {
            UpdateState.Checking -> message.setText(R.string.update_checking)
            is UpdateState.Offer -> {
                val release = state.release
                message.text = getString(R.string.update_offer,
                    release.version, Formatter.formatShortFileSize(this, release.size))
                action(R.string.update_download) { updates.download() }
            }
            is UpdateState.Downloading -> {
                message.text = getString(R.string.update_downloading, state.percent)
                progress.progress = state.percent
            }
            UpdateState.Verifying -> message.setText(R.string.update_verifying)
            is UpdateState.Ready -> {
                if (runCatching { packageManager.canRequestPackageInstalls() }.getOrDefault(false)) {
                    message.text = getString(R.string.update_ready, state.release.version)
                    action(R.string.update_install) { updates.install() }
                } else {
                    message.setText(R.string.update_source)
                    action(R.string.update_settings) {
                        val settings = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.fromParts("package", packageName, null))
                        try { startActivity(settings) }
                        catch (_: Exception) { message.setText(R.string.update_source_failed) }
                    }
                }
            }
            UpdateState.Installing -> message.setText(R.string.update_installing)
            is UpdateState.Confirm -> {
                updates.confirmationOpened()
                try { startActivity(state.intent) }
                catch (_: Exception) { updates.confirmationFailed() }
            }
            is UpdateState.Result -> {
                message.setText(state.message)
                if (state.retry) action(R.string.retry) { updates.checkForUpdates() }
            }
        }
    }
}
