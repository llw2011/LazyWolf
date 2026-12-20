package local.lazywolf.client

import android.app.Activity
import android.app.Dialog
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.text.InputFilter
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.WindowInsets
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import local.lazywolf.go.lwmobile.HomeWindow
import local.lazywolf.go.lwmobile.WindowListener
import org.json.JSONObject
import java.util.concurrent.Executors
import kotlin.math.abs

/** One secure surface owned by the current catalog. No address bar, local
 * navigation, saved page, host clipboard or fallback to another browser. */
internal class HomeWindowDialog(
    host: Activity,
    val service: ServiceCatalogCoordinator.Service,
    private val open: WindowOpener
) : Dialog(host, R.style.Theme_LazyWolf), WindowListener {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { Thread(it, "lazywolf-window") }
    private var connection: HomeWindow? = null // Accessed only on worker.
    @Volatile private var retired = false
    @Volatile private var viewport: BrowserViewport? = null
    private val frameLock = Any()
    private var nextBitmap: Bitmap? = null
    private var nextAcknowledged = false
    private var ready = false
    private val page = BrowserImage()
    private val progress = ProgressBar(context)
    private val slowAction = Runnable {
        if (!retired && !ready) progress.visibility = View.VISIBLE
    }
    private val input = EditText(context)
    private val erase = button(R.string.browser_erase) { send(JSONObject().put("kind", "backspace")) }
    private val insert = button(R.string.browser_insert) { submit() }
    private val header = bar()
    private val controls = bar()
    private val closeButton = button(R.string.close) { dismiss() }
    private var closeReason: String? = null
    var preview: DashboardPreview? = null
        private set
    // The catalog can offer a new session only after the old native handle closes.
    var onReleased: ((String?) -> Unit)? = null

    init {
        val secure = requireNotNull(window)
        secure.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        @Suppress("DEPRECATION")
        secure.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE or
            WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN)
        setCanceledOnTouchOutside(false)
        setTitle(service.name)
        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(context.getColor(R.color.surface))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            if (Build.VERSION.SDK_INT >= 30) {
                secure.setDecorFitsSystemWindows(false)
                setOnApplyWindowInsetsListener { view, insets ->
                    val safe = insets.getInsets(WindowInsets.Type.systemBars() or
                        WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                    view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
                    insets
                }
            }
        }
        root.addView(header.apply {
            setPadding(dp(18), dp(2), dp(8), dp(2))
            addView(TextView(context).apply {
                text = if (service.dashboard) context.getString(R.string.dashboard_title, service.name) else service.name
                textSize = 17f
                typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
                setTextColor(context.getColor(R.color.ink))
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            }, LinearLayout.LayoutParams(0, -2, 1f))
            addView(closeButton)
        }, -1, -2)
        root.addView(FrameLayout(context).apply {
            setBackgroundColor(context.getColor(R.color.page_background))
            addView(page, -1, -1)
            progress.contentDescription = context.getString(if (service.dashboard) R.string.dashboard_loading else R.string.browser_loading)
            addView(progress, FrameLayout.LayoutParams(dp(36), dp(36), Gravity.CENTER))
        }, LinearLayout.LayoutParams(-1, 0, 1f))
        input.apply {
            isSingleLine = true
            // Let a Chinese IME compose candidates, but do not request learning.
            inputType = InputType.TYPE_CLASS_TEXT
            imeOptions = EditorInfo.IME_ACTION_DONE or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or
                EditorInfo.IME_FLAG_NO_EXTRACT_UI
            isSaveEnabled = false
            filters = arrayOf(InputFilter.LengthFilter(256))
            backgroundTintList = null
            background = rounded(R.color.page_background)
            setPadding(dp(12), dp(4), dp(12), dp(4))
            setHint(R.string.browser_input)
            setHintTextColor(context.getColor(R.color.muted))
            setTextColor(context.getColor(R.color.ink))
            textSize = 16f
            minHeight = dp(48)
            setOnEditorActionListener { _, action, _ ->
                if (action == EditorInfo.IME_ACTION_DONE) { submit(); true } else false
            }
        }
        erase.apply {
            contentDescription = text
            tooltipText = text
            text = "\u232B"
            textSize = 22f
        }
        insert.apply {
            backgroundTintList = null
            background = RippleDrawable(ColorStateList.valueOf(0x30ffffff),
                rounded(R.color.accent), null)
            setTextColor(context.getColor(R.color.on_accent))
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setPadding(dp(16), 0, dp(16), 0)
        }
        if (!service.dashboard) root.addView(controls.apply {
            setPadding(dp(12), dp(8), dp(12), dp(8))
            addView(input, LinearLayout.LayoutParams(0, -2, 1f))
            addView(erase)
            addView(insert)
        }, -1, -2)
        setReady(false)
        setContentView(root)
        secure.setLayout(-1, -1)
        onScreenChanged(context.resources.configuration)
        page.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            startIfNeeded(page.width, page.height)
        }
    }

    private fun startIfNeeded(width: Int, height: Int) {
        if (viewport != null || retired || width <= 0 || height <= 0) return
        val size = BrowserViewport.forScreen(width, height, context.resources.displayMetrics.density)
        viewport = size
        enqueue { connection = open(size.width, size.height, this) { !retired } }
    }

    // Request the expanded viewport once. The catalog and the full-screen
    // viewer share its latest bitmap and never start competing sessions.
    fun startPreview(area: View) {
        check(service.dashboard && !retired && viewport == null)
        preview = DashboardPreview(context, service)
        startIfNeeded(area.width - area.paddingLeft - area.paddingRight,
            area.height - area.paddingTop - area.paddingBottom - dp(52))
        if (viewport == null) finishWith("unavailable")
    }

    fun expandPreview() {
        if (retired || preview == null) return
        preview?.clear()
        preview = null
        show()
    }

    // Keep the original viewport, page, and editor alive. In landscape the
    // close button shares the input bar so one more row is available to the page.
    fun onScreenChanged(config: Configuration) {
        if (retired) return
        page.cancelGesture()
        val compact = !service.dashboard && config.orientation == Configuration.ORIENTATION_LANDSCAPE &&
            config.screenWidthDp >= 400
        val target = if (compact) controls else header
        if (closeButton.parent !== target) {
            (closeButton.parent as? LinearLayout)?.removeView(closeButton)
            target.addView(closeButton)
        }
        header.visibility = if (compact) View.GONE else View.VISIBLE
        window?.decorView?.requestApplyInsets()
        page.requestLayout()
    }

    private fun rounded(color: Int) = GradientDrawable().apply {
        cornerRadius = dp(14).toFloat()
        setColor(context.getColor(color))
    }

    private fun bar() = LinearLayout(context).apply {
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(12), 0, dp(8), 0)
    }

    private fun button(label: Int, click: () -> Unit) =
        Button(context, null, android.R.attr.borderlessButtonStyle).apply {
            setText(label)
            isAllCaps = false
            setTextColor(context.getColor(R.color.accent))
            minimumWidth = dp(48)
            minWidth = dp(48)
            minHeight = dp(48)
            setPadding(dp(8), 0, dp(8), 0)
            setOnClickListener { click() }
        }

    private fun dp(value: Int) = (value * context.resources.displayMetrics.density + 0.5f).toInt()

    private fun setReady(value: Boolean) {
        ready = value
        main.removeCallbacks(slowAction)
        val opening = page.drawable == null
        progress.visibility = if (opening) View.VISIBLE else View.GONE
        if (!value && !opening) main.postDelayed(slowAction, 400L)
        if (service.dashboard) return
        // A network round trip must not dismiss the IME or interrupt composing.
        input.isEnabled = !opening
        for (button in listOf(insert, erase)) {
            button.isEnabled = value
            button.alpha = if (value) 1f else 0.45f
        }
    }

    private fun submit() {
        if (!ready) {
            if (!retired) Toast.makeText(context, R.string.browser_wait_insert, Toast.LENGTH_SHORT).show()
            return
        }
        val text = input.text.toString()
        if (text.isEmpty()) {
            input.requestFocus()
            context.getSystemService(InputMethodManager::class.java)?.showSoftInput(input, InputMethodManager.SHOW_IMPLICIT)
            return
        }
        if (text.codePoints().anyMatch { cp ->
                Character.isISOControl(cp) || cp in 0xd800..0xdfff || cp == 0xfffd ||
                    cp == 0x2028 || cp == 0x2029 || (Character.getType(cp) == Character.FORMAT.toInt() && cp != 0x200d)
            }) {
            input.error = context.getString(R.string.browser_text_error)
            return
        }
        input.text.clear()
        context.getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(input.windowToken, 0)
        input.clearFocus()
        send(JSONObject().put("kind", "text").put("text", text))
    }

    private fun send(action: JSONObject) {
        if (!ready || retired || preview != null || !service.allowsInput(action.optString("kind"))) return
        setReady(false)
        enqueue { checkNotNull(connection).send(action.toString()) }
    }

    private fun enqueue(action: () -> Unit) {
        worker.execute {
            if (!retired) try { action() }
            catch (_: Exception) { onClosed("unavailable") }
            catch (_: LinkageError) { onClosed("unavailable") }
        }
    }

    // Only initial and input-response frames make the controls ready. An
    // asynchronous repaint may arrive while the previous action is pending.
    override fun onFrame(png: ByteArray) = receive(png, acknowledged = true)
    override fun onUpdate(png: ByteArray) = receive(png, acknowledged = false)

    // Decode on the callback thread before the borrowed bytes return to Go.
    private fun receive(png: ByteArray, acknowledged: Boolean) {
        val size = viewport ?: return
        if (retired) return
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(png, 0, png.size, bounds)
        if (bounds.outWidth != size.width || bounds.outHeight != size.height || bounds.outMimeType != "image/png") {
            onClosed("disconnected")
            return
        }
        val bitmap = BitmapFactory.decodeByteArray(png, 0, png.size) ?: return onClosed("disconnected")
        // Bound the main-thread queue to one pending bitmap. If an update
        // replaces a response, keep the acknowledgement with the newer pixels.
        synchronized(frameLock) {
            if (retired) { bitmap.recycle(); return }
            val previous = nextBitmap
            nextBitmap = bitmap
            nextAcknowledged = nextAcknowledged || acknowledged
            if (previous == null) main.post { renderLatest() } else previous.recycle()
        }
    }

    private fun renderLatest() {
        val (bitmap, acknowledged) = synchronized(frameLock) {
            val pending = nextBitmap ?: return
            val frame = pending to nextAcknowledged
            nextBitmap = null
            nextAcknowledged = false
            frame
        }
        if (retired || (!isShowing && preview == null)) { bitmap.recycle(); return }
        page.setImageBitmap(bitmap)
        preview?.render(bitmap)
        if (acknowledged) {
            page.acknowledgeScroll()
            setReady(true)
            page.flushScroll()
        }
    }

    override fun onClosed(code: String) { main.post { finishWith(code) } }

    fun finishWith(code: String) {
        if (retired) return
        closeReason = code
        dismiss()
        val message = if (service.dashboard) when (code) {
            "busy" -> R.string.dashboard_busy
            "throttled" -> R.string.error_throttled
            "denied" -> R.string.dashboard_denied
            "pin_mismatch" -> R.string.browser_pin
            "disconnected" -> R.string.dashboard_disconnected
            else -> R.string.dashboard_unavailable
        } else when (code) {
            "busy" -> R.string.browser_busy
            "throttled" -> R.string.error_throttled
            "first_frame" -> R.string.browser_no_page
            "denied" -> R.string.browser_denied
            "pin_mismatch" -> R.string.browser_pin
            "disconnected" -> R.string.browser_disconnected
            else -> R.string.browser_failed
        }
        Toast.makeText(context, message, Toast.LENGTH_LONG).show()
    }

    override fun dismiss() {
        if (retired) return
        retired = true
        main.removeCallbacks(slowAction)
        page.cancelGesture()
        synchronized(frameLock) {
            nextBitmap?.recycle()
            nextBitmap = null
            nextAcknowledged = false
        }
        input.text.clear()
        preview?.clear()
        preview = null
        page.setImageDrawable(null)
        // Opening and closing share a queue. An open that completed after the
        // user left still closes and cannot hand a window to another dialog.
        val released = onReleased
        onReleased = null
        worker.execute {
            try { connection?.close() } finally {
                connection = null
                if (released != null) main.post { released(closeReason) }
            }
        }
        worker.shutdown()
        super.dismiss()
    }

    private inner class BrowserImage : ImageView(this@HomeWindowDialog.context) {
        private val slop = ViewConfiguration.get(context).scaledTouchSlop
        private var start: BrowserViewport.Point? = null
        private var downX = 0f
        private var downY = 0f
        private var dragged = false
        private var canTap = false
        private val scroll = BrowserScroll()

        init {
            scaleType = ScaleType.FIT_CENTER
            contentDescription = service.name
        }

        fun cancelGesture() {
            start = null
            dragged = false
            canTap = false
            scroll.clear()
            invalidate()
        }

        fun acknowledgeScroll() {
            scroll.acknowledge()
            invalidate()
        }

        fun flushScroll() {
            if (!ready || retired) return
            val step = scroll.take() ?: return
            send(JSONObject().put("kind", "scroll").put("x", step.point.x)
                .put("y", step.point.y).put("delta", step.delta))
        }

        // Follow the finger using only already visible pixels. Keep margins
        // clipped and cap the displacement until the real page catches up.
        override fun onDraw(canvas: Canvas) {
            val v = viewport
            val offset = scroll.offset
            if (offset == 0 || v == null) return super.onDraw(canvas)
            val scale = minOf(width.toFloat() / v.width, height.toFloat() / v.height)
            val margin = (height - scale * v.height) / 2f
            val maxShift = scale * v.height / 4f
            val saved = canvas.save()
            canvas.clipRect(0f, margin, width.toFloat(), height - margin)
            canvas.translate(0f, (-offset * scale).coerceIn(-maxShift, maxShift))
            super.onDraw(canvas)
            canvas.restoreToCount(saved)
        }

        override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
            super.onSizeChanged(w, h, oldw, oldh)
            cancelGesture()
        }

        override fun onTouchEvent(event: MotionEvent): Boolean {
            val v = viewport ?: return false
            if (drawable == null || retired) { start = null; return false }
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    downX = event.x
                    downY = event.y
                    dragged = false
                    canTap = ready && service.allowsInput("tap")
                    scroll.begin()
                    start = v.point(downX, downY, width, height)
                    return start != null
                }
                MotionEvent.ACTION_POINTER_DOWN, MotionEvent.ACTION_CANCEL -> cancelGesture()
                MotionEvent.ACTION_MOVE, MotionEvent.ACTION_UP -> {
                    val at = start ?: return true
                    if (abs(event.x - downX) > slop || abs(event.y - downY) > slop) dragged = true
                    if (dragged) {
                        scroll.move(at, v.scroll(downY, event.y, width, height))
                        flushScroll()
                        postInvalidateOnAnimation()
                    }
                    if (event.actionMasked == MotionEvent.ACTION_UP) {
                        if (!dragged && canTap && ready) performClick()
                        start = null
                    }
                }
            }
            return true
        }

        override fun performClick(): Boolean {
            if (!service.allowsInput("tap")) return false
            super.performClick()
            val at = start ?: return false
            send(JSONObject().put("kind", "tap").put("x", at.x).put("y", at.y))
            return true
        }
    }
}
