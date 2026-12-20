package local.lazywolf.client

import android.app.Activity
import android.graphics.RectF
import android.graphics.drawable.BitmapDrawable
import android.os.Bundle
import android.os.SystemClock
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.ScrollView
import local.lazywolf.client.storage.StoredProfile
import local.lazywolf.go.lwmobile.WindowListener
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors
import kotlin.math.roundToInt

/**
 * USB-only acceptance harness. Uses the real claim, Keystore, catalog feed,
 * browser dialog and native transport. No MainActivity/VPN service in this APK.
 * Never accept credentials, commands or server addresses from an Intent.
 */
class WindowAcceptanceActivity : Activity() {
    private val app get() = application as LazyWolfApplication
    private val io = Executors.newSingleThreadExecutor()
    private lateinit var content: ServiceCatalogView
    private var profile: StoredProfile? = null
    private var viewer: HomeWindowDialog? = null
    private var active = false
    private var purpose = ""
    private val observeClaim: (ClaimCoordinator.State) -> Unit = ::onClaim
    private val observeCatalog: (ServiceCatalogCoordinator.State) -> Unit = ::onCatalog
    private val loopback = Regex("127[.]0[.]0[.]1:[1-9][0-9]{0,4}")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        content = ServiceCatalogView(this).apply {
            onOpen = ::openWindow
            onRefresh = { app.catalog.refresh() }
            onRetry = { app.catalog.retry() }
        }
        setContentView(ScrollView(this).apply {
            fitsSystemWindows = true
            addView(content)
        })
    }

    override fun onStart() {
        super.onStart()
        active = true
        app.catalog.observe(observeCatalog)
        app.coordinator.observe(observeClaim)
    }

    override fun onStop() {
        active = false
        app.coordinator.removeObserver(observeClaim)
        app.catalog.removeObserver(observeCatalog)
        viewer?.dismiss()
        viewer = null
        app.catalog.cancel()
        profile = null
        super.onStop()
    }

    override fun onDestroy() {
        io.shutdown()
        super.onDestroy()
    }

    private fun onClaim(state: ClaimCoordinator.State) {
        when (state.phase) {
            ClaimCoordinator.Phase.EMPTY -> io.execute {
                val invite = File(filesDir, "window-invite")
                val input = runCatching {
                    try {
                        require(invite.length() in 1L..1024L)
                        invite.readText().trim()
                    } finally {
                        check(invite.delete())
                    }
                }.getOrNull()
                runOnUiThread {
                    if (active) {
                        if (input.isNullOrEmpty()) reject() else app.coordinator.preview(input)
                    }
                }
            }
            ClaimCoordinator.Phase.READY -> {
                // This host comes from the production parser, not a string search of the invite.
                if (!loopback.matches(state.host.orEmpty())) return reject()
                app.coordinator.claim(SaveOnlyGate { it(true) })
            }
            ClaimCoordinator.Phase.SAVED -> {
                val saved = state.saved ?: return reject()
                val origin = JSONObject(saved.profileJson).optString("console_origin")
                if (state.connectOnClaim || !origin.startsWith("https://") ||
                    !loopback.matches(origin.removePrefix("https://"))) return reject()
                profile = saved
                record("saved")
                app.catalog.open(saved)
            }
            ClaimCoordinator.Phase.ERROR -> reject()
            else -> Unit
        }
    }

    private fun reject() {
        record("invite-rejected")
        finish()
    }

    private fun onCatalog(state: ServiceCatalogCoordinator.State) {
        viewer?.let {
            if (state.errorCode != null || state.phase != ServiceCatalogCoordinator.Phase.READY ||
                it.service !in state.services || state.purpose != purpose) {
                record("retire")
                it.finishWith(if (state.errorCode == null) "denied" else "disconnected")
            }
        }
        if (state.services.size > 1 || state.services.any { !it.browser }) {
            record("unexpected-grant")
            finish()
            return
        }
        purpose = state.purpose
        content.update(state)
        when (state.phase) {
            ServiceCatalogCoordinator.Phase.READY -> {
                val row = content.findViewById<View>(R.id.catalog_service_row)
                if (row == null) record("empty")
                else row.addOnLayoutChangeListener { v, _, _, _, _, _, _, _, _ ->
                    record("catalog", JSONObject().put("row", v.bounds()))
                }
            }
            ServiceCatalogCoordinator.Phase.ERROR -> record("catalog-error")
            else -> Unit
        }
    }

    private fun openWindow(service: ServiceCatalogCoordinator.Service) {
        if (!active || viewer != null) return
        val open = app.catalog.windowOpener(profile ?: return, service) ?: return
        val dialog = HomeWindowDialog(this, service) { width, height, listener, visible ->
            val owner = listener as HomeWindowDialog
            open(width, height, object : WindowListener {
                override fun onFrame(png: ByteArray) {
                    listener.onFrame(png)
                    runOnUiThread { sample(owner, "frame") }
                }
                override fun onUpdate(png: ByteArray) {
                    listener.onUpdate(png)
                    runOnUiThread { sample(owner, "update") }
                }
                override fun onClosed(code: String) {
                    listener.onClosed(code)
                    runOnUiThread { record(if (code == "denied") "denied" else "closed") }
                }
            }, visible)
        }
        viewer = dialog
        dialog.setOnDismissListener {
            if (viewer === dialog) viewer = null
            record("dismiss")
        }
        // ADB's text injection does not support Chinese. Exercise real submission
        // with a fixed fixture string, without using or reading the clipboard.
        dialog.setOnKeyListener { _, code, event ->
            val edit = dialog.currentFocus as? EditText
            if (code != KeyEvent.KEYCODE_F9 || edit == null || !edit.isEnabled) false else {
                if (event.action == KeyEvent.ACTION_UP && edit.text.isEmpty()) {
                    edit.setText(R.string.window_acceptance_query)
                    sample(dialog, "fixture-inserted")
                }
                true
            }
        }
        dialog.show()
        dialog.image()?.addOnLayoutChangeListener { page, _, _, _, _, _, _, _, _ ->
            page.post { sample(dialog, "layout") }
        }
        record("open")
    }

    private fun View.tree(): Sequence<View> = sequence {
        yield(this@tree)
        val group = this@tree as? ViewGroup ?: return@sequence
        for (i in 0 until group.childCount) yieldAll(group.getChildAt(i).tree())
    }

    private fun HomeWindowDialog.image() = window?.decorView?.tree()?.filterIsInstance<ImageView>()
        ?.firstOrNull { it.contentDescription == service.name }

    private fun View.bounds(): JSONArray {
        val p = IntArray(2)
        getLocationOnScreen(p)
        return JSONArray(listOf(p[0], p[1], p[0] + width, p[1] + height))
    }

    // Read two known marker pixels from the actual ImageView after product rendering.
    // No screen captures, page text, edit contents, hostnames or session material.
    private fun sample(dialog: HomeWindowDialog, event: String) {
        if (dialog !== viewer || !dialog.isShowing) return
        val page = dialog.image() ?: return
        val drawable = page.drawable as? BitmapDrawable ?: return
        val bitmap = drawable.bitmap
        val rect = RectF(drawable.bounds)
        page.imageMatrix.mapRect(rect)
        val p = IntArray(2)
        page.getLocationOnScreen(p)
        rect.offset(p[0].toFloat(), p[1].toFloat())
        fun color(y: Int) = (bitmap.getPixel(bitmap.width / 8, y) and 0xffffff)
            .toString(16).padStart(6, '0')
        val views = dialog.window?.decorView?.tree() ?: return
        val edit = views.filterIsInstance<EditText>().firstOrNull() ?: return
        fun button(id: Int) = views.filterIsInstance<Button>().firstOrNull { it.text.toString() == getString(id) }?.bounds()
        record(event, JSONObject()
            .put("page", JSONArray(listOf(rect.left, rect.top, rect.right, rect.bottom).map { it.roundToInt() }))
            .put("input", edit.bounds()).put("submit", button(R.string.browser_insert))
            .put("close", button(R.string.close)).put("ready", edit.isEnabled)
            .put("topColor", color(bitmap.height / 10)).put("bottomColor", color(bitmap.height * 9 / 10)))
    }

    private fun record(event: String, data: JSONObject = JSONObject()) {
        if (!active) return
        val line = data.put("event", event).put("ms", SystemClock.elapsedRealtime()).toString()
        io.execute {
            val file = File(filesDir, "window-events.jsonl")
            if (file.length() < 256 * 1024) file.appendText(line + "\n")
        }
    }
}
