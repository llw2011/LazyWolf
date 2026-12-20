package local.lazywolf.client.scan

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.display.DisplayManager
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.SystemClock
import android.util.Size
import android.view.Surface
import android.view.TextureView
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Camera2 QR input only. The caller validates a result and owns all claim actions. */
internal class QrCameraScanner(
    private val activity: Activity,
    private val preview: TextureView,
    private val onResult: (String) -> Boolean,
    private val onFailure: () -> Unit
) {
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var active: Run? = null
    private val displays = activity.getSystemService(Context.DISPLAY_SERVICE) as DisplayManager
    // A half-turn, or rotation with a square viewfinder, need not resize the texture.
    private val rotationListener = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(displayId: Int) = Unit
        override fun onDisplayRemoved(displayId: Int) = Unit
        override fun onDisplayChanged(displayId: Int) {
            val run = active ?: return
            if (preview.display?.displayId == displayId) transform(run, preview.width, preview.height)
        }
    }

    private class Run {
        val closed = AtomicBoolean(false)
        val pending = AtomicBoolean(false)
        val failing = AtomicBoolean(false)
        val ownsSlot = AtomicBoolean(false)
        val guard = Any()
        val thread = HandlerThread("lazywolf-qr-camera").also { it.start() }
        val handler = Handler(thread.looper)
        val decoder = Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-qr-decode") }
        var opening = false
        var camera: CameraDevice? = null
        var capture: CameraCaptureSession? = null
        var reader: ImageReader? = null
        var surface: Surface? = null
        var previewSize: Size? = null
        var sensorOrientation = 0
        var autofocusMode: Int? = null
        var nextFrameAt = 0L // only the camera callback thread accesses this field
        var slotRetries = 0 // only the main thread accesses this field
    }

    /** Main thread only, after the caller has obtained CAMERA permission. */
    fun start() {
        check(Looper.myLooper() == Looper.getMainLooper())
        stop()
        val run = Run()
        active = run
        displays.registerDisplayListener(rotationListener, main)
        preview.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(surface: SurfaceTexture, width: Int, height: Int) { open(run, surface) }
            override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, width: Int, height: Int) { transform(run, width, height) }
            override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean { if (active === run) fail(run); return true }
            override fun onSurfaceTextureUpdated(surface: SurfaceTexture) { }
        }
        if (preview.isAvailable) preview.surfaceTexture?.let { open(run, it) }
    }

    /** Immediately invalidates callbacks; resource closing is bounded and idempotent. */
    fun stop() {
        check(Looper.myLooper() == Looper.getMainLooper())
        val run = active ?: return
        active = null
        run.closed.set(true)
        displays.unregisterDisplayListener(rotationListener)
        preview.surfaceTextureListener = null
        // The camera callback thread also copies the ImageReader buffer. Close
        // on that same thread so its direct memory cannot be invalidated during
        // a copy; the closed flag above immediately fences all results.
        if (!run.handler.post { closeResources(run) }) closeResources(run)
        // Do not discard an enqueued frame: its finally block clears the copy.
        run.decoder.shutdown()
    }

    private fun closeResources(run: Run) {
        synchronized(run.guard) {
            try { run.capture?.close() } catch (_: Exception) { }
            run.capture = null
            try { run.camera?.close() } catch (_: Exception) { }
            run.camera = null
            try { run.reader?.close() } catch (_: Exception) { }
            run.reader = null
            try { run.surface?.release() } catch (_: Exception) { }
            run.surface = null
            // A pending camera open still needs its terminal callback to close
            // the device. Keep this handler and the single process-wide slot
            // until that callback; never abandon a late-opened camera.
            if (!run.opening) { releaseSlot(run); run.thread.quitSafely() }
        }
    }

    @SuppressLint("MissingPermission")
    private fun open(run: Run, texture: SurfaceTexture) {
        if (active !== run || run.closed.get()) return
        if (activity.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) { fail(run); return }
        try {
            val manager = activity.getSystemService(Context.CAMERA_SERVICE) as CameraManager
            val cameraId = manager.cameraIdList.firstOrNull { id ->
                manager.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
            } ?: run { fail(run); return }
            val characteristics = manager.getCameraCharacteristics(cameraId)
            val afModes = characteristics.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES) ?: intArrayOf()
            run.autofocusMode = when {
                CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE in afModes -> CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE
                CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO in afModes -> CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO
                CaptureRequest.CONTROL_AF_MODE_AUTO in afModes -> CaptureRequest.CONTROL_AF_MODE_AUTO
                else -> null
            }
            val map = characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: run { fail(run); return }
            val size = chooseSize(map.getOutputSizes(ImageFormat.YUV_420_888)) ?: run { fail(run); return }
            val previewSize = chooseSize(map.getOutputSizes(SurfaceTexture::class.java)) ?: run { fail(run); return }
            run.previewSize = previewSize
            run.sensorOrientation = characteristics.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 0
            transform(run, preview.width, preview.height)
            texture.setDefaultBufferSize(previewSize.width, previewSize.height)
            if (run.ownsSlot.get()) return
            if (!cameraSlot.compareAndSet(false, true)) {
                // An immediately preceding scanner can still be closing. Wait
                // briefly without ever reopening over an unconfirmed owner.
                if (run.slotRetries++ < MAX_SLOT_RETRIES) {
                    main.postDelayed({
                        if (active === run && !run.closed.get()) preview.surfaceTexture?.let { open(run, it) }
                    }, SLOT_RETRY_MS)
                } else fail(run)
                return
            }
            run.ownsSlot.set(true)
            val surface = Surface(texture)
            synchronized(run.guard) {
                if (run.closed.get()) { surface.release(); releaseSlot(run); return }
                run.surface = surface
            }
            val reader = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
            synchronized(run.guard) {
                if (run.closed.get()) { reader.close(); return }
                run.reader = reader
                run.opening = true
            }
            reader.setOnImageAvailableListener({ source -> readFrame(run, source) }, run.handler)
            manager.openCamera(cameraId, object : CameraDevice.StateCallback() {
                override fun onOpened(device: CameraDevice) {
                    synchronized(run.guard) {
                        run.opening = false
                        if (run.closed.get()) { device.close(); releaseSlot(run); run.thread.quitSafely(); return }
                        run.camera = device
                    }
                    configure(run, device, surface, reader)
                }
                override fun onDisconnected(device: CameraDevice) { device.close(); terminalOpen(run); fail(run) }
                override fun onError(device: CameraDevice, error: Int) { device.close(); terminalOpen(run); fail(run) }
            }, run.handler)
        } catch (_: Exception) {
            terminalOpen(run)
            fail(run)
        }
    }

    private fun terminalOpen(run: Run) {
        synchronized(run.guard) {
            run.opening = false
            releaseSlot(run)
            if (run.closed.get()) run.thread.quitSafely()
        }
    }

    @Suppress("DEPRECATION")
    private fun configure(run: Run, device: CameraDevice, surface: Surface, reader: ImageReader) {
        if (run.closed.get()) return
        try {
            val request = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                addTarget(surface)
                addTarget(reader.surface)
                run.autofocusMode?.let { set(CaptureRequest.CONTROL_AF_MODE, it) }
            }.build()
            device.createCaptureSession(listOf(surface, reader.surface), object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(capture: CameraCaptureSession) {
                    synchronized(run.guard) {
                        if (run.closed.get()) { capture.close(); return }
                        run.capture = capture
                    }
                    try {
                        if (run.autofocusMode == CaptureRequest.CONTROL_AF_MODE_AUTO) {
                            val focus = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                                addTarget(surface)
                                addTarget(reader.surface)
                                set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_AUTO)
                                set(CaptureRequest.CONTROL_AF_TRIGGER, CaptureRequest.CONTROL_AF_TRIGGER_START)
                            }.build()
                            capture.capture(focus, null, run.handler)
                        }
                        capture.setRepeatingRequest(request, null, run.handler)
                    } catch (_: Exception) { fail(run) }
                }
                override fun onConfigureFailed(capture: CameraCaptureSession) { capture.close(); fail(run) }
            }, run.handler)
        } catch (_: Exception) { fail(run) }
    }

    private fun readFrame(run: Run, reader: ImageReader) {
        val image = try { reader.acquireLatestImage() } catch (_: Exception) { null } ?: return
        var frame: ByteArray? = null
        var width = 0
        var height = 0
        try {
            val now = SystemClock.elapsedRealtime()
            if (run.closed.get() || now < run.nextFrameAt || !run.pending.compareAndSet(false, true)) return
            run.nextFrameAt = now + FRAME_INTERVAL_MS
            width = image.width
            height = image.height
            val plane = image.planes.firstOrNull()
            if (plane != null) frame = QrLuminance.copy(plane.buffer, width, height, plane.rowStride, plane.pixelStride)
        } catch (_: Exception) { }
        finally { try { image.close() } catch (_: Exception) { } }
        val bytes = frame
        if (bytes == null) { run.pending.set(false); return }
        try {
            run.decoder.execute {
                try {
                    if (run.closed.get()) return@execute
                    val text = QrDecoder.decode(bytes, width, height)
                    if (text == null) { run.pending.set(false); return@execute }
                    main.post {
                        if (active !== run || run.closed.get()) return@post
                        try {
                            val accepted = try { onResult(text) } catch (_: Exception) { fail(run); false }
                            if (accepted && active === run) stop()
                        } finally { run.pending.set(false) }
                    }
                } catch (_: Exception) { run.pending.set(false) }
                finally { bytes.fill(0) }
            }
        } catch (_: Exception) { bytes.fill(0); run.pending.set(false) }
    }

    private fun fail(run: Run) {
        if (!run.failing.compareAndSet(false, true)) return
        main.post {
            if (active !== run || run.closed.get()) return@post
            stop()
            onFailure()
        }
    }

    /** Rotate a back-camera sensor to the current display and center-crop without distortion. */
    private fun transform(run: Run, width: Int, height: Int) {
        val size = run.previewSize ?: return
        if (active !== run || run.closed.get() || width <= 0 || height <= 0) return
        val displayDegrees = when (preview.display?.rotation) {
            Surface.ROTATION_90 -> 90
            Surface.ROTATION_180 -> 180
            Surface.ROTATION_270 -> 270
            else -> 0
        }
        val crop = PreviewTransform(size.width, size.height, run.sensorOrientation, displayDegrees, width, height)
        val matrix = Matrix().apply {
            setScale(crop.scaleX, crop.scaleY, width / 2f, height / 2f)
            postRotate(crop.rotation, width / 2f, height / 2f)
        }
        preview.setTransform(matrix)
    }

    private fun chooseSize(sizes: Array<Size>?): Size? = sizes?.filter {
        it.width > 0 && it.height > 0 && it.width.toLong() * it.height <= 1280L * 960L
    }?.maxByOrNull { it.width.toLong() * it.height }

    private fun releaseSlot(run: Run) {
        if (run.ownsSlot.compareAndSet(true, false)) cameraSlot.set(false)
    }

    private companion object {
        const val FRAME_INTERVAL_MS = 300L
        const val SLOT_RETRY_MS = 200L
        const val MAX_SLOT_RETRIES = 5
        val cameraSlot = AtomicBoolean(false)
    }
}
