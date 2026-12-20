package local.lazywolf.client.update

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import local.lazywolf.client.R
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.go.lwmobile.AppUpdater
import local.lazywolf.go.lwmobile.Lwmobile
import local.lazywolf.go.lwmobile.UpdateProgress
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

internal sealed interface UpdateState {
    data object Checking : UpdateState
    data class Offer(val release: UpdatePackage) : UpdateState
    data class Downloading(val percent: Int) : UpdateState
    data object Verifying : UpdateState
    data class Ready(val release: UpdatePackage) : UpdateState
    data object Installing : UpdateState
    data class Confirm(val intent: Intent) : UpdateState
    data class Result(val message: Int, val retry: Boolean = false) : UpdateState
}

/** Survives rotation and the system permission prompt. No VPN start, profile
 * mutation, periodic work or installer launches from a background receiver. */
internal class ClientUpdates(private val app: Context, private val store: ProfileStore) {
    private val worker = Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-update") }
    private val main = Handler(Looper.getMainLooper())
    private var listener: ((UpdateState) -> Unit)? = null
    private var state: UpdateState = UpdateState.Checking
    @Volatile private var attempt: Attempt? = null

    fun observe(render: (UpdateState) -> Unit) {
        listener = render
        if (attempt == null) checkForUpdates() else render(state)
    }

    fun detach(render: (UpdateState) -> Unit) {
        if (listener === render) listener = null
    }

    private fun emit(next: UpdateState) {
        state = next
        listener?.invoke(next)
    }

    fun close() {
        val old = attempt ?: return
        attempt = null
        state = UpdateState.Checking
        // A blocked native read cannot share the cancellation queue.
        old.native.getAndSet(null)?.let { updater ->
            Thread({ runCatching { updater.close() } }, "lazywolf-cancel-update").start()
        }
        worker.execute {
            old.installer.abandon()
            old.cleanup()
        }
    }

    fun checkForUpdates() {
        close()
        val current = Attempt()
        attempt = current
        emit(UpdateState.Checking)
        current.runWork(R.string.update_check_failed) {
            cleanup()
            val saved = store.load()
            when {
                saved == null -> publish(UpdateState.Result(R.string.update_need_invite))
                saved.catalogVersion != 1 -> publish(UpdateState.Result(R.string.update_unsupported))
                "arm64-v8a" !in Build.SUPPORTED_ABIS -> publish(UpdateState.Result(R.string.update_unsupported))
                else -> {
                    profile = saved.profileJson
                    @Suppress("DEPRECATION")
                    val installed = app.packageManager.getPackageInfo(app.packageName, 0)
                    val release = try {
                        authenticated { UpdatePackage.parse(it.check()) }
                    } catch (_: UnsupportedUpdate) {
                        publish(UpdateState.Result(R.string.update_incompatible))
                        return@runWork
                    }
                    publish(if (release != null && release.code > installed.longVersionCode)
                        UpdateState.Offer(release) else UpdateState.Result(R.string.update_latest))
                }
            }
        }
    }

    fun download() {
        val release = (state as? UpdateState.Offer)?.release ?: return
        val current = attempt ?: return
        emit(UpdateState.Downloading(0))
        current.runWork(R.string.update_download_failed) {
            require(directory.isDirectory || directory.mkdir())
            require(directory.canonicalFile == directory)
            authenticated { updater ->
                // The operator might have changed the release since the offer.
                require(UpdatePackage.parse(updater.check()) == release)
                var last = 0
                val path = updater.download(directory.path, object : UpdateProgress {
                    override fun onProgress(received: Long, total: Long) {
                        if (total != release.size || received !in 0..total) return
                        val value = release.percent(received, total)
                        if (value > last) {
                            last = value
                            publish(UpdateState.Downloading(value))
                        }
                    }
                })
                val file = File(path)
                require(file.canonicalFile == file && file.parentFile == directory && file.isFile)
                apk = file
            }
            publish(UpdateState.Verifying)
            try {
                release.verify(app, apk)
                publish(UpdateState.Ready(release))
            } catch (_: Exception) {
                apk.delete()
                publish(UpdateState.Result(R.string.update_invalid, true))
            }
        }
    }

    fun install() {
        val release = (state as? UpdateState.Ready)?.release ?: return
        val current = attempt ?: return
        emit(UpdateState.Installing)
        current.runWork(R.string.update_install_failed) {
            try {
                require(store.load()?.profileJson == profile)
                installer.install(apk, release) { attempt === current }
            } finally { cleanup() }
        }
    }

    fun onInstallStatus(intent: Intent) {
        val current = attempt ?: return
        if (!current.installer.owns(intent) || (state != UpdateState.Installing && state !is UpdateState.Confirm)) return
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                if (state is UpdateState.Confirm) return
                @Suppress("DEPRECATION")
                val prompt = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                @Suppress("DEPRECATION")
                val system = prompt?.let { app.packageManager.resolveActivity(it, PackageManager.MATCH_SYSTEM_ONLY) }
                if (prompt != null && system != null) {
                    prompt.setClassName(system.activityInfo.packageName, system.activityInfo.name)
                    emit(UpdateState.Confirm(prompt))
                } else confirmationFailed()
            }
            PackageInstaller.STATUS_SUCCESS -> emit(UpdateState.Result(R.string.update_success))
            PackageInstaller.STATUS_FAILURE_ABORTED -> emit(UpdateState.Result(R.string.update_cancelled, true))
            else -> emit(UpdateState.Result(R.string.update_install_failed, true))
        }
    }

    fun confirmationOpened() { emit(UpdateState.Installing) }
    fun confirmationFailed() {
        attempt?.let { worker.execute { it.installer.abandon() } }
        emit(UpdateState.Result(R.string.update_install_failed, true))
    }

    private inner class Attempt {
        val installer = UpdateInstaller(app)
        val native = AtomicReference<AppUpdater?>()
        val directory by lazy { File(app.cacheDir.canonicalFile, "lazywolf-updates") }
        lateinit var apk: File
        lateinit var profile: String

        fun cleanup() {
            // The sole serial worker owns this private directory. Also catch
            // partial files left by a killed process, without following links.
            runCatching {
                if (directory.canonicalFile == directory) {
                    directory.listFiles()?.forEach {
                        if (it.name.startsWith("lazywolf-") && it.isFile) it.delete()
                    }
                }
            }
        }

        fun runWork(failure: Int, block: Attempt.() -> Unit) {
            worker.execute {
                if (attempt !== this) return@execute
                try { block() }
                catch (_: Exception) { cleanup(); publish(UpdateState.Result(failure, true)) }
                catch (_: LinkageError) { cleanup(); publish(UpdateState.Result(R.string.update_unsupported)) }
            }
        }

        fun publish(next: UpdateState) {
            main.post { if (attempt === this) emit(next) }
        }

        fun <T> authenticated(block: (AppUpdater) -> T): T {
            val key = store.openCatalogKey(profile)
            val updater = try { Lwmobile.newAppUpdater(profile, key) } finally { key.fill(0) }
            native.set(updater)
            try {
                check(attempt === this)
                return block(updater)
            } finally { native.getAndSet(null)?.close() }
        }
    }
}
