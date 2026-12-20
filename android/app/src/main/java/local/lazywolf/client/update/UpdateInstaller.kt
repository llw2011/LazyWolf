package local.lazywolf.client.update

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import local.lazywolf.client.LazyWolfApplication
import java.io.File
import java.util.UUID

/** One attempt, one system session. Only an explicit, private status receiver
 * holds the mutable callback which PackageInstaller needs to fill in extras. */
internal class UpdateInstaller(private val context: Context) {
    private val installer = context.packageManager.packageInstaller
    private val action = context.packageName + ".UPDATE." + UUID.randomUUID()
    @Volatile private var id = -1
    private var callback: PendingIntent? = null

    fun owns(intent: Intent): Boolean = id >= 0 && intent.action == action &&
        intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1) == id

    fun install(apk: File, release: UpdatePackage, stillOpen: () -> Boolean) {
        check(context.packageManager.canRequestPackageInstalls() && stillOpen())
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(release.size)
            if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
        }
        id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                session.openWrite("base.apk", 0, release.size).use { output ->
                    apk.inputStream().use { input -> release.copyVerified(input, output) }
                    session.fsync(output)
                }
                val status = Intent(context, UpdateInstallReceiver::class.java).setAction(action)
                val flags = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
                val result = PendingIntent.getBroadcast(context, id, status, flags)
                callback = result
                check(stillOpen())
                session.commit(result.intentSender)
            }
        } catch (failure: Exception) {
            abandon()
            throw failure
        }
    }

    fun abandon() {
        val owned = id
        id = -1
        callback?.cancel()
        callback = null
        if (owned >= 0) runCatching { installer.abandonSession(owned) }
    }
}

class UpdateInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        // The dialog, never the receiver, opens the system prompt while visible.
        (context.applicationContext as LazyWolfApplication).updates.onInstallStatus(intent)
    }
}
