package local.lazywolf.client.usage

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import local.lazywolf.client.R

/** Ordinary optional notification; never requests permission or opens a window by itself. */
object UsageLimitNotice {
    private const val CHANNEL = "lazywolf.usage"
    private const val NOTICE = 3
    private const val REQUEST_OPEN_USAGE = 3

    /** True means notify returned normally, not that the notification was visually displayed. */
    fun show(context: Context, label: String): Boolean = try {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (!manager.areNotificationsEnabled() ||
            Build.VERSION.SDK_INT >= 33 && context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            false
        } else {
            manager.createNotificationChannel(NotificationChannel(CHANNEL,
                context.getString(R.string.usage_notice_channel), NotificationManager.IMPORTANCE_LOW).apply {
                setSound(null, null)
                enableVibration(false)
                enableLights(false)
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            })
            if (manager.getNotificationChannel(CHANNEL)?.importance == NotificationManager.IMPORTANCE_NONE) {
                false
            } else {
                val open = PendingIntent.getActivity(context, REQUEST_OPEN_USAGE,
                    Intent(context, UsageActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                fun notification(body: String) = Notification.Builder(context, CHANNEL)
                    .setSmallIcon(R.drawable.ic_mark_monochrome)
                    .setContentTitle(context.getString(R.string.usage_notice_title))
                    .setContentText(body)
                    .setContentIntent(open)
                    .setCategory(Notification.CATEGORY_REMINDER)
                    .setOnlyAlertOnce(true)
                    .setAutoCancel(true)
                    .setShowWhen(false)
                val publicNotice = notification(context.getString(R.string.usage_notice_public))
                    .setVisibility(Notification.VISIBILITY_PUBLIC).build()
                val name = label.take(160).replace('\n', ' ').replace('\r', ' ').trim()
                    .ifEmpty { context.getString(R.string.usage_application) }
                manager.notify(NOTICE, notification(context.getString(R.string.usage_notice_body, name))
                    .setVisibility(Notification.VISIBILITY_PRIVATE)
                    .setPublicVersion(publicNotice).build())
                true
            }
        }
    } catch (_: Exception) { false }

    fun cancel(context: Context) {
        try { context.getSystemService(NotificationManager::class.java).cancel(NOTICE) }
        catch (_: Exception) { /* Notification availability must never affect daily-limit controls. */ }
    }
}
