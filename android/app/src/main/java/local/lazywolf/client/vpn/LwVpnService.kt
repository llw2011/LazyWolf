package local.lazywolf.client.vpn

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.res.Configuration
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.provider.Settings
import android.system.OsConstants
import android.util.Log
import android.widget.Toast
import local.lazywolf.client.LazyWolfApplication
import local.lazywolf.client.MainActivity
import local.lazywolf.client.R
import local.lazywolf.client.filter.AppFilterStore
import local.lazywolf.client.filter.PrivacyBlockHits
import local.lazywolf.client.vpn.filter.FilterSession
import java.io.Closeable
import java.io.FileDescriptor
import java.io.PrintWriter
import java.util.UUID

/** Android interface and notification ownership; native/key work is in VpnController. */
class LwVpnService : VpnService(), VpnHost, TunResourceOwner, FilterPolicyHost {
    private val main = Handler(Looper.getMainLooper())
    private val revocations = RevocationFence()
    private lateinit var controller: VpnController
    private lateinit var notifications: NotificationManager
    private var foreground = false
    private var provisionalForeground = false
    private var displayedState = VpnState(VpnState.Phase.STARTING)
    @Volatile private var finished = false
    @Volatile private var destroyed = false
    private var lastStartId = 0
    // PendingIntent identity includes the action, so an older notification
    // cannot be silently updated to target a replacement lease.
    private val stopEpoch = UUID.randomUUID().toString()
    private var stopLease: Long? = null
    private var stopIntent: PendingIntent? = null
    // Whether the last built connection notification offered Disconnect.
    private var stopActionShown = false
    private var alwaysOnObserver: ContentObserver? = null
    private var watchingPackages = false
    private val packageChanges = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            filterAttempt?.packageChanged(intent.getIntExtra(Intent.EXTRA_UID, -1), intent.data?.schemeSpecificPart)
        }
    }

    // Controller calls TUN/network methods on its single worker. Volatile also
    // makes the main-thread lifecycle reset visible without exposing descriptors.
    @Volatile private var established = false
    @Volatile private var underlying: Array<Network>? = null
    @Volatile private var liveFilter: FilterSession? = null
    @Volatile private var tunFilterEnabled = false
    @Volatile private var tunResolverDns = false
    @Volatile private var filterAttempt: PrivacyBlockHits.Session? = null
    private var nextTunResource: Closeable? = null // controller worker only

    override fun onCreate() {
        super.onCreate()
        controller = (application as LazyWolfApplication).vpn
        notifications = getSystemService(NotificationManager::class.java)
        updateNotificationChannel()
        observeAlwaysOnSetting()
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        try {
            if (Build.VERSION.SDK_INT >= 33) registerReceiver(packageChanges, filter, Context.RECEIVER_NOT_EXPORTED)
            else registerReceiver(packageChanges, filter)
            watchingPackages = true
        } catch (_: RuntimeException) {
            // Keep filtering. Without invalidation we cannot safely display cached hits.
        }
    }

    /**
     * Turning always-on on or off for an already-established session sends no
     * start command and no state change. The settings write is only a hint to
     * ask again through the controller, the same isAlwaysOn() source the app
     * uses; the app screen and any refused Disconnect also re-check it.
     */
    private fun observeAlwaysOnSetting() {
        if (Build.VERSION.SDK_INT < 29) return
        val observer = object : ContentObserver(main) {
            override fun onChange(selfChange: Boolean) {
                if (!destroyed && !finished) controller.systemAlwaysOnConfirmed()
            }
        }
        try {
            contentResolver.registerContentObserver(Settings.Secure.getUriFor(ALWAYS_ON_SETTING), false, observer)
            alwaysOnObserver = observer
        } catch (_: Exception) {
            // Without the hint the notification is corrected on the next check.
        }
    }

    /** Re-renders the notification when its Disconnect action disagrees with [confirmed]. */
    internal fun alwaysOnChecked(confirmed: Boolean) {
        if (destroyed || finished || !foreground || provisionalForeground) return
        if ((stopIntent != null && !confirmed) == stopActionShown) return
        try {
            notifications.notify(NOTIFICATION, notification(displayedState, alwaysOn = confirmed))
        } catch (_: Exception) {
            // Notification display is optional; the controller still refuses the stop.
        }
    }

    private fun updateNotificationChannel() {
        notifications.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_LOW).apply {
            setShowBadge(false)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        })
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        try {
            updateNotificationChannel()
            if (foreground && !finished && !destroyed) {
                notifications.notify(NOTIFICATION, notification(displayedState, !provisionalForeground))
            }
        } catch (_: Exception) {
            // A language refresh must not alter VPN state if notifications are unavailable.
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        when (val action = intent?.action) {
            ACTION_DISCONNECT -> return handleDisconnect(action, startId)
            null, ACTION_CONNECT, SERVICE_INTERFACE -> {
                val appAction = intent?.action == ACTION_CONNECT
                // Only the platform can deliver SERVICE_INTERFACE (it holds
                // BIND_VPN_SERVICE): always-on or boot start chosen by the user.
                // A null intent is a sticky restart and keeps journal gating.
                val systemAlwaysOn = intent?.action == SERVICE_INTERFACE
                val hasProcess = appAction && intent!!.hasExtra(EXTRA_PROCESS)
                val hasSequence = appAction && intent!!.hasExtra(EXTRA_SEQUENCE)
                val process = if (hasProcess) intent!!.getStringExtra(EXTRA_PROCESS) else null
                val sequence = if (hasSequence) intent!!.getLongExtra(EXTRA_SEQUENCE, -1) else -1
                val malformed = hasProcess != hasSequence || (hasProcess && (process.isNullOrBlank() || process.length > 64 || sequence <= 0))
                val command = if (hasProcess && !malformed) AppStartCommand(process!!, sequence) else null
                if (malformed || !controller.acceptsStartCommand(command, appAction, systemAlwaysOn)) {
                    // Always-on with lockdown leaves the phone offline here;
                    // only the user can confirm the intended connection.
                    if (systemAlwaysOn && controller.desiredStateUncertain()) notifyStateUnknown()
                    return rejectStart(startId)
                }
                clearStateUnknown()
                val compatibleDelivery = !appAction || command == null || !controller.isCurrentProcessCommand(command)
                val retainForEdit = compatibleDelivery && controller.canRetainEditStart()
                finished = false
                // Only a user action in the Activity calls prepare(). That
                // call may switch away another pre-consented VPN, so a service
                // restart must not use it as an ownership probe. establish()
                // below asks the platform to enforce current preparation.
                try {
                    // A duplicate delivery to an existing foreground service
                    // must not replace its current status with STARTING.
                    if (!foreground || provisionalForeground || retainForEdit) promoteForeground(provisional = retainForEdit)
                } catch (_: Exception) {
                    if (!retainForEdit || !controller.failRetainedEditForeground(this)) {
                        controller.fail(this, "vpn_foreground")
                    }
                    finish()
                    return START_NOT_STICKY
                }
                if (systemAlwaysOn) {
                    // The platform prepared this package again before sending
                    // SERVICE_INTERFACE, possibly to this instance while its
                    // revoked session is still stopping.
                    revocations.rearm()
                    controller.startSystemAlwaysOn(this, ::bindLease)
                } else {
                    // This process's own Connect: the Activity ran prepare() for
                    // it, and it may reach this instance after its session was
                    // revoked (when stopSelfResult was refused for a newer start).
                    if (!compatibleDelivery) revocations.rearm()
                    controller.start(this, ::bindLease, compatibleDelivery)
                }
                return START_STICKY
            }
            else -> {
                if (action.startsWith("$ACTION_DISCONNECT.")) return handleDisconnect(action, startId)
                retireUnownedDelivery(startId)
                return if (controller.keepStickyAfterRejectedStart()) START_STICKY else START_NOT_STICKY
            }
        }
    }

    /**
     * Separate from the foreground notification so that retiring the rejected
     * delivery does not remove it. Without notification permission on
     * Android 13+ this is skipped; the app still shows the error when opened.
     */
    private fun notifyStateUnknown() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            Log.i(TAG, "System start rejected: connection state unknown; notification permission not granted")
            return
        }
        try {
            val text = getString(R.string.notification_state_unknown)
            notifications.notify(NOTIFICATION_STATE_UNKNOWN, Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_mark_monochrome)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setContentIntent(openAppIntent())
                .setCategory(Notification.CATEGORY_STATUS)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setAutoCancel(true)
                .build())
        } catch (_: Exception) {
            Log.w(TAG, "System start rejected: connection state unknown; notification unavailable")
        }
    }

    private fun clearStateUnknown() {
        try { notifications.cancel(NOTIFICATION_STATE_UNKNOWN) } catch (_: Exception) { /* nothing was shown */ }
    }

    private fun stopAction(lease: Long) = "$ACTION_DISCONNECT.$stopEpoch.$lease"

    /** Only the current host's current lease can consume a stop action. */
    private fun handleDisconnect(action: String, startId: Int): Int {
        val lease = stopLease
        if (lease != null && action == stopAction(lease) && !controller.disconnectHostIfOwned(this, lease) &&
            controller.ownsHostLease(this, lease) && controller.systemAlwaysOnConfirmed()) {
            // Same rule as the app button. The refusal has already removed the
            // stale action; nothing was recorded and the tunnel stays up.
            try {
                Toast.makeText(this, R.string.notification_disconnect_always_on, Toast.LENGTH_LONG).show()
            } catch (_: Exception) {
            }
        }
        // This includes legacy actions without a lease: they cannot stop a
        // new session but still need to retire a genuinely unowned delivery.
        retireUnownedDelivery(startId)
        return if (controller.keepStickyAfterRejectedStart()) START_STICKY else START_NOT_STICKY
    }

    private fun bindLease(lease: Long) {
        revocations.bind(lease)
        // An early Binder revoke has no lease to post. Once an edit-retained
        // start is bound, deliver it synchronously before the edit can finish.
        // Do not reenter normal startReady: its worker guard handles revocation.
        if (revocations.recorded() == lease && controller.revokeRetainedIfOwned(this, lease)) return
        // Settings-edit retention binds the fence before it owns a session.
        // Its provisional notification must not offer an unowned stop action.
        if (!controller.ownsHostLease(this, lease) || stopLease == lease) return
        clearStopAction()
        try {
            stopIntent = PendingIntent.getService(this, REQUEST_STOP,
                Intent(this, LwVpnService::class.java).setAction(stopAction(lease)),
                PendingIntent.FLAG_IMMUTABLE)
            stopLease = lease
            notifyState(VpnState(VpnState.Phase.STARTING))
        } catch (_: Exception) {
            // A notification failure must not crash startup or leave an old
            // action authorized. The app remains usable from its main screen.
            clearStopAction()
        }
    }

    private fun clearStopAction() {
        try { stopIntent?.cancel() } catch (_: Exception) { /* stale actions still fail lease checks */ }
        stopIntent = null
        stopLease = null
    }

    private fun promoteForeground(provisional: Boolean = false) {
        displayedState = VpnState(VpnState.Phase.STARTING)
        val notification = notification(displayedState, !provisional)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIFICATION, notification)
        }
        foreground = true
        provisionalForeground = provisional
    }

    /** Ignore one delivery without stopping an active or pending newer request. */
    private fun rejectStart(startId: Int): Int {
        if (foreground) {
            val keep = controller.keepStickyAfterRejectedStart()
            if (!keep) retireUnownedDelivery(startId)
            return if (keep) START_STICKY else START_NOT_STICKY
        }
        try {
            // Even a rejected startForegroundService delivery has a deadline.
            // This delivery does not own the pending request. Its temporary
            // foreground notification must not offer an unowned stop action.
            promoteForeground(provisional = true)
        } catch (_: Exception) {
            // Stop this delivery even when promotion failed. If it was the
            // newest registered start, stopping it can also retire an earlier
            // pending app command; complete that command rather than waiting
            // forever for a delivery the platform may no longer send.
            val stopped = stopSelfResult(startId)
            if (stopped && controller.awaitingAppStart()) controller.fail(this, "vpn_foreground")
            return if (!stopped && controller.keepStickyAfterRejectedStart()) START_STICKY else START_NOT_STICKY
        }
        val keep = controller.keepStickyAfterRejectedStart()
        if (!keep) retireUnownedDelivery(startId)
        return if (keep) START_STICKY else START_NOT_STICKY
    }

    /** Retire only a delivery that no active or stopping controller host owns. */
    private fun retireUnownedDelivery(startId: Int) {
        if (controller.hasServiceHost() || controller.keepStickyAfterRejectedStart()) return
        if (stopSelfResult(startId)) {
            finished = true
            foreground = false
            provisionalForeground = false
            established = false
            clearStopAction()
            stopForeground(STOP_FOREGROUND_REMOVE)
            if (controller.awaitingAppStart()) controller.fail(this, "vpn_foreground")
        }
    }

    override fun isRecoveryAllowed(): Boolean = !destroyed && !finished && revocations.allowsRecovery()

    /** A false result is not proof that always-on is disabled. */
    internal fun systemAlwaysOnConfirmed(): Boolean =
        if (Build.VERSION.SDK_INT < 29 || !established || destroyed) false
        else try { isAlwaysOn } catch (_: Exception) { false } catch (_: LinkageError) { false }

    override fun hasRecordedRevocation(lease: Long): Boolean = revocations.recorded() == lease

    override fun openTun(plan: TunPlan): ParcelFileDescriptor? {
        check(Looper.myLooper() != Looper.getMainLooper())
        if (!isRecoveryAllowed()) return null
        check(liveFilter == null && nextTunResource == null)
        val store = AppFilterStore(this)
        val settings = store.read()
        val policy = store.policyFor(settings)
        tunFilterEnabled = settings.enabled
        tunResolverDns = settings.enabled && policy.allowsResolverDns
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setConfigureIntent(openAppIntent())
            .setMtu(plan.mtu)
            .addAddress(plan.address, plan.prefixLength)
            .setBlocking(false)
            .setUnderlyingNetworks(underlying?.copyOf())
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(true)
        if (!settings.enabled) {
            builder.addDisallowedApplication(packageName).allowFamily(OsConstants.AF_INET6)
            plan.routes.forEach { builder.addRoute(it.address, it.prefixLength) }
            return builder.establish().also { established = it != null }
        }
        if (Build.VERSION.SDK_INT < 29) throw VpnPlanException("vpn_filter")
        // The app UID must also participate for kernel TCP return traffic. Its own
        // Internet and WireGuard sockets select the physical network separately.
        // No IPv6 address, route, allowFamily or allowBypass: v6 is blocked by Android.
        builder.addRoute("0.0.0.0", 0).addDnsServer(FilterSession.DNS_ADDRESS)
        val realTun = builder.establish() ?: return null
        val attempt = PrivacyBlockHits.Session(policy)
        filterAttempt = attempt
        try {
            val filter = FilterSession.start(this, realTun, plan, { attempt.policy.allows(it) },
                policy.allowsResolverDns, { attempt.policy.privacyAllows(it) },
                settings.blockedDomains, outboundAdmission = attempt::admitsOutbound) {
                attempt.close()
                main.post {
                    if (filterAttempt === attempt && isRecoveryAllowed()) controller.fail(this, "vpn_filter")
                }
            }
            liveFilter = filter
            nextTunResource = Closeable {
                attempt.close()
                if (filterAttempt === attempt) filterAttempt = null
                filter.close()
                if (liveFilter === filter) liveFilter = null
            }
            return filter.takeWorkerFd().also {
                established = true
                if (watchingPackages && isRecoveryAllowed()) attempt.activate()
            }
        } catch (e: Throwable) {
            attempt.close()
            filterAttempt = null
            throw e
        }
    }

    override fun takeTunResource(): Closeable? = nextTunResource.also { nextTunResource = null }

    override fun dump(fd: FileDescriptor, writer: PrintWriter, args: Array<out String>) {
        super.dump(fd, writer, args)
        writer.println("appFilter=" + (liveFilter?.summary() ?: "inactive"))
    }

    override fun createNetworkWatcher(listener: (NetworkSnapshot) -> Unit): StartableNetworkWatcher =
        NetWatcher(this, listener)

    override fun setUnderlying(networks: Array<Network>?) {
        check(Looper.myLooper() != Looper.getMainLooper())
        // The passive watcher reports null (follow the system's route). Do
        // not call the platform again when nothing changed: the old TUN may
        // already have closed before its startup-failure event is delivered.
        if (underlying == null && networks == null) return
        underlying = networks?.copyOf()
        if (established && !setUnderlyingNetworks(underlying)) {
            throw IllegalStateException("VPN network is unavailable")
        }
    }

    override fun applySavedFilter(): Boolean {
        check(Looper.myLooper() != Looper.getMainLooper())
        if (!established) return false
        val store = AppFilterStore(this)
        val settings = store.read()
        if (settings.enabled != tunFilterEnabled) return false
        if (!settings.enabled) return true
        val policy = store.policyFor(settings)
        if (policy.allowsResolverDns != tunResolverDns) return false
        val attempt = filterAttempt ?: return false
        return try {
            val filter = liveFilter ?: return false
            attempt.replace(policy)
            filter.applyPolicy(settings.blockedDomains)
            true
        } catch (_: Exception) {
            attempt.close()
            false
        }
    }

    override fun notifyState(state: VpnState) {
        check(Looper.myLooper() == Looper.getMainLooper())
        if (destroyed || finished || !foreground) return
        displayedState = state
        try {
            notifications.notify(NOTIFICATION, notification(state))
            provisionalForeground = false
        } catch (_: SecurityException) {
            // Android 13+ lets a user deny notification display while an FGS
            // remains active in the task manager. Do not tear down their VPN.
        }
    }

    override fun finish() {
        check(Looper.myLooper() == Looper.getMainLooper())
        if (destroyed || finished) return
        filterAttempt?.close()
        established = false
        // A newer start may already be registered but not yet delivered.
        // Do not remove its foreground notification when the platform says
        // that this start id is no longer the latest one.
        if (stopSelfResult(lastStartId)) {
            finished = true
            foreground = false
            provisionalForeground = false
            clearStopAction()
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    override fun systemStartAbandoned() {
        check(Looper.myLooper() == Looper.getMainLooper())
        notifyStateUnknown()
    }

    override fun onRevoke() {
        // Framework documentation explicitly permits a Binder/background thread.
        val lease = revocations.capture()
        main.post { controller.platformRevoked(this, lease) }
    }

    override fun onDestroy() {
        destroyed = true
        filterAttempt?.close()
        if (watchingPackages) unregisterReceiver(packageChanges)
        established = false
        clearStopAction()
        alwaysOnObserver?.let { try { contentResolver.unregisterContentObserver(it) } catch (_: Exception) { } }
        alwaysOnObserver = null
        val revoked = revocations.recorded()
        val retainedRevoked = revoked != null && controller.revokeRetainedIfOwned(this, revoked)
        controller.discardDeferredStart(this)
        if (!retainedRevoked && (revoked == null || !controller.revokeIfOwned(this, revoked))) controller.stop(this)
        super.onDestroy()
    }

    private fun notification(state: VpnState, allowStop: Boolean = true, alwaysOn: Boolean? = null): Notification {
        val text = when (state.phase) {
            VpnState.Phase.STOPPED -> getString(R.string.notification_stopped)
            VpnState.Phase.STARTING, VpnState.Phase.CONNECTING -> getString(R.string.vpn_connecting)
            VpnState.Phase.WAITING_NETWORK -> getString(R.string.notification_waiting_network)
            VpnState.Phase.CONNECTED -> getString(R.string.vpn_connected)
            VpnState.Phase.STOPPING -> getString(R.string.vpn_disconnecting)
            VpnState.Phase.ERROR -> getString(R.string.notification_error)
        }
        val builder = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_mark_monochrome)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(openAppIntent())
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
        val stop = stopIntent
        stopActionShown = allowStop && stop != null && !(alwaysOn ?: systemAlwaysOnConfirmed())
        if (stopActionShown && stop != null) {
            builder.addAction(Notification.Action.Builder(null, getString(R.string.disconnect), stop).build())
        }
        if (Build.VERSION.SDK_INT >= 31) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }

    private fun openAppIntent(): PendingIntent = PendingIntent.getActivity(this, REQUEST_OPEN,
        Intent(this, MainActivity::class.java).setAction(Intent.ACTION_MAIN)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)

    companion object {
        const val ACTION_CONNECT = "local.lazywolf.client.CONNECT"
        const val ACTION_DISCONNECT = "local.lazywolf.client.DISCONNECT"
        const val EXTRA_PROCESS = "local.lazywolf.client.START_PROCESS"
        const val EXTRA_SEQUENCE = "local.lazywolf.client.START_SEQUENCE"
        private const val CHANNEL = "lazywolf.connection"
        private const val NOTIFICATION = 1
        private const val NOTIFICATION_STATE_UNKNOWN = 2
        private const val TAG = "LazyWolf"
        private const val REQUEST_OPEN = 1
        private const val REQUEST_STOP = 2
        // Settings.Secure.ALWAYS_ON_VPN_APP is hidden; used only as a change hint.
        private const val ALWAYS_ON_SETTING = "always_on_vpn_app"
    }
}
