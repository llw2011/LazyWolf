package local.lazywolf.client.vpn

/**
 * Bug 6 follow-up: when the app opens and finds the session of a killed
 * (e.g. force-stopped) process, it reconnects by itself only when this app is
 * the always-on VPN with "Block connections without VPN" (lockdown) on, since
 * the phone has no network until the tunnel is back. Otherwise, or when this
 * cannot be determined, the app shows "not connected".
 *
 * MainActivity supplies the facts; this is the decision, kept free of Android
 * types so the offline checks can cover it:
 *  - lockdownSetting: Settings.Secure [LOCKDOWN_SETTING], or null when it could
 *    not be read. The platform writes it as "always-on and lockdown" for the
 *    user's always-on app. It is a hidden key, but AOSP marks it readable for
 *    every target SDK (unlike always_on_vpn_app, readable only up to target 30).
 *  - consented: VpnService.prepare(activity) == null, asked only when lockdown
 *    is on. While an always-on app is set, prepare cannot switch the VPN to
 *    another app, so a null result means this app is that always-on app and
 *    its consent is granted. A null return or an exception means unknown.
 * API level: this is only asked by the dead-process reconcile, which exists
 * only on API 30+ (PreviousProcessExit.MIN_SDK, the single minimum for both):
 * only the exit history there (REASON_USER_REQUESTED) tells a force-stop from
 * a kill whose sticky restart is still pending. API 28/29 are intentionally
 * unhandled (user decision 2026-10-31): no reconcile, no reconnect, and the
 * journal is left untouched. The check below repeats the caller's gate so the
 * decision alone never answers yes below that level.
 */
object DeadSessionReconnect {
    const val LOCKDOWN_SETTING = "always_on_vpn_lockdown"

    fun allowed(sdkInt: Int, lockdownSetting: Int?, consented: () -> Boolean?): Boolean {
        if (sdkInt < PreviousProcessExit.MIN_SDK || lockdownSetting != 1) return false
        return try { consented() == true } catch (_: Exception) { false } catch (_: LinkageError) { false }
    }
}