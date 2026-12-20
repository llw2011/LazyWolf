package local.lazywolf.client

import android.app.Activity
import android.app.Application
import android.os.Bundle
import android.view.WindowManager

/** Compiled only for the isolated .privacycheck package. No system setting writes. */
class PrivacyAcceptanceApplication : LazyWolfApplication() {
    override fun onCreate() {
        super.onCreate()
        PrivacyAcceptanceScreen.attach(this)
    }
}

internal object PrivacyAcceptanceScreen {
    fun attach(app: Application) {
        require(app.packageName == "local.lazywolf.client.privacycheck")
        app.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            private fun keep(activity: Activity) {
                if (activity is MainActivity || activity is PrivacyAcceptanceActivity || activity is PrivacyNetworkActivity) {
                    activity.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                }
            }
            override fun onActivityCreated(activity: Activity, state: Bundle?) = keep(activity)
            override fun onActivityResumed(activity: Activity) = keep(activity)
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        })
    }
}
