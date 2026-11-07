@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.app.Application
import android.content.Context
import android.os.Bundle
import android.test.InstrumentationTestRunner
import local.lazywolf.client.storage.ProfileStore
import java.util.UUID

/** Instrumentation runs the real Activity, but never the user's connection store. */
open class LazyWolfTestRunner : InstrumentationTestRunner() {
    override fun newApplication(cl: ClassLoader?, className: String?, context: Context?): Application =
        super.newApplication(javaClass.classLoader, TestApplication::class.java.name, context)

    override fun finish(resultCode: Int, results: Bundle?) {
        val app = targetContext.applicationContext as? TestApplication
        if (app != null) {
            // Tests await their operations before finishing. Cleanup is restricted
            // to the test namespace; never clear app data or default connection.
            app.testStore.delete()
        }
        super.finish(resultCode, results)
    }
}

class TestApplication : LazyWolfApplication() {
    val testStore: ProfileStore by lazy { ProfileStore(this, "test-app-${UUID.randomUUID()}") }
    override fun createProfileStore(): ProfileStore = testStore
}
