@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.test.InstrumentationTestCase
import android.view.View
import android.widget.TextView

class ServiceCatalogViewTest : InstrumentationTestCase() {
    fun testWebRowsOpenOnTapAndCopyOnLongPress() {
        instrumentation.runOnMainSync {
            val view = ServiceCatalogView(instrumentation.targetContext)
            var opened: String? = null
            var copied: String? = null
            view.onOpen = { opened = it.destination }
            view.onCopy = { copied = it.destination }
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY,
                listOf(ServiceCatalogCoordinator.Service("svc_0123456789abcdef", "家庭网页", "10.66.67.2", 80, "tcp"))))
            val row = view.findViewById<View>(R.id.catalog_service_row)
            assertTrue(row.performClick())
            assertEquals("10.66.67.2:80", opened)
            assertNull(copied)
            assertTrue(row.performLongClick())
            assertEquals("10.66.67.2:80", copied)
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.ERROR, errorCode = "catalog_auth"))
            assertNull(view.findViewById<View>(R.id.catalog_service_row))
        }
    }

    fun testOnlyCurrentRowsCanBeCopiedAndFailuresDoNotKeepOldServices() {
        instrumentation.runOnMainSync {
            val view = ServiceCatalogView(instrumentation.targetContext)
            var copied: String? = null
            var retries = 0
            view.onCopy = { copied = it.destination }
            view.onRetry = { retries++ }
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY,
                listOf(ServiceCatalogCoordinator.Service("svc_0123456789abcdef", "家中电脑", "10.66.67.2", 3389, "tcp"))))
            assertTrue(view.findViewById<View>(R.id.catalog_service_row).performClick())
            assertEquals("10.66.67.2:3389", copied)
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.ERROR, errorCode = "catalog_unavailable"))
            assertNull("failed refresh retained a service action", view.findViewById<View>(R.id.catalog_service_row))
            assertEquals(view.context.getString(R.string.catalog_unavailable), view.findViewById<TextView>(R.id.catalog_message).text.toString())
            assertTrue(view.findViewById<View>(R.id.catalog_retry).performClick())
            assertEquals(1, retries)
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY))
            assertEquals(view.context.getString(R.string.catalog_empty), view.findViewById<TextView>(R.id.catalog_message).text.toString())
            assertNull(view.findViewById<View>(R.id.catalog_service_row))
            assertNull(view.findViewById<View>(R.id.catalog_retry))
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.ERROR, errorCode = "catalog_auth"))
            assertNull(view.findViewById<View>(R.id.catalog_retry))
            assertNull(view.findViewById<View>(R.id.catalog_service_row))
        }
    }
}
