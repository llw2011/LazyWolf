@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.test.InstrumentationTestCase
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import local.lazywolf.client.vpn.VpnDetails

class ConnectionDetailsViewTest : InstrumentationTestCase() {
    fun testLiveStatisticsUpdateExistingReadOnlyFields() {
        var thrown: Throwable? = null
        instrumentation.runOnMainSync {
            try {
                val view = ConnectionDetailsView(instrumentation.targetContext, "Test phone", "127.0.0.1:51820", "10.66.66.20/32")
                val traffic = view.findViewById<TextView>(R.id.details_traffic)
                val endpoint = view.findViewById<TextView>(R.id.details_endpoint)
                assertEquals(view.context.getString(R.string.traffic_summary, "0 B", "0 B"), traffic.text.toString())
                view.update(VpnDetails(2048, 1024, "127.0.0.1:51888", 1793008800000))
                assertSame("counter refresh rebuilt a detail field", traffic, view.findViewById(R.id.details_traffic))
                assertSame("counter refresh rebuilt the endpoint field", endpoint, view.findViewById(R.id.details_endpoint))
                assertEquals(view.context.getString(R.string.traffic_summary, ConnectionFormat.bytes(2048, view.resources.configuration.locales[0]), ConnectionFormat.bytes(1024, view.resources.configuration.locales[0])), traffic.text.toString())
                assertEquals("127.0.0.1:51888", endpoint.text.toString())
                assertEquals("10.66.66.20/32", view.findViewById<TextView>(R.id.details_address).text.toString())
                assertFalse("read-only details introduced an editable control", editable(view))
            } catch (error: Throwable) { thrown = error }
        }
        thrown?.let { throw it }
    }

    private fun editable(view: View): Boolean = view is EditText ||
        (view is ViewGroup && (0 until view.childCount).any { editable(view.getChildAt(it)) })
}
