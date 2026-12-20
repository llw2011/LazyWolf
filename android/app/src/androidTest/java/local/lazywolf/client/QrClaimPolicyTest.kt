@file:Suppress("DEPRECATION")
package local.lazywolf.client

import android.test.InstrumentationTestCase
import local.lazywolf.go.lwmobile.Lwmobile

/** Local parser checks; no claim is submitted and no camera is opened. */
class QrClaimPolicyTest : InstrumentationTestCase() {
    fun testExistingClaimParserAndGuards() {
        val token = "A".repeat(43)
        val pin = "01".repeat(32)
        val valid = "lazywolf://claim?v=1&u=https%3A%2F%2F192.0.2.25%3A7660%2Fclaim%2F$token&spki=$pin"
        fun accepts(value: String, allowed: Boolean = true) =
            QrClaimPolicy.accepts(value, allowed) { Lwmobile.resolveClaimInput(it, "") }
        assertTrue(accepts(valid))
        assertTrue(accepts(valid.replace("lazywolf://claim?", "LAZYWOLF://CLAIM?")))
        assertFalse(accepts(valid, false))
        assertFalse(accepts(valid + "&unknown=1"))
        assertFalse(accepts(valid.replace("https%3A", "http%3A")))
        assertFalse(accepts(valid.replace(pin, "00".repeat(32))))
        assertFalse(accepts("https://example.invalid/"))
        assertFalse(accepts("lazywolf://claim?" + "x".repeat(513)))
        assertFalse(accepts("lazywolf://claim?" + "中".repeat(200)))
    }
}
