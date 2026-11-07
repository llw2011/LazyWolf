@file:Suppress("DEPRECATION")

package local.lazywolf.client.vpn

import android.test.InstrumentationTestCase
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

/** Policy tests only: no VPN permission, TUN interface, or network state is changed. */
class TunPlanTest : InstrumentationTestCase() {
    fun testExactPrivateDestinationsKeepAddressMtuAndNarrowRoutes() {
        val plan = TunPlan.fromProfile(profile("10.66.66.1/32", "10.66.67.0/24").toString())
        assertEquals("10.66.66.4", plan.address)
        assertEquals(32, plan.prefixLength)
        assertEquals(1412, plan.mtu)
        assertEquals(listOf("10.66.66.1/32", "10.66.67.0/24"), routes(plan))
        assertFalse("private-only request should not show a clipping notice", plan.routesLimited)
    }

    fun testDefaultRouteCannotExpandTheVpnToInternetTraffic() {
        val plan = TunPlan.fromProfile(profile("0.0.0.0/0").toString())
        assertEquals(listOf("10.66.66.0/24", "10.66.67.0/24"), routes(plan))
        assertTrue("broad route clipping must be visible", plan.routesLimited)
    }

    fun testOverlapsAndDuplicatesNeverBroadenSmallerRequestedRoutes() {
        val plan = TunPlan.fromProfile(profile("10.66.67.128/25", "10.66.67.129/32",
            "10.66.67.128/25", "10.66.66.1/32", "192.168.1.0/24").toString())
        assertEquals(listOf("10.66.66.1/32", "10.66.67.128/25"), routes(plan))
        assertTrue(plan.routesLimited)
    }

    fun testExactUnionDoesNotPretendDestinationsWereRemoved() {
        val plan = TunPlan.fromProfile(profile("10.66.66.0/23").toString())
        assertEquals(listOf("10.66.66.0/24", "10.66.67.0/24"), routes(plan))
        assertFalse("the two allowed /24s exactly equal this /23", plan.routesLimited)
    }

    fun testOutsideOnlyRoutesFailBeforeBuildingAnInterface() {
        assertRejected("route", profile("192.168.0.0/16", "10.66.68.0/24").toString())
    }

    fun testInterfaceAddressCannotCreateAnUnrelatedLocalRoute() {
        for (address in listOf("0.0.0.0/32", "127.0.0.1/32", "8.8.8.8/32", "192.168.1.1/32",
            "10.66.67.10/32", "10.66.66.0/32", "10.66.66.255/32", "224.0.0.1/32")) {
            assertRejected("profile", profile("10.66.67.0/24").put("address", address).toString())
        }
        for (address in listOf("10.66.66.1/32", "10.66.66.254/32")) {
            assertEquals(address.substringBefore('/'), TunPlan.fromProfile(
                profile("10.66.67.0/24").put("address", address).toString()).address)
        }
    }

    fun testInvalidProfilesAndIpv6CannotReachThePlatformBuilder() {
        assertRejected("profile", profile("10.66.67.0/24").put("address", "10.66.66.4/24").toString())
        assertRejected("profile", profile("10.66.67.0/24").put("mtu", 1501).toString())
        assertRejected("profile", profile("10.66.67.1/24").toString())
        assertRejected("profile", profile("::/0").toString())
        assertRejected("profile", profile("10.66.67.0/24").put("private_key", "synthetic-do-not-echo").toString())
        assertRejected("profile", "not-json-synthetic-do-not-echo")
    }

    private fun assertRejected(code: String, profileJson: String) {
        try {
            TunPlan.fromProfile(profileJson)
        } catch (error: VpnPlanException) {
            assertEquals(code, error.code)
            assertEquals("Invalid VPN settings", error.message)
            assertNull("invalid profile retained a sensitive cause", error.cause)
            return
        }
        fail("unsafe profile was accepted")
    }

    private fun routes(plan: TunPlan): List<String> = plan.routes.map { "${it.address}/${it.prefixLength}" }

    private fun profile(vararg routes: String) = JSONObject().apply {
        put("schema", 1)
        put("name", "home")
        put("device_name", "Test phone")
        put("device_id", "dev_tun_plan")
        put("address", "10.66.66.4/32")
        put("dns", JSONArray().put("10.66.66.1"))
        put("mtu", 1412)
        put("server_public_key", Base64.getEncoder().encodeToString(ByteArray(32) { 7 }))
        put("preshared_key", true)
        put("allowed_ips", JSONArray(routes.toList()))
        put("persistent_keepalive", 25)
        put("endpoints", JSONArray().put("127.0.0.1:51888"))
        put("console_spki_sha256", "ab".repeat(32))
    }
}
