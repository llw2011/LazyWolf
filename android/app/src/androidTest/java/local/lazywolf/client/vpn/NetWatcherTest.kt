@file:Suppress("DEPRECATION")

package local.lazywolf.client.vpn

import android.net.Network
import android.os.Handler
import android.os.Looper
import android.test.InstrumentationTestCase
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Synthetic event streams only; never changes or registers with device networks. */
class NetWatcherTest : InstrumentationTestCase() {
    fun testAddressNormalizationFiltersDeduplicatesAndSortsNumerically() {
        val values = listOf("192.168.1.10", "192.168.1.2", "192.168.1.10", "10.0.0.8",
            "127.0.0.1", "169.254.2.3", "0.0.0.0", "224.0.0.1", "::1", "2001:db8::5")
        assertEquals("10.0.0.8,192.168.1.2,192.168.1.10", AvailableNetworkState.normalize(ips(values)))
        assertEquals("", AvailableNetworkState.normalize(ips(listOf("::1", "0.0.0.0"))))
    }

    fun testMetadataMustArriveBeforePublishingAndOldEventsAreIgnored() {
        val state = AvailableNetworkState<String>()
        assertEquals(AvailableNetworkUpdate<String>(emptyList(), ""), state.initial())
        assertNull(state.available("wifi"))
        assertNull(state.addresses("wifi", ips(listOf("192.168.1.2"))))
        assertEquals(AvailableNetworkUpdate(listOf("wifi"), "192.168.1.2"), state.capabilities("wifi", false))
        assertNull(state.available("wifi"))
        assertNull(state.capabilities("wifi", false))
        assertNull(state.available("mobile"))
        assertNull(state.capabilities("wifi", false))
        assertNull(state.capabilities("mobile", false))
        assertEquals(AvailableNetworkUpdate(listOf("wifi", "mobile"), "10.0.0.2,192.168.1.2"),
            state.addresses("mobile", ips(listOf("10.0.0.2"))))
        assertEquals(AvailableNetworkUpdate(listOf("mobile"), "10.0.0.2"), state.lost("wifi"))
        assertNull(state.capabilities("wifi", false))
        assertNull(state.addresses("wifi", ips(listOf("192.168.1.3"))))
        assertNull(state.lost("wifi"))
    }

    fun testVpnIsExcludedAndAddressLossEmitsEmpty() {
        val state = AvailableNetworkState<String>()
        state.initial()
        state.available("wifi")
        state.capabilities("wifi", false)
        assertEquals(AvailableNetworkUpdate(listOf("wifi"), "10.0.0.2"), state.addresses("wifi", ips(listOf("10.0.0.2"))))
        assertEquals(AvailableNetworkUpdate<String>(emptyList(), ""), state.addresses("wifi", ips(listOf("2001:db8::5"))))
        assertNull(state.capabilities("wifi", true))
        assertNull(state.addresses("wifi", ips(listOf("10.0.0.3"))))
        assertNull(state.lost("wifi"))
        state.available("vpn")
        state.capabilities("vpn", true)
        assertNull(state.addresses("vpn", ips(listOf("10.66.66.3"))))
    }

    fun testNetworkReplacementNotifiesEvenWhenAddressesStayTheSame() {
        val state = AvailableNetworkState<Long>()
        state.initial()
        state.available(101)
        state.capabilities(101, false)
        assertEquals(AvailableNetworkUpdate(listOf(101L), "10.0.0.2"), state.addresses(101, ips(listOf("10.0.0.2"))))
        assertNull(state.available(102))
        state.capabilities(102, false)
        assertEquals(AvailableNetworkUpdate(listOf(101L, 102L), "10.0.0.2"), state.addresses(102, ips(listOf("10.0.0.2"))))
        assertEquals(AvailableNetworkUpdate(listOf(102L), "10.0.0.2"), state.lost(101))
        assertEquals(AvailableNetworkUpdate<Long>(emptyList(), ""), state.lost(102))
        assertNull(state.lost(102))
    }

    fun testLinkPropertiesTrackDnsOrderAndDefaultRoutesWithoutPublishingThem() {
        val state = AvailableNetworkState<String>()
        val ip = ips(listOf("10.0.0.2"))
        val dns = ips(listOf("192.0.2.53", "198.51.100.53"))
        val first = DefaultRouteHint("192.0.2.1", "wlan0", 1)
        val second = DefaultRouteHint(null, "wlan0", 7)
        state.initial()
        state.available("wifi")
        assertNull("pending metadata is not a ready network", state.linkProperties("wifi", ip, dns, setOf(first, second)))
        val ready = state.capabilities("wifi", false)!!
        assertEquals(AvailableNetworkUpdate(listOf("wifi"), "10.0.0.2"), ready)
        assertFalse(ready.toString().contains("192.0.2.53"))
        assertFalse(ready.toString().contains("192.0.2.1"))
        assertFalse(first.toString().contains("192.0.2.1"))

        // Duplicate DNS and set reordering are equivalent; DNS priority is not.
        assertNull(state.linkProperties("wifi", ip, dns + dns.first(), linkedSetOf(second, first)))
        assertEquals(ready, state.linkProperties("wifi", ip, dns.reversed(), setOf(second, first)))
        assertNull(state.linkProperties("wifi", ip, dns.reversed(), setOf(first, second)))
        assertEquals(ready, state.linkProperties("wifi", ip, dns.reversed(), setOf(
            DefaultRouteHint("192.0.2.2", "wlan0", 1), second)))
        assertEquals(ready, state.linkProperties("wifi", ip, dns.reversed(), setOf(
            DefaultRouteHint("192.0.2.2", "rmnet0", 1), second)))
        assertEquals(ready, state.linkProperties("wifi", ip, dns.reversed(), setOf(
            DefaultRouteHint("192.0.2.2", "rmnet0", 7), second)))

        // Lost and non-ready/VPN metadata never trigger a ready-network update.
        assertEquals(AvailableNetworkUpdate<String>(emptyList(), ""), state.lost("wifi"))
        assertNull(state.linkProperties("wifi", ip, dns, setOf(first)))
        state.available("vpn")
        state.capabilities("vpn", true)
        assertNull(state.linkProperties("vpn", ip, dns, setOf(first)))
        assertNull(state.linkProperties("vpn", ip, dns.reversed(), setOf(second)))
    }

    fun testOnlyIpv4DefaultRoutesProduceHints() {
        val zero = ips(listOf("0.0.0.0")).single()
        val default = ipv4DefaultRouteHint(zero, 0, "192.0.2.1", "wlan0", null)
        assertNotNull(default)
        assertEquals(default, ipv4DefaultRouteHint(zero, 0, "192.0.2.1", "wlan0", null))
        assertFalse(default == ipv4DefaultRouteHint(zero, 0, null, "wlan0", null))
        assertNull(ipv4DefaultRouteHint(ips(listOf("10.0.0.0")).single(), 8, "192.0.2.1", "wlan0", null))
        assertNull(ipv4DefaultRouteHint(ips(listOf("::")).single(), 0, null, "wlan0", null))
    }

    fun testLinkPropertyCallbackPublishesOneSnapshotAndKeepsSocketsUnbound() {
        val source = FakeSource()
        val received = Collections.synchronizedList(mutableListOf<NetworkSnapshot>())
        val initial = CountDownLatch(1)
        val delivered = CountDownLatch(1)
        val watcher = NetWatcher(source) {
            received += it
            if (it.addresses.isEmpty()) initial.countDown()
        }
        val wifi = network(101)
        val ip = ips(listOf("10.0.0.2"))
        val dns = ips(listOf("192.0.2.53", "198.51.100.53"))
        val route = DefaultRouteHint("192.0.2.1", "wlan0", null)
        try {
            watcher.start()
            assertTrue(initial.await(5, TimeUnit.SECONDS))
            source.post {
                available(wifi)
                capabilities(wifi, false)
                linkProperties(wifi, ip, dns, setOf(route))
                linkProperties(wifi, ip, dns + dns.first(), setOf(route))
                linkProperties(wifi, ip, dns.reversed(), setOf(route))
                // Address, DNS and route change together produce only one update.
                linkProperties(wifi, ips(listOf("10.0.0.3")), dns, setOf(DefaultRouteHint(null, "wlan0", null)))
                lost(wifi)
                linkProperties(wifi, ip, dns, setOf(route)) // Late callback.
                delivered.countDown()
            }
            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertEquals(listOf("", "10.0.0.2", "10.0.0.2", "10.0.0.3", ""), received.map { it.addresses })
            assertTrue(received.all { it.networks == null })
            assertFalse(received.toString().contains("192.0.2.53"))
            assertFalse(received.toString().contains("192.0.2.1"))
        } finally { watcher.close() }
    }

    fun testSameAddressPhysicalReplacementIsDeliveredWithoutBindingSockets() {
        val source = FakeSource()
        val received = Collections.synchronizedList(mutableListOf<NetworkSnapshot>())
        val initial = CountDownLatch(1)
        val delivered = CountDownLatch(1)
        val watcher = NetWatcher(source) {
            received += it
            if (it.addresses.isEmpty()) initial.countDown()
        }
        val first = network(101)
        val second = network(102)
        try {
            watcher.start()
            assertTrue(initial.await(5, TimeUnit.SECONDS))
            source.post {
                available(first)
                capabilities(first, false)
                addresses(first, ips(listOf("10.0.0.2")))
                // Duplicate metadata is not another network event.
                capabilities(first, false)
                addresses(first, ips(listOf("10.0.0.2")))
                available(second)
                capabilities(second, false)
                addresses(second, ips(listOf("10.0.0.2")))
                lost(first)
                delivered.countDown()
            }
            assertTrue(delivered.await(5, TimeUnit.SECONDS))
            assertEquals(listOf("", "10.0.0.2", "10.0.0.2", "10.0.0.2"), received.map { it.addresses })
            assertTrue("physical candidates must not bind sockets", received.all { it.networks == null })
        } finally { watcher.close() }
    }

    fun testOwnVpnAppearanceCannotClearReadyPhysicalNetwork() {
        val state = AvailableNetworkState<String>()
        state.initial()
        state.available("wifi")
        state.capabilities("wifi", false)
        assertEquals(AvailableNetworkUpdate(listOf("wifi"), "192.168.1.2"),
            state.addresses("wifi", ips(listOf("192.168.1.2"))))
        assertNull(state.available("vpn"))
        assertNull(state.addresses("vpn", ips(listOf("10.66.66.20"))))
        assertNull(state.capabilities("vpn", true))
        assertNull(state.lost("vpn"))
        assertNull(state.addresses("wifi", ips(listOf("192.168.1.2"))))
    }

    fun testLosingOnePhysicalNetworkRetainsTheOther() {
        val state = AvailableNetworkState<String>()
        state.initial()
        state.available("wifi")
        state.capabilities("wifi", false)
        state.addresses("wifi", ips(listOf("192.168.1.2")))
        state.available("mobile")
        state.capabilities("mobile", false)
        assertEquals(AvailableNetworkUpdate(listOf("wifi", "mobile"), "10.0.0.2,192.168.1.2"),
            state.addresses("mobile", ips(listOf("10.0.0.2"))))
        assertEquals(AvailableNetworkUpdate(listOf("wifi"), "192.168.1.2"), state.lost("mobile"))
        assertNull(state.addresses("mobile", ips(listOf("10.0.0.3"))))
        assertEquals(AvailableNetworkUpdate<String>(emptyList(), ""), state.lost("wifi"))
    }

    fun testWatcherRunsOnWorkerAndCloseSuppressesQueuedEvents() {
        val source = FakeSource()
        val received = Collections.synchronizedList(mutableListOf<NetworkSnapshot>())
        val initial = CountDownLatch(1)
        val ready = CountDownLatch(1)
        var callbackLooper: Looper? = null
        val watcher = NetWatcher(source) {
            callbackLooper = Looper.myLooper()
            received += it
            if (it.addresses.isEmpty()) initial.countDown() else ready.countDown()
        }
        val network = network(101)
        val blocked = CountDownLatch(1)
        val release = CountDownLatch(1)
        try {
            watcher.start()
            watcher.start()
            assertTrue("initial state was not delivered", initial.await(5, TimeUnit.SECONDS))
            assertNotSame("network callback used the UI thread", Looper.getMainLooper(), callbackLooper)
            assertEquals(1, source.registrations)
            assertNull("unbound sockets must follow platform routing", received.first().networks)
            source.post {
                available(network)
                capabilities(network, false)
                addresses(network, ips(listOf("10.0.0.2")))
            }
            assertTrue("network state was not delivered", ready.await(5, TimeUnit.SECONDS))
            assertNull("available networks are not explicit socket bindings", received.last().networks)
            assertEquals(2, received.size)
            source.post {
                blocked.countDown()
                assertTrue("close test did not release callback", release.await(5, TimeUnit.SECONDS))
                lost(network)
            }
            assertTrue("test event did not enter queue", blocked.await(5, TimeUnit.SECONDS))
            watcher.close()
            watcher.close()
            watcher.start()
            release.countDown()
            source.handler.looper.thread.join(3000)
            assertFalse("network thread survived close", source.handler.looper.thread.isAlive)
            assertEquals("close allowed a queued notification", 2, received.size)
            assertEquals(1, source.unregistrations)
            assertEquals("closed watcher registered again", 1, source.registrations)
        } finally {
            release.countDown()
            watcher.close()
        }
    }

    fun testRegistrationFailureCleansUpAndCannotRestart() {
        val source = FakeSource(failRegistration = true)
        val received = Collections.synchronizedList(mutableListOf<NetworkSnapshot>())
        val watcher = NetWatcher(source) { received += it }
        try {
            try {
                watcher.start()
                fail("registration failure was hidden")
            } catch (_: SecurityException) { }
            watcher.close()
            watcher.start()
            source.handler.looper.thread.join(3000)
            assertFalse("failed registration left a thread", source.handler.looper.thread.isAlive)
            assertEquals(1, source.registrations)
            assertEquals(1, source.unregistrations)
            assertTrue("failed watcher emitted a callback", received.isEmpty())
        } finally { watcher.close() }
    }

    fun testRegistrationAndUnregisterFailureCanBeRetried() {
        val source = FakeSource(failRegistration = true, failUnregistrations = 2)
        val received = Collections.synchronizedList(mutableListOf<NetworkSnapshot>())
        val watcher = NetWatcher(source) { received += it }
        try {
            try {
                watcher.start()
                fail("registration failure was hidden")
            } catch (_: SecurityException) { }
            assertEquals("registration rollback must be attempted", 1, source.unregistrations)
            try {
                watcher.close()
                fail("unregister failure was hidden")
            } catch (_: IllegalStateException) { }
            assertEquals(2, source.unregistrations)
            // Closed means callbacks are suppressed, even if unregister is not
            // yet confirmed and the system still holds the receiver.
            val wifi = network(101)
            source.events.available(wifi)
            source.events.capabilities(wifi, false)
            source.events.addresses(wifi, ips(listOf("10.0.0.2")))
            assertTrue(received.isEmpty())
            watcher.close()
            watcher.close()
            watcher.start()
            source.handler.looper.thread.join(3000)
            assertFalse("watcher thread survived close", source.handler.looper.thread.isAlive)
            assertEquals("successful unregister should be idempotent", 3, source.unregistrations)
            assertEquals("closed watcher registered again", 1, source.registrations)
        } finally { watcher.close() }
    }

    fun testUnregisterFailureAfterRegistrationRemainsRetryable() {
        val source = FakeSource(failUnregistrations = 1)
        val received = Collections.synchronizedList(mutableListOf<NetworkSnapshot>())
        val watcher = NetWatcher(source) { received += it }
        try {
            watcher.start()
            try {
                watcher.close()
                fail("unregister failure was hidden")
            } catch (_: IllegalStateException) { }
            val before = received.size
            val wifi = network(101)
            source.events.available(wifi)
            source.events.capabilities(wifi, false)
            source.events.addresses(wifi, ips(listOf("10.0.0.2")))
            assertEquals("failed unregister must still suppress events", before, received.size)
            watcher.close()
            watcher.close()
            source.handler.looper.thread.join(3000)
            assertFalse("watcher thread survived retry", source.handler.looper.thread.isAlive)
            assertEquals(2, source.unregistrations)
        } finally { watcher.close() }
    }

    private class FakeSource(private val failRegistration: Boolean = false,
                             private var failUnregistrations: Int = 0) : AvailableNetworkSource {
        lateinit var events: AvailableNetworkEvents
        lateinit var handler: Handler
        var registrations = 0
        var unregistrations = 0
        override fun register(events: AvailableNetworkEvents, handler: Handler) {
            registrations++
            this.events = events
            this.handler = handler
            if (failRegistration) throw SecurityException("Synthetic registration failure")
        }
        override fun unregister() {
            unregistrations++
            if (failUnregistrations > 0) {
                failUnregistrations--
                throw IllegalStateException("Synthetic unregister failure")
            }
        }
        fun post(action: AvailableNetworkEvents.() -> Unit) {
            check(handler.post { events.action() }) { "Test callback queue has closed" }
        }
    }

    private fun network(id: Long): Network = Network.fromNetworkHandle((id shl 32) or 0xcafed00dL)
    private fun ips(values: List<String>): List<InetAddress> = values.map { InetAddress.getByName(it) }
}
