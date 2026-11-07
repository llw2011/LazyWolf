@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.test.InstrumentationTestCase
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Locale
import android.content.res.Configuration

/** Pure formatting checks; never changes the device locale or time zone. */
class ConnectionFormatTest : InstrumentationTestCase() {
    fun testByteCountsRemainReadableAcrossUnitBoundaries() {
        assertEquals("0\u00a0B", bytes(-1))
        assertEquals("0\u00a0B", bytes(Long.MIN_VALUE))
        assertEquals("0\u00a0B", bytes(0))
        assertEquals("1\u00a0B", bytes(1))
        assertEquals("1023\u00a0B", bytes(1023))
        assertEquals("1.0\u00a0KB", bytes(1024))
        assertEquals("1.5\u00a0KB", bytes(1536))
        assertEquals("1.0\u00a0MB", bytes(1024L * 1024 - 1))
        assertEquals("1.0\u00a0MB", bytes(1024L * 1024))
        assertEquals("1.0\u00a0GB", bytes(1024L * 1024 * 1024))
        assertEquals("1.0\u00a0TB", bytes(1L shl 40))
        assertEquals("1.0\u00a0PB", bytes(1L shl 50))
        assertEquals("1.0\u00a0EB", bytes(1L shl 60))
        assertEquals("8.0\u00a0EB", bytes(Long.MAX_VALUE))
        assertEquals("1,5\u00a0KB", ConnectionFormat.bytes(1536, Locale.GERMANY))
    }

    private fun bytes(value: Long) = ConnectionFormat.bytes(value, Locale.US)

    fun testHandshakeUsesSuppliedZoneAndRejectsInvalidTimestamps() {
        val whenUtc = Instant.parse("2026-10-26T10:25:30Z").toEpochMilli()
        val utc = ConnectionFormat.handshake(whenUtc, ZoneOffset.UTC, Locale.CHINA)!!
        val shanghai = ConnectionFormat.handshake(whenUtc, ZoneId.of("Asia/Shanghai"), Locale.CHINA)!!
        val losAngeles = ConnectionFormat.handshake(whenUtc, ZoneId.of("America/Los_Angeles"), Locale.CHINA)!!
        assertTrue(utc.contains("10:25:30"))
        assertTrue(shanghai.contains("18:25:30"))
        assertTrue(losAngeles.contains("03:25:30") || losAngeles.contains("3:25:30"))
        assertFalse(utc == ConnectionFormat.handshake(whenUtc, ZoneOffset.UTC, Locale.US))
        for (invalid in listOf(null, 0L, -1L, Long.MAX_VALUE, Long.MIN_VALUE)) {
            assertNull(ConnectionFormat.handshake(invalid, ZoneOffset.UTC, Locale.US))
        }
    }

    fun testTwelveAndTwentyFourHourPreferences() {
        val instant = Instant.parse("2026-10-26T18:25:30Z").toEpochMilli()
        val twentyFour = ConnectionFormat.handshake(instant, ZoneOffset.UTC, Locale.US, "HH:mm:ss", true)!!
        val twelve = ConnectionFormat.handshake(instant, ZoneOffset.UTC, Locale.US, "h:mm:ss a", false)!!
        assertTrue(twentyFour.contains("18:25:30"))
        assertTrue(twelve.contains("6:25:30"))
        assertTrue(twelve.contains("PM"))
        val chinese = ConnectionFormat.handshake(instant, ZoneOffset.UTC, Locale.CHINA, "ah:mm:ss", false)!!
        assertTrue(chinese.contains("6:25:30"))
        val fallback = ConnectionFormat.handshake(instant, ZoneOffset.UTC, Locale.US, "invalid'", false)!!
        assertTrue(fallback.contains("6:25:30") && fallback.contains("PM"))
    }

    fun testLocalizedResourcesAndPlaceholders() {
        val base = instrumentation.targetContext
        fun context(locale: Locale) = base.createConfigurationContext(Configuration(base.resources.configuration).apply { setLocale(locale) })
        val english = context(Locale.US)
        val chinese = context(Locale.SIMPLIFIED_CHINESE)
        assertEquals("LazyWolf", english.getString(R.string.app_name))
        assertEquals("懒狼", chinese.getString(R.string.app_name))
        assertEquals("No handshake yet", english.getString(R.string.handshake_never))
        assertEquals("尚未握手", chinese.getString(R.string.handshake_never))
        assertTrue(english.getString(R.string.traffic_summary, "1\u00a0KB", "2\u00a0KB").contains("1\u00a0KB"))
        assertTrue(chinese.getString(R.string.traffic_summary, "1\u00a0KB", "2\u00a0KB").contains("2\u00a0KB"))
    }
}
