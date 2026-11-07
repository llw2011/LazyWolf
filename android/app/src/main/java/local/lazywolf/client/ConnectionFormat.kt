package local.lazywolf.client

import java.math.BigDecimal
import java.math.RoundingMode
import java.time.DateTimeException
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeFormatterBuilder
import java.time.format.FormatStyle
import java.util.Locale

/** Formats only public counters and parsed timestamps, never raw status text. */
internal object ConnectionFormat {
    private val units = arrayOf("B", "KB", "MB", "GB", "TB", "PB", "EB")
    private val radix = BigDecimal.valueOf(1024)

    fun bytes(value: Long, locale: Locale = Locale.getDefault()): String {
        val count = value.coerceAtLeast(0)
        // Keep each value with its unit when large text wraps onto another line.
        if (count < 1024) return "$count\u00a0B"
        // Exact decimal division avoids Long overflow and floating-point loss at
        // unit boundaries. Keep the display compact even at Long.MAX_VALUE.
        var scaled = BigDecimal.valueOf(count)
        var unit = 0
        while (scaled >= radix && unit < units.lastIndex) {
            scaled = scaled.divide(radix)
            unit++
        }
        var rounded = scaled.setScale(1, RoundingMode.HALF_UP)
        if (rounded >= radix && unit < units.lastIndex) {
            rounded = scaled.divide(radix).setScale(1, RoundingMode.HALF_UP)
            unit++
        }
        return String.format(locale, "%.1f\u00a0%s", rounded, units[unit])
    }

    /** Null means no valid handshake; the view supplies its translated label. */
    fun handshake(epochMillis: Long?, zone: ZoneId = ZoneId.systemDefault(),
                  locale: Locale = Locale.getDefault(), timePattern: String? = null,
                  use24Hour: Boolean = true): String? {
        if (epochMillis == null || epochMillis <= 0) return null
        return try {
            val local = Instant.ofEpochMilli(epochMillis).atZone(zone)
            if (local.year !in 1..9999) null else {
                val time = if (timePattern == null) {
                    DateTimeFormatter.ofLocalizedTime(FormatStyle.MEDIUM).withLocale(locale)
                } else {
                    // Android's best pattern is locale-aware; fall back safely if
                    // a platform returns a symbol unsupported by java.time.
                    try { DateTimeFormatter.ofPattern(timePattern, locale) }
                    catch (_: IllegalArgumentException) {
                        DateTimeFormatter.ofPattern(if (use24Hour) "HH:mm:ss" else "h:mm:ss a", locale)
                    }
                }
                DateTimeFormatterBuilder().appendLocalized(FormatStyle.MEDIUM, null)
                    .appendLiteral(' ').append(time).toFormatter(locale).format(local)
            }
        } catch (_: DateTimeException) {
            null
        }
    }
}
