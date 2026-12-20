package local.lazywolf.client

/**
 * Keep just one unsent wheel movement. Cumulative displacement from DOWN
 * avoids rounding away slow drags. A gesture at a new position cannot move
 * another scrollable area by inheriting the previous gesture's distance.
 */
internal class BrowserScroll {
    data class Step(val point: BrowserViewport.Point, val delta: Int)

    private var previous = 0
    private var pending: Step? = null

    fun begin() { previous = 0 }

    fun move(point: BrowserViewport.Point, total: Int) {
        val distance = total - previous
        previous = total
        if (distance == 0) return
        val accumulated = pending?.takeIf { it.point == point }?.delta ?: 0
        val delta = (accumulated + distance).coerceIn(-1920, 1920)
        pending = if (delta == 0) null else Step(point, delta)
    }

    private var inFlight = 0
    val offset: Int get() = inFlight + (pending?.delta ?: 0)

    fun take(): Step? {
        if (inFlight != 0) return null
        val next = pending ?: return null
        inFlight = next.delta
        pending = null
        return next
    }

    fun acknowledge() { inFlight = 0 }

    fun clear() {
        begin()
        inFlight = 0
        pending = null
    }
}
