package local.lazywolf.client

import kotlin.math.roundToInt

/** A fixed browser viewport survives keyboard resize. The letterboxed margins
 * are outside the page and may never be converted into a click on its edge. */
internal data class BrowserViewport(val width: Int, val height: Int) {
    companion object {
        fun forScreen(widthPx: Int, heightPx: Int, density: Float): BrowserViewport {
            val scale = maxOf(density, widthPx / 960f, heightPx / 960f)
            return BrowserViewport((widthPx / scale).roundToInt().coerceIn(240, 960),
                (heightPx / scale).roundToInt().coerceIn(240, 960))
        }
    }

    data class Point(val x: Int, val y: Int)

    fun point(x: Float, y: Float, screenWidth: Int, screenHeight: Int): Point? {
        if (screenWidth <= 0 || screenHeight <= 0 || !x.isFinite() || !y.isFinite()) return null
        val scale = minOf(screenWidth.toFloat() / width, screenHeight.toFloat() / height)
        val localX = (x - (screenWidth - scale * width) / 2f) / scale
        val localY = (y - (screenHeight - scale * height) / 2f) / scale
        if (localX < 0f || localY < 0f || localX >= width || localY >= height) return null
        return Point(localX.toInt(), localY.toInt())
    }

    fun scroll(startY: Float, endY: Float, screenWidth: Int, screenHeight: Int): Int {
        if (screenWidth <= 0 || screenHeight <= 0 || !startY.isFinite() || !endY.isFinite()) return 0
        val scale = minOf(screenWidth.toFloat() / width, screenHeight.toFloat() / height)
        return ((startY - endY) / scale).roundToInt().coerceIn(-1920, 1920)
    }
}
