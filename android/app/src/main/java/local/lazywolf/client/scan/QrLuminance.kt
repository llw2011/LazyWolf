package local.lazywolf.client.scan

import java.nio.ByteBuffer

/** Copies the Y plane without assuming tightly packed rows or pixel stride. */
internal object QrLuminance {
    private const val MAX_PIXELS = 1280 * 960

    fun copy(buffer: ByteBuffer, width: Int, height: Int, rowStride: Int, pixelStride: Int): ByteArray? {
        if (width <= 0 || height <= 0 || rowStride <= 0 || pixelStride <= 0) return null
        val count = width.toLong() * height
        val rowBytes = (width.toLong() - 1L) * pixelStride + 1L
        if (count > MAX_PIXELS || rowBytes > rowStride) return null
        val start = buffer.position().toLong()
        val end = start + (height.toLong() - 1L) * rowStride + rowBytes
        if (end > buffer.limit().toLong()) return null
        val data = ByteArray(count.toInt())
        val input = buffer.duplicate()
        for (y in 0 until height) {
            val offset = (start + y.toLong() * rowStride).toInt()
            if (pixelStride == 1) {
                input.position(offset)
                input.get(data, y * width, width)
            } else {
                for (x in 0 until width) data[y * width + x] = input.get(offset + x * pixelStride)
            }
        }
        return data
    }
}
