package local.lazywolf.client.scan

/** TextureView already applies the sensor rotation, then stretches to its bounds.
 * Undo that stretch, center-crop, and compensate only for display rotation. */
internal class PreviewTransform(
    bufferWidth: Int, bufferHeight: Int, sensorDegrees: Int, displayDegrees: Int,
    viewWidth: Int, viewHeight: Int
) {
    val rotation = -displayDegrees.toFloat()
    val scaleX: Float
    val scaleY: Float

    init {
        val swapped = sensorDegrees % 180 != 0
        val width = if (swapped) bufferHeight else bufferWidth
        val height = if (swapped) bufferWidth else bufferHeight
        val sideways = displayDegrees % 180 != 0
        val cover = maxOf(
            viewWidth.toFloat() / (if (sideways) height else width),
            viewHeight.toFloat() / (if (sideways) width else height)
        )
        scaleX = width * cover / viewWidth
        scaleY = height * cover / viewHeight
    }
}
