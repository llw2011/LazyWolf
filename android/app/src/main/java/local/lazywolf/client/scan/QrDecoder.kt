package local.lazywolf.client.scan

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/** Decodes one bounded in-memory luminance frame; no data is stored or logged. */
internal object QrDecoder {
    fun decode(bytes: ByteArray, width: Int, height: Int): String? {
        if (width <= 0 || height <= 0 || width.toLong() * height != bytes.size.toLong() || bytes.size > 1280 * 960) return null
        return try {
            val source = PlanarYUVLuminanceSource(bytes, width, height, 0, 0, width, height, false)
            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)),
                mapOf(DecodeHintType.CHARACTER_SET to "UTF-8")).text
        } catch (_: Exception) { null }
    }
}
