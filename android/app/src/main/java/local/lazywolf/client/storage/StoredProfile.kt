package local.lazywolf.client.storage

/** Public, authenticated metadata only. Never retain unsealed keys in UI state. */
data class StoredProfile @JvmOverloads constructor(
    val profileJson: String,
    val name: String,
    val deviceName: String,
    val deviceId: String,
    val endpoint: String,
    val address: String,
    val catalogVersion: Int = 0,
    val accessDenied: Boolean = false
)

/** Caller-owned key material. Use with `use { ... }`; closing wipes both arrays. */
class SecretMaterial internal constructor(
    val privateKey: ByteArray,
    val presharedKey: ByteArray
) : java.io.Closeable {
    override fun close() {
        privateKey.fill(0)
        presharedKey.fill(0)
    }

    override fun toString(): String = "SecretMaterial[redacted]"
}
