package local.lazywolf.client

/** Bounded local gate before the existing Go claim URI parser; never performs I/O. */
internal object QrClaimPolicy {
    fun accepts(value: String, allowed: Boolean, validate: (String) -> Unit): Boolean {
        if (!allowed || value.length > 512 || !value.startsWith("lazywolf://claim?", ignoreCase = true) ||
            value.toByteArray(Charsets.UTF_8).size > 512) return false
        return try { validate(value); true }
        catch (_: Exception) { false }
        catch (_: LinkageError) { false }
    }
}
