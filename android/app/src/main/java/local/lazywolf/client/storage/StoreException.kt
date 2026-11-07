package local.lazywolf.client.storage

/** Stable local-storage failures. Messages and causes never contain credentials. */
class StoreException(val code: Code) : Exception("storage[${code.name.lowercase()}]") {
    enum class Code { EXISTS, CORRUPT, KEY_UNAVAILABLE, IO, INVALID_PROFILE, INVALID_KEY, CHANGED, INVALID_SETTINGS }
}
