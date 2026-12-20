package local.lazywolf.client.storage

import org.json.JSONObject

/** The only user-editable fields. Identity, routing and key metadata are excluded. */
data class ConnectionSettings(val endpoints: List<String>, val resolver: String) {
    companion object {
        fun fromProfile(profile: StoredProfile): ConnectionSettings {
            val json = JSONObject(profile.profileJson)
            val endpoints = json.getJSONArray("endpoints")
            return ConnectionSettings(List(endpoints.length()) { endpoints.getString(it) }, json.optString("resolver"))
        }

        fun fromInput(endpoints: String, resolver: String): ConnectionSettings {
            if (endpoints.length > 16 * 1024 || resolver.length > 64) throw StoreException(StoreException.Code.INVALID_SETTINGS)
            // Blank lines are harmless, but duplicate addresses are rejected by Go.
            return ConnectionSettings(endpoints.lines().map { it.trim() }.filter { it.isNotEmpty() }, resolver.trim())
        }
    }
}

/** Main-thread reservation; a save cannot overlap a pending or active VPN session. */
interface ProfileEditGate {
    fun beginProfileEdit(): Boolean
    fun endProfileEdit()
    /** Filter rules may be saved while a tunnel is up; connection settings must still use beginProfileEdit. */
    fun beginFilterSave(): Boolean = beginProfileEdit()
    fun endFilterSave() { endProfileEdit() }
    fun applySavedFilter(onApplied: (Boolean) -> Unit) { onApplied(true) }
}
