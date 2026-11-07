package local.lazywolf.client.filter

import android.content.pm.ApplicationInfo

/** Merge visible sources, then use current package identity instead of query snapshots. */
internal object NetworkAppInventory {
    fun collect(
        names: Iterable<String>,
        lookup: (String) -> ApplicationInfo?,
        internetGranted: (String) -> Boolean
    ): List<ApplicationInfo> = names.toSet().mapNotNull { name ->
        val current = lookup(name) ?: return@mapNotNull null
        current.takeIf {
            it.packageName == name && it.uid >= 0 &&
                it.flags and ApplicationInfo.FLAG_INSTALLED != 0 && internetGranted(name)
        }
    }
}
