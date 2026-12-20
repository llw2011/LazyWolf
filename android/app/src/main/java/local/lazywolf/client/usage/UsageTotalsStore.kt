package local.lazywolf.client.usage

import android.content.Context

class UsageTotalsStore(context: Context) {
    companion object { private val gate = UsageTotals.Gate() }
    private val app = context.applicationContext
    private val preferences = context.getSharedPreferences("usage_confirmed_totals", Context.MODE_PRIVATE)
    fun snapshot(): UsageVersioned<UsageTotals> = synchronized(UsagePackageState.lock) {
        UsagePackageState.initialize(app)
        UsageVersioned(if (UsagePackageState.epoch.blocked()) null else readLocked(), UsagePackageState.epoch.stamp())
    }
    fun read(): UsageTotals? = snapshot().value
    internal fun readLocked(): UsageTotals? = gate.read { preferences.getString("totals", null) }.also { UsagePackageState.totals(it?.millis?.size ?: -1) }
    internal fun removePackagesLocked(names: Set<String>): Boolean = gate.removePackages(names,
        { preferences.getString("totals", null) }, { preferences.edit().putString("totals", it).commit() }).also { readLocked() }
    fun write(value: UsageTotals, expectedEpoch: Long): Boolean = synchronized(UsagePackageState.lock) {
        UsagePackageState.initialize(app)
        if (!UsagePackageState.epoch.accepts(expectedEpoch)) false
        else gate.write(value) { preferences.edit().putString("totals", it).commit() }.also { readLocked() }
    }
    // Explicit user retry restores the last successfully read/saved aggregate, never a failed in-memory write.
    fun retry(): Boolean = synchronized(UsagePackageState.lock) {
        UsagePackageState.initialize(app)
        if (UsagePackageState.epoch.blocked()) false
        else gate.retry { preferences.edit().putString("totals", it).commit() }.also { readLocked() }
    }
}
