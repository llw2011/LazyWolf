package local.lazywolf.client.vpn;
import android.net.Network;
import android.os.ParcelFileDescriptor;
import kotlin.Unit;
import kotlin.jvm.functions.Function1;
/** Fake platform host: by default deliberately changes mode between two calls; alwaysOn pins the answer. */
public final class LwVpnService implements VpnHost {
    int calls, finishes;
    Boolean alwaysOn, lastChecked;
    public boolean systemAlwaysOnConfirmed$app_debug() { return alwaysOn != null ? alwaysOn : ++calls >= 2; }
    public void alwaysOnChecked$app_debug(boolean confirmed) { lastChecked = confirmed; }
    public boolean hasRecordedRevocation(long lease) { return false; }
    public boolean isRecoveryAllowed() { return true; }
    public ParcelFileDescriptor openTun(TunPlan plan) { return new ParcelFileDescriptor(); }
    public StartableNetworkWatcher createNetworkWatcher(Function1<? super NetworkSnapshot, Unit> listener) { return new StartableNetworkWatcher() { public void start() {} public void close() {} }; }
    public void setUnderlying(Network[] networks) { }
    public void notifyState(VpnState state) { }
    public void finish() { finishes++; }
    public void systemStartAbandoned() { }
}
