package local.lazywolf.client.vpn;

import android.os.ParcelFileDescriptor;
import kotlin.Unit;

/** Deterministically interleave a settings save with a real controller opening its fake TUN. */
public final class FilterSaveDuringStartCheck {
    private static final class Host extends LwVpnService implements FilterPolicyHost {
        Runnable afterRead;
        int saved, applied, opens, applies;
        boolean topologyChange;
        @Override public ParcelFileDescriptor openTun(TunPlan plan) {
            opens++;
            applied = saved;
            if (afterRead != null) {
                Runnable save = afterRead;
                afterRead = null;
                save.run();
            }
            return super.openTun(plan);
        }
        @Override public boolean applySavedFilter() {
            applies++;
            if (topologyChange && saved != applied) return false;
            applied = saved;
            return true;
        }
    }

    private static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); }

    private static void saveDuringOpen(boolean topology) {
        var rig = new RevocationOrderCheck.Rig();
        var host = new Host();
        host.alwaysOn = true;
        host.topologyChange = topology;
        rig.store.enabled = true;
        rig.backend.enabled = true;
        rig.controller.connect();
        rig.settle();
        var originalIntent = rig.intentStore.value;
        boolean[] completed = {false};
        host.afterRead = () -> {
            host.saved++;
            rig.controller.applySavedFilter(applied -> {
                check(applied && host.applied == host.saved, "feedback only after application");
                completed[0] = true;
                return Unit.INSTANCE;
            });
            check(!completed[0] && host.applies == 0, "save cannot bypass opening TUN");
        };
        rig.controller.start(host, null, false);
        rig.settle();
        check(completed[0] && host.applies == 1 && host.applied == 1, "new rules reached current TUN");
        check(host.opens == (topology ? 2 : 1) && rig.backend.starts == host.opens, "only topology reopens TUN");
        check(rig.intentStore.value == originalIntent && rig.context.serviceRequests == 1 && host.finishes == 0,
                "active intent, foreground service and always-on lease preserved");

        // A later save queued just before an explicit stop must not restart the session.
        host.alwaysOn = false;
        int opens = host.opens;
        completed[0] = false;
        host.saved++;
        rig.controller.applySavedFilter(applied -> { completed[0] = applied; return Unit.INSTANCE; });
        rig.controller.disconnect(null);
        rig.settle();
        check(completed[0] && host.opens == opens && host.applies == 1, "stopped lease stays stopped");
        rig.phase(VpnState.Phase.STOPPED);
    }

    private static void reportFailedReopen() {
        var rig = new RevocationOrderCheck.Rig();
        var host = new Host();
        rig.backend.enabled = rig.store.enabled = true;
        rig.controller.start(host, null, false);
        rig.settle();
        host.topologyChange = true;
        host.saved++;
        rig.backend.failStop = true;
        Boolean[] result = {null};
        rig.controller.applySavedFilter(applied -> { result[0] = applied; return Unit.INSTANCE; });
        rig.settle();
        check(Boolean.FALSE.equals(result[0]), "failed rebuild must not report live success");
        check(rig.backend.starts == 1, "failed cleanup cannot launch another TUN");
        rig.phase(VpnState.Phase.ERROR);
    }
    public static void main(String[] args) {
        saveDuringOpen(false);
        saveDuringOpen(true);
        reportFailedReopen();
        System.out.println("PASS filter save during TUN opening: live apply, topology, always-on, user stop, failed rebuild");
    }
}
