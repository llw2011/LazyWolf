package local.lazywolf.client.vpn;

import android.net.Network;
import android.os.Handler;
import android.os.ParcelFileDescriptor;
import java.util.UUID;
import kotlin.Unit;
import kotlin.jvm.functions.Function1;

/**
 * Synthetic Host model, NOT a test of actual Service, FGS or stopSelfResult.
 *
 * Every case runs through both compatible delivery paths that LwVpnService
 * dispatches today:
 *  - SYSTEM: SERVICE_INTERFACE (always-on / boot). acceptsStartCommand(null,
 *    false, true), then startSystemAlwaysOn, which records ACTIVE on the
 *    journal executor before the start runs (c7052df, cf74412, 1be474e).
 *  - STICKY: a null-intent sticky restart. acceptsStartCommand(null, false)
 *    and start(host, onBound, true); it needs ACTIVE already recorded, so the
 *    rig starts from a journal holding ACTIVE.
 */
public final class SameHostDeliveryCheck {
    private enum Path { SYSTEM, STICKY }

    private static final class Host implements VpnHost {
        public boolean hasRecordedRevocation(long lease) { return false; }
        public boolean isRecoveryAllowed() { return true; }
        final RevocationOrderCheck.Host delegate = new RevocationOrderCheck.Host();
        int lastStartId;
        int finishedStartId;
        int abandoned;
        boolean foreground;

        void deliver(int id) { lastStartId = id; foreground = true; }
        @Override public ParcelFileDescriptor openTun(TunPlan plan) { return delegate.openTun(plan); }
        @Override public StartableNetworkWatcher createNetworkWatcher(Function1<? super NetworkSnapshot, Unit> listener) {
            return delegate.createNetworkWatcher(listener);
        }
        @Override public void setUnderlying(Network[] networks) { delegate.setUnderlying(networks); }
        @Override public void notifyState(VpnState state) { delegate.notifyState(state); }
        @Override public void finish() { finishedStartId = lastStartId; foreground = false; }
        @Override public void systemStartAbandoned() { abandoned++; }
    }

    private static RevocationOrderCheck.Rig rig(Path path) {
        if (path == Path.SYSTEM) return new RevocationOrderCheck.Rig();
        var store = new JournalControllerCheck.Storage();
        store.value = new DesiredConnectionJournal.Record(DesiredConnectionJournal.Desired.ACTIVE, UUID.randomUUID());
        return new RevocationOrderCheck.Rig(store);
    }

    private static boolean accepts(RevocationOrderCheck.Rig r, Path path) {
        return path == Path.SYSTEM ? r.controller.acceptsStartCommand(null, false, true)
            : r.controller.acceptsStartCommand(null, false);
    }

    /** Models onStartCommand for one compatible delivery; false when the Service would reject it. */
    private static boolean deliver(RevocationOrderCheck.Rig r, Path path, Host host, int id, long[] lease) {
        if (!accepts(r, path)) return false;
        host.deliver(id);
        Function1<Long, Unit> onBound = lease == null ? null : value -> { lease[0] = value; return Unit.INSTANCE; };
        if (path == Path.SYSTEM) r.controller.startSystemAlwaysOn(host, onBound);
        else r.controller.start(host, onBound, true);
        return true;
    }

    private static void must(boolean ok, Path path, String why) {
        if (!ok) throw new AssertionError(path + ": " + why);
    }

    private static DesiredConnectionJournal.Desired desired(RevocationOrderCheck.Rig r) {
        return r.intentStore.value.getDesired();
    }

    private static Host running(RevocationOrderCheck.Rig r, Path path, long[] lease) {
        var host = new Host();
        r.enableSession(host.delegate);
        must(deliver(r, path, host, 1, lease), path, "first delivery rejected");
        r.settle();
        must(r.backend.starts == 1 && host.foreground && desired(r) == DesiredConnectionJournal.Desired.ACTIVE,
            path, "first delivery did not start: " + r.state);
        return host;
    }

    private static void stopCleanly(RevocationOrderCheck.Rig r, Path path) {
        r.controller.disconnect(null);
        r.settle();
        must(r.state.getPhase() == VpnState.Phase.STOPPED, path, "final disconnect did not stop: " + r.state);
    }

    /** A newer delivery survives the completion of the old session that failed. */
    private static void newSystemStartSurvivesOldFailure(Path path, boolean deliverBeforeWorker) {
        var r = rig(path);
        var host = running(r, path, null);
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        // Either the old cleanup already finished on the worker (completion
        // queued on main), or the delivery arrives before the worker saw it.
        if (!deliverBeforeWorker) r.worker.drain();
        must(deliver(r, path, host, 2, null), path, "newer delivery rejected");
        r.journalWorker.drain();
        Handler.drain();
        r.settle();
        must(host.finishedStartId != 2 && host.foreground && r.backend.starts == 2, path,
            "old cleanup consumed newer delivery (early=" + deliverBeforeWorker + "): finishedStartId=" +
            host.finishedStartId + ", foreground=" + host.foreground + ", starts=" + r.backend.starts);
        stopCleanly(r, path);
    }

    /**
     * An in-app Disconnect records STOPPED. A sticky restart then stays
     * rejected; a SERVICE_INTERFACE start is the platform reporting the
     * user's always-on/boot choice and records ACTIVE again (c7052df), queued
     * behind the old cleanup on this same instance (cf74412).
     */
    private static void explicitUserStop(Path path) {
        var r = rig(path);
        var host = running(r, path, null);
        r.controller.disconnect(null);
        if (path == Path.STICKY) {
            must(!deliver(r, path, host, 2, null), path, "sticky restart accepted after user stop");
            r.settle();
            must(r.backend.starts == 1 && r.state.getPhase() == VpnState.Phase.STOPPED &&
                desired(r) == DesiredConnectionJournal.Desired.STOPPED, path, "user stop not kept: " + r.state);
            return;
        }
        must(deliver(r, path, host, 2, null), path, "always-on delivery rejected after in-app stop");
        r.settle();
        must(r.backend.starts == 2 && host.foreground && host.finishedStartId != 2 &&
            desired(r) == DesiredConnectionJournal.Desired.ACTIVE, path,
            "always-on delivery after in-app stop did not reconnect: starts=" + r.backend.starts + ", state=" + r.state);
        stopCleanly(r, path);
    }

    private static void runningSessionDoesNotRestartOnDuplicateDelivery(Path path) {
        var r = rig(path);
        var host = running(r, path, null);
        must(deliver(r, path, host, 2, null), path, "duplicate delivery rejected");
        r.settle();
        must(r.backend.starts == 1 && host.finishedStartId == 0 && host.foreground &&
            r.state.getPhase() != VpnState.Phase.STOPPING, path,
            "duplicate delivery restarted or stopped a running session: starts=" + r.backend.starts + ", state=" + r.state);
        stopCleanly(r, path);
    }

    private static void cleanupFailureNeverRecreatesTunnel(Path path) {
        var r = rig(path);
        var host = running(r, path, null);
        r.backend.failStop = true;
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain();
        // Accepted: main has not yet seen the failed cleanup.
        must(deliver(r, path, host, 2, null), path, "delivery rejected before the failure was visible");
        Handler.drain();
        r.settle();
        must(r.backend.starts == 1 && r.state.getPhase() == VpnState.Phase.ERROR &&
            "vpn_cleanup".equals(r.state.getErrorCode()) && !host.foreground, path,
            "uncertain cleanup must prevent replacement: starts=" + r.backend.starts + ", state=" + r.state);
        if (path == Path.SYSTEM) {
            // The dropped always-on start withdraws its ACTIVE and notifies (cf74412).
            must(host.abandoned == 1 && desired(r) == DesiredConnectionJournal.Desired.REVOKED, path,
                "abandoned always-on start left ACTIVE: abandoned=" + host.abandoned + ", desired=" + desired(r));
        }
        // Once the failure is visible, SERVICE_INTERFACE is rejected outright.
        // A sticky restart may be accepted, but the start first retries the
        // retained cleanup and never creates a replacement while it fails.
        if (path == Path.SYSTEM) {
            must(!accepts(r, path), path, "always-on delivery accepted while cleanup is uncertain");
        } else if (deliver(r, path, host, 3, null)) {
            r.settle();
            must(r.backend.starts == 1 && r.state.getPhase() == VpnState.Phase.ERROR &&
                "vpn_cleanup".equals(r.state.getErrorCode()), path,
                "sticky restart replaced a session whose cleanup still fails: starts=" + r.backend.starts + ", state=" + r.state);
        }
    }

    /**
     * A revoke fences sticky restarts. Only a new SERVICE_INTERFACE delivery,
     * for which the platform prepared this package again, re-arms the
     * instance (1be474e).
     */
    private static void revokedSession(Path path) {
        var r = rig(path);
        long[] lease = {0};
        var host = running(r, path, lease);
        must(r.controller.revokeIfOwned(host, lease[0]), path, "synthetic revoke was not applied");
        if (path == Path.STICKY) {
            must(!deliver(r, path, host, 2, null), path, "sticky restart accepted after revoke");
            // Even a direct compatible start is refused by the controller gate.
            host.deliver(2);
            r.controller.start(host, null, true);
            r.settle();
            must(r.backend.starts == 1 && r.state.getPhase() == VpnState.Phase.ERROR &&
                "vpn_revoked".equals(r.state.getErrorCode()) && desired(r) == DesiredConnectionJournal.Desired.REVOKED,
                path, "revoked session restarted: starts=" + r.backend.starts + ", state=" + r.state);
            return;
        }
        must(deliver(r, path, host, 2, null), path, "re-prepared always-on delivery rejected after revoke");
        r.settle();
        must(r.backend.starts == 2 && host.foreground && desired(r) == DesiredConnectionJournal.Desired.ACTIVE, path,
            "re-prepared always-on delivery did not reconnect: starts=" + r.backend.starts + ", state=" + r.state);
        stopCleanly(r, path);
    }

    private static void newestDeliverySurvivesOldCompletion(Path path) {
        var r = rig(path);
        var host = running(r, path, null);
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain();
        must(deliver(r, path, host, 2, null), path, "second delivery rejected");
        must(deliver(r, path, host, 3, null), path, "third delivery rejected");
        Handler.drain();
        r.settle();
        must(r.backend.starts == 2 && host.foreground && host.finishedStartId != 3, path,
            "multiple deliveries lost or restarted twice: starts=" + r.backend.starts + ", finishedId=" + host.finishedStartId);
        stopCleanly(r, path);
    }

    private static void staleRevokeMustNotDiscardDeferredStart(Path path) {
        var r = rig(path);
        long[] oldLease = {0}, currentLease = {0};
        var host = running(r, path, oldLease);
        r.controller.disconnect(null);
        r.settle();
        // After a user stop only an always-on delivery reconnects.
        must(deliver(r, Path.SYSTEM, host, 2, currentLease), path, "always-on delivery rejected after stop");
        r.settle();
        must(r.backend.starts == 2 && oldLease[0] != currentLease[0], path, "synthetic lease did not change");
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain();
        must(deliver(r, path, host, 3, null), path, "third delivery rejected");
        must(!r.controller.revokeIfOwned(host, oldLease[0]), path, "stale revoke was accepted");
        Handler.drain();
        r.settle();
        must(r.backend.starts == 3 && host.foreground && host.finishedStartId != 3, path,
            "stale revoke discarded deferred delivery: starts=" + r.backend.starts + ", state=" + r.state);
        stopCleanly(r, path);
    }

    /** onDestroy (discardDeferredStart + stop) must never replay a pending delivery. */
    private static void destructionDiscardsDeferredStart(Path path) {
        var r = rig(path);
        var host = running(r, path, null);
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain();
        must(deliver(r, path, host, 2, null), path, "second delivery rejected");
        r.controller.discardDeferredStart(host);
        r.controller.stop(host);
        Handler.drain();
        r.settle();
        must(r.backend.starts == 1 && !host.foreground && r.state.getPhase() == VpnState.Phase.ERROR, path,
            "destroyed host was restarted: starts=" + r.backend.starts + ", state=" + r.state);
        // Main still saw a running session when the host was destroyed, so
        // ACTIVE stays for the sticky restart, as for any destroyed running
        // session (ebcc76a); nothing is reported as a confirmed STOP.
        must(desired(r) == DesiredConnectionJournal.Desired.ACTIVE && accepts(r, Path.STICKY), path,
            "destroyed running session lost ACTIVE: desired=" + desired(r));
    }

    private static void run(String selected, Path path) {
        switch (selected) {
            case "old_failure":
                newSystemStartSurvivesOldFailure(path, false);
                newSystemStartSurvivesOldFailure(path, true);
                break;
            case "explicit_stop": explicitUserStop(path); break;
            case "running_duplicate": runningSessionDoesNotRestartOnDuplicateDelivery(path); break;
            case "cleanup_failure": cleanupFailureNeverRecreatesTunnel(path); break;
            case "revoked": revokedSession(path); break;
            case "multi_delivery": newestDeliverySurvivesOldCompletion(path); break;
            case "stale_revoke": staleRevokeMustNotDiscardDeferredStart(path); break;
            case "destroyed": destructionDiscardsDeferredStart(path); break;
            default: throw new IllegalArgumentException("unknown synthetic service case");
        }
    }

    public static void main(String[] args) {
        for (Path path : Path.values()) run(args[0], path);
        System.out.println("Synthetic same-host delivery check passed: " + args[0] + " (system, sticky)");
    }
}