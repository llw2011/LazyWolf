package local.lazywolf.client.vpn;

import android.net.Network;
import android.os.Handler;
import android.os.ParcelFileDescriptor;
import kotlin.Unit;
import kotlin.jvm.functions.Function1;

/** Synthetic Host model, NOT a test of actual Service, FGS or stopSelfResult. */
public final class SameHostDeliveryCheck {
    private static final class Host implements VpnHost {
        public boolean hasRecordedRevocation(long lease) { return false; }
        public boolean isRecoveryAllowed() { return true; }
        final RevocationOrderCheck.Host delegate = new RevocationOrderCheck.Host();
        int lastStartId;
        int finishedStartId;
        boolean foreground;

        void deliver(int id) { lastStartId = id; foreground = true; }
        @Override public ParcelFileDescriptor openTun(TunPlan plan) { return delegate.openTun(plan); }
        @Override public StartableNetworkWatcher createNetworkWatcher(Function1<? super NetworkSnapshot, Unit> listener) {
            return delegate.createNetworkWatcher(listener);
        }
        @Override public void setUnderlying(Network[] networks) { delegate.setUnderlying(networks); }
        @Override public void notifyState(VpnState state) { delegate.notifyState(state); }
        @Override public void finish() { finishedStartId = lastStartId; foreground = false; }
        @Override public void systemStartAbandoned() { }
    }

    private static void newSystemStartSurvivesOldFailure() {
        var r = new RevocationOrderCheck.Rig();
        var host = new Host();
        r.enableSession(host.delegate);
        host.deliver(1);
        r.controller.start(host);
        r.settle();
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain(); // old cleanup finished; completion queued on main
        if (!r.controller.acceptsStartCommand(null, false)) throw new AssertionError("system command rejected");
        host.deliver(2);
        r.controller.start(host, null, true);
        Handler.drain();
        r.settle();
        if (host.finishedStartId == 2 || !host.foreground || r.backend.starts != 2)
            throw new AssertionError("old cleanup consumed modeled newer system delivery: finishedStartId=" +
                    host.finishedStartId + ", foreground=" + host.foreground + ", starts=" + r.backend.starts);
        r.controller.disconnect(null);
        r.settle();
    }

    private static void explicitUserStopIsNotOverridden() {
        var r = new RevocationOrderCheck.Rig();
        var host = new Host();
        r.enableSession(host.delegate);
        host.deliver(1);
        r.controller.start(host, null, true);
        r.settle();
        r.controller.disconnect(null);
        if (!r.controller.acceptsStartCommand(null, false)) throw new AssertionError("synthetic system delivery rejected");
        host.deliver(2);
        r.controller.start(host, null, true);
        r.settle();
        if (r.backend.starts != 1 || r.state.getPhase() != VpnState.Phase.STOPPED)
            throw new AssertionError("system delivery overrode explicit user stop: starts=" + r.backend.starts +
                    ", state=" + r.state);
    }

    private static void runningSessionDoesNotRestartOnDuplicateSystemDelivery() {
        var r = new RevocationOrderCheck.Rig();
        var host = new Host();
        r.enableSession(host.delegate);
        host.deliver(1);
        r.controller.start(host, null, true);
        r.settle();
        host.deliver(2);
        r.controller.start(host, null, true);
        r.settle();
        if (r.backend.starts != 1 || host.finishedStartId != 0 || !host.foreground)
            throw new AssertionError("duplicate system delivery restarted or stopped a running session");
        r.controller.disconnect(null);
        r.settle();
    }

    private static void cleanupFailureNeverRecreatesTunnel() {
        var r = new RevocationOrderCheck.Rig();
        var host = new Host();
        r.enableSession(host.delegate);
        host.deliver(1);
        r.controller.start(host, null, true);
        r.settle();
        r.backend.failStop = true;
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain();
        host.deliver(2);
        r.controller.start(host, null, true);
        Handler.drain();
        r.settle();
        if (r.backend.starts != 1 || r.state.getPhase() != VpnState.Phase.ERROR ||
                !"vpn_cleanup".equals(r.state.getErrorCode()))
            throw new AssertionError("uncertain cleanup must prevent replacement: " + r.state);
    }

    private static void revokedSessionDoesNotRestart() {
        var r = new RevocationOrderCheck.Rig();
        var host = new Host();
        r.enableSession(host.delegate);
        long[] lease = {0};
        host.deliver(1);
        r.controller.start(host, value -> { lease[0] = value; return Unit.INSTANCE; }, true);
        r.settle();
        if (!r.controller.revokeIfOwned(host, lease[0])) throw new AssertionError("synthetic revoke was not applied");
        host.deliver(2);
        r.controller.start(host, null, true);
        r.settle();
        if (r.backend.starts != 1 || r.state.getPhase() != VpnState.Phase.ERROR ||
                !"vpn_revoked".equals(r.state.getErrorCode()))
            throw new AssertionError("revoked session restarted: " + r.state);
    }

    private static void newestSystemDeliverySurvivesOldCompletion() {
        var r = new RevocationOrderCheck.Rig();
        var host = new Host();
        r.enableSession(host.delegate);
        host.deliver(1);
        r.controller.start(host, null, true);
        r.settle();
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain();
        host.deliver(2);
        r.controller.start(host, null, true);
        host.deliver(3);
        r.controller.start(host, null, true);
        Handler.drain();
        r.settle();
        if (r.backend.starts != 2 || !host.foreground || host.finishedStartId == 3)
            throw new AssertionError("multiple deliveries lost or restarted twice: starts=" + r.backend.starts +
                    ", finishedId=" + host.finishedStartId);
        r.controller.disconnect(null);
        r.settle();
    }

    private static void staleRevokeMustNotDiscardDeferredStart() {
        var r = new RevocationOrderCheck.Rig();
        var host = new Host();
        r.enableSession(host.delegate);
        long[] oldLease = {0}, currentLease = {0};
        host.deliver(1);
        r.controller.start(host, value -> { oldLease[0] = value; return Unit.INSTANCE; }, true);
        r.settle();
        r.controller.disconnect(null);
        r.settle();
        host.deliver(2);
        r.controller.start(host, value -> { currentLease[0] = value; return Unit.INSTANCE; }, true);
        r.settle();
        if (oldLease[0] == currentLease[0]) throw new AssertionError("synthetic lease did not change");
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain();
        host.deliver(3);
        r.controller.start(host, null, true);
        if (r.controller.revokeIfOwned(host, oldLease[0])) throw new AssertionError("stale revoke was accepted");
        Handler.drain();
        r.settle();
        if (r.backend.starts != 3 || !host.foreground || host.finishedStartId == 3)
            throw new AssertionError("stale revoke discarded deferred system delivery: starts=" + r.backend.starts);
        r.controller.disconnect(null);
        r.settle();
    }

    private static void destructionDiscardsDeferredStart() {
        var r = new RevocationOrderCheck.Rig();
        var host = new Host();
        r.enableSession(host.delegate);
        host.deliver(1);
        r.controller.start(host, null, true);
        r.settle();
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain();
        host.deliver(2);
        r.controller.start(host, null, true);
        r.controller.discardDeferredStart(host);
        r.controller.stop(host);
        Handler.drain();
        r.settle();
        if (r.backend.starts != 1) throw new AssertionError("destroyed host was restarted");
    }

    public static void main(String[] args) {
        switch (args[0]) {
            case "old_failure": newSystemStartSurvivesOldFailure(); break;
            case "explicit_stop": explicitUserStopIsNotOverridden(); break;
            case "running_duplicate": runningSessionDoesNotRestartOnDuplicateSystemDelivery(); break;
            case "cleanup_failure": cleanupFailureNeverRecreatesTunnel(); break;
            case "revoked": revokedSessionDoesNotRestart(); break;
            case "multi_delivery": newestSystemDeliverySurvivesOldCompletion(); break;
            case "stale_revoke": staleRevokeMustNotDiscardDeferredStart(); break;
            case "destroyed": destructionDiscardsDeferredStart(); break;
            default: throw new IllegalArgumentException("unknown synthetic service case");
        }
    }
}
