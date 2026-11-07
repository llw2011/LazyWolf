package local.lazywolf.client.vpn;

import java.lang.reflect.Method;
import kotlin.Unit;
import kotlin.jvm.functions.Function1;

/** Target contract for a future owned-revocation implementation. */
public final class LeaseContractCheck {
    private static Method startWithLease;
    private static Method revoke;
    private static Method disconnectHost;
    private static Class<?> fenceClass;
    private static Method bind;
    private static Method capture;
    private static Method recorded;

    private static long start(RevocationOrderCheck.Rig r, RevocationOrderCheck.Host host) throws Exception {
        long[] lease = {-1};
        Function1<Long, Unit> listener = value -> { lease[0] = value; return Unit.INSTANCE; };
        startWithLease.invoke(r.controller, host, listener);
        if (lease[0] < 0) throw new AssertionError("controller did not publish the owned lease");
        return lease[0];
    }

    private static boolean revoke(RevocationOrderCheck.Rig r, RevocationOrderCheck.Host host, long lease) throws Exception {
        return (boolean) revoke.invoke(r.controller, host, lease);
    }

    private static void equalsValue(Object expected, Object actual, String message) {
        if (expected == null ? actual != null : !expected.equals(actual))
            throw new AssertionError(message + ": expected " + expected + ", got " + actual);
    }

    private static void fenceCapturesBeforeDestroyAndRejectsOldLease() throws Exception {
        Object fence = fenceClass.getConstructor().newInstance();
        equalsValue(null, capture.invoke(fence), "unbound revoke");
        bind.invoke(fence, 1L);
        equalsValue(1L, recorded.invoke(fence), "revoke before first bind was lost");
        equalsValue(1L, capture.invoke(fence), "captured lease");
        bind.invoke(fence, 1L); // Duplicate start of the same service session.
        equalsValue(1L, recorded.invoke(fence), "duplicate bind lost revoke");
        bind.invoke(fence, 2L);
        equalsValue(null, recorded.invoke(fence), "new lease inherited old revoke");
        equalsValue(2L, capture.invoke(fence), "new revoke lease");
    }

    private static void revokeBeforeDestroyAndRepeatedDelivery() throws Exception {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        long lease = start(r, host);
        Object fence = fenceClass.getConstructor().newInstance();
        bind.invoke(fence, lease);
        long captured = (Long) capture.invoke(fence); // Binder captures synchronously.
        if (!revoke(r, host, captured)) throw new AssertionError("owned revoke was rejected");
        r.controller.stop(host); // onDestroy after revoke; must not clear the error.
        if (revoke(r, host, captured)) throw new AssertionError("duplicate revoke was accepted");
        r.settle();
        r.revokedError();
        if (host.finishes != 1) throw new AssertionError("host not finished once");
    }

    private static void destroyBeforePostedRevoke() throws Exception {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        long lease = start(r, host);
        Object fence = fenceClass.getConstructor().newInstance();
        bind.invoke(fence, lease);
        long postedLease = (Long) capture.invoke(fence);
        // Destroy consumes the recorded revoke before the posted callback runs.
        if (!revoke(r, host, (Long) recorded.invoke(fence))) throw new AssertionError("destroy lost captured revoke");
        if (revoke(r, host, postedLease)) throw new AssertionError("late posted revoke ran twice");
        r.settle();
        r.revokedError();
    }

    private static void explicitStopBeforeAndAfterRevoke() throws Exception {
        {
            var r = new RevocationOrderCheck.Rig();
            var host = new RevocationOrderCheck.Host();
            long lease = start(r, host);
            int[] complete = {0};
            r.controller.disconnect(() -> { complete[0]++; return Unit.INSTANCE; });
            if (revoke(r, host, lease)) throw new AssertionError("revoke overrode an earlier disconnect");
            r.settle();
            r.phase(VpnState.Phase.STOPPED);
            if (complete[0] != 1) throw new AssertionError("disconnect completion lost");
        }
        {
            var r = new RevocationOrderCheck.Rig();
            var host = new RevocationOrderCheck.Host();
            long lease = start(r, host);
            if (!revoke(r, host, lease)) throw new AssertionError("owned revoke was rejected");
            int[] complete = {0};
            r.controller.disconnect(() -> { complete[0]++; return Unit.INSTANCE; });
            r.settle();
            r.phase(VpnState.Phase.STOPPED);
            if (complete[0] != 1) throw new AssertionError("late disconnect completion lost");
        }
    }

    private static void oldHostAndSameHostOldLease() throws Exception {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        var other = new RevocationOrderCheck.Host();
        long old = start(r, host);
        r.controller.stop(host);
        r.settle();
        if (revoke(r, host, old)) throw new AssertionError("idle controller accepted old revoke");
        long current = start(r, host);
        if (current == old) throw new AssertionError("same host received old lease");
        if (revoke(r, host, old) || revoke(r, other, current)) throw new AssertionError("stale revoke acquired new request");
        disconnectHost.invoke(r.controller, other); // An old notification cannot stop another host.
        r.phase(VpnState.Phase.STARTING);
        r.controller.stop(host);
        r.settle();
        r.unrequestedStopError();
    }

    private static void pendingCancellationCannotBeClaimed() throws Exception {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        r.connectRequested();
        int[] complete = {0};
        r.controller.disconnect(() -> { complete[0]++; return Unit.INSTANCE; });
        if (revoke(r, host, 1)) throw new AssertionError("revoke claimed a pending cancellation");
        r.controller.start(host);
        r.settle();
        r.phase(VpnState.Phase.STOPPED);
        if (complete[0] != 1) throw new AssertionError("pending completion lost");
    }

    private static void cleanupFailureSurvivesLateDisconnect(boolean inherited, boolean failWatcher) throws Exception {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        r.enableSession(host);
        long lease = start(r, host);
        r.settle();
        r.phase(VpnState.Phase.WAITING_NETWORK);
        r.backend.failStop = !failWatcher;
        host.failWatcherClose = failWatcher;
        if (inherited) {
            // Worker cleanup happens first; its main-thread completion is held
            // in the synthetic Handler queue until after the revoke arrives.
            r.backend.sink.invoke("{\"state\":\"failed\"}");
            r.worker.drain();
            if (r.backend.stops != 1 || host.watcherCloses != 1)
                throw new AssertionError("natural-failure cleanup did not run");
        }
        if (!revoke(r, host, lease)) throw new AssertionError("owned revoke during cleanup was rejected");
        int[] completed = {0};
        r.controller.disconnect(() -> { completed[0]++; return Unit.INSTANCE; });
        r.settle();
        r.phase(VpnState.Phase.ERROR);
        equalsValue("vpn_cleanup", r.state.getErrorCode(), "cleanup failure was hidden by disconnect");
        // disconnect(onStopped) runs its callback only after a clean stop (25219cd).
        if (completed[0] != 0 || r.backend.stops != 1 || host.watcherCloses != 1 || host.finishes != 1)
            throw new AssertionError("cleanup or completion was repeated/lost");
        if (!java.util.Arrays.equals(r.store.lastMaterial.getPrivateKey(), new byte[2]) ||
            !java.util.Arrays.equals(r.store.lastMaterial.getPresharedKey(), new byte[2]))
            throw new AssertionError("synthetic secrets not cleared");
    }

    private static void cleanupFailureSurvivesNaturalFailureAndDisconnect(boolean failWatcher) throws Exception {
        var r = new RevocationOrderCheck.Rig();
        var host = new RevocationOrderCheck.Host();
        r.enableSession(host);
        start(r, host);
        r.settle();
        r.phase(VpnState.Phase.WAITING_NETWORK);
        r.backend.failStop = !failWatcher;
        host.failWatcherClose = failWatcher;
        // Natural failure drains the worker before its main completion. A
        // later explicit disconnect must not hide the failed cleanup.
        r.backend.sink.invoke("{\"state\":\"failed\"}");
        r.worker.drain();
        int[] completed = {0};
        r.controller.disconnect(() -> { completed[0]++; return Unit.INSTANCE; });
        r.settle();
        r.phase(VpnState.Phase.ERROR);
        equalsValue("vpn_cleanup", r.state.getErrorCode(), "natural failure cleanup was hidden by disconnect");
        // disconnect(onStopped) runs its callback only after a clean stop (25219cd).
        if (completed[0] != 0 || r.backend.stops != 1 || host.watcherCloses != 1 || host.finishes != 1)
            throw new AssertionError("natural failure cleanup or completion was repeated/lost");
    }

    public static void main(String[] args) throws Exception {
        try {
            startWithLease = VpnController.class.getMethod("start", VpnHost.class, Function1.class);
            revoke = VpnController.class.getMethod("revokeIfOwned", VpnHost.class, long.class);
            disconnectHost = VpnController.class.getMethod("disconnectHost", VpnHost.class);
            fenceClass = Class.forName("local.lazywolf.client.vpn.RevocationFence");
            bind = fenceClass.getMethod("bind", long.class);
            capture = fenceClass.getMethod("capture");
            recorded = fenceClass.getMethod("recorded");
        } catch (ClassNotFoundException | NoSuchMethodException missing) {
            throw new AssertionError("owned-revocation contract is not implemented", missing);
        }
        fenceCapturesBeforeDestroyAndRejectsOldLease();
        revokeBeforeDestroyAndRepeatedDelivery();
        destroyBeforePostedRevoke();
        explicitStopBeforeAndAfterRevoke();
        oldHostAndSameHostOldLease();
        pendingCancellationCannotBeClaimed();
        cleanupFailureSurvivesLateDisconnect(false, false);
        cleanupFailureSurvivesLateDisconnect(false, true);
        cleanupFailureSurvivesLateDisconnect(true, false);
        cleanupFailureSurvivesLateDisconnect(true, true);
        cleanupFailureSurvivesNaturalFailureAndDisconnect(false);
        cleanupFailureSurvivesNaturalFailureAndDisconnect(true);
        System.out.println("Owned-revocation controller contract checks passed on synthetic JVM fixtures");
    }
}
