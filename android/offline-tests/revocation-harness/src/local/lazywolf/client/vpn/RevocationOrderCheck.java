package local.lazywolf.client.vpn;

import android.content.Context;
import android.net.Network;
import android.os.Handler;
import android.os.ParcelFileDescriptor;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.TimeUnit;
import kotlin.Unit;
import kotlin.jvm.functions.Function1;
import local.lazywolf.client.storage.ProfileStore;

/** Controlled-order checks against the actual compiled VpnController. */
public final class RevocationOrderCheck {
    static final class Worker extends AbstractExecutorService {
        private final ArrayDeque<Runnable> queue = new ArrayDeque<>();
        private boolean shutdown;
        @Override public void execute(Runnable command) { queue.addLast(command); }
        void drain() { while (!queue.isEmpty()) queue.removeFirst().run(); }
        boolean empty() { return queue.isEmpty(); }
        @Override public void shutdown() { shutdown = true; }
        @Override public List<Runnable> shutdownNow() { shutdown = true; var pending = new ArrayList<>(queue); queue.clear(); return pending; }
        @Override public boolean isShutdown() { return shutdown; }
        @Override public boolean isTerminated() { return shutdown && queue.isEmpty(); }
        @Override public boolean awaitTermination(long timeout, TimeUnit unit) { return isTerminated(); }
    }

    static final class Host implements VpnHost {
        public boolean hasRecordedRevocation(long lease) { return false; }
        public boolean isRecoveryAllowed() { return true; }
        boolean enabled;
        boolean failWatcherClose;
        boolean failWatcherStart;
        int finishes;
        int abandoned;
        int watcherCloses;
        ParcelFileDescriptor descriptor;
        @Override public ParcelFileDescriptor openTun(TunPlan plan) {
            if (!enabled) throw new AssertionError("unexpected TUN");
            descriptor = new ParcelFileDescriptor();
            return descriptor;
        }
        @Override public StartableNetworkWatcher createNetworkWatcher(Function1<? super NetworkSnapshot, Unit> listener) {
            if (!enabled) throw new AssertionError("unexpected network watcher");
            return new StartableNetworkWatcher() {
                @Override public void start() { if (failWatcherStart) throw new SecurityException("synthetic registration failure"); }
                @Override public void close() throws java.io.IOException { watcherCloses++; if (failWatcherClose) throw new java.io.IOException("synthetic watcher failure"); }
            };
        }
        @Override public void setUnderlying(Network[] networks) { if (!enabled) throw new AssertionError("unexpected underlying network"); }
        @Override public void notifyState(VpnState state) { if (!enabled) throw new AssertionError("unexpected notification"); }
        @Override public void finish() { finishes++; }
        @Override public void systemStartAbandoned() { abandoned++; }
    }

    static final class Backend implements VpnBackend {
        boolean enabled;
        boolean failStop;
        boolean failSinkRemoval;
        int sinkRemovals;
        int starts;
        int stops;
        Function1<? super String, Unit> sink;
        @Override public void prepare() { if (!enabled) throw new AssertionError("unexpected backend prepare"); }
        @Override public void setSink(Function1<? super String, Unit> value) {
            if (!enabled) throw new AssertionError("unexpected backend sink");
            if (value == null) { sinkRemovals++; if (failSinkRemoval) throw new IllegalStateException("synthetic sink failure"); }
            sink = value;
        }
        @Override public void networkChanged(String addresses) { if (!enabled) throw new AssertionError("unexpected network change"); }
        @Override public void start(int fd, String profile, byte[] privateKey, byte[] psk) {
            if (!enabled || fd != 73) throw new AssertionError("unexpected backend start");
            starts++;
            java.util.Arrays.fill(privateKey, (byte) 0);
            java.util.Arrays.fill(psk, (byte) 0);
        }
        @Override public void stop() {
            if (!enabled) throw new AssertionError("unexpected backend stop");
            stops++;
            if (failStop) throw new IllegalStateException("synthetic stop failure");
        }
        @Override public String status() { if (!enabled) throw new AssertionError("unexpected backend status"); return "{}"; }
    }

    static final class Rig {
        final Context context = new Context();
        final Worker worker = new Worker();
        final Worker journalWorker = new Worker();
        final JournalControllerCheck.Storage intentStore;
        final DesiredConnectionJournal journal;
        final ProfileStore store = new ProfileStore();
        final Backend backend = new Backend();
        final VpnController controller = new VpnController(context, store, worker, backend);
        VpnState state;
        Rig() { this(new JournalControllerCheck.Storage()); }
        Rig(JournalControllerCheck.Storage storage) {
            intentStore=storage;
            journal=new DesiredConnectionJournal(intentStore, () -> java.util.UUID.randomUUID());
            if (!Handler.empty()) throw new AssertionError("callback queue leaked from another test");
            controller.setJournalOverride$app_debug(journal);
            controller.setJournalExecutor$app_debug(journalWorker);
            controller.observe(next -> { state = next; return Unit.INSTANCE; });
        }
        void settle() {
            for (int i = 0; i < 100; i++) {
                journalWorker.drain();
                worker.drain();
                Handler.drain();
                if (journalWorker.empty() && worker.empty() && Handler.empty()) return;
            }
            throw new AssertionError("callbacks did not quiesce");
        }
        void phase(VpnState.Phase expected) {
            if (state.getPhase() != expected) throw new AssertionError("expected " + expected + ", got " + state);
        }
        // stop(host) without a user Disconnect models the Service ending on
        // its own; since 25219cd that is reported as vpn_foreground.
        void unrequestedStopError() {
            phase(VpnState.Phase.ERROR);
            if (!"vpn_foreground".equals(state.getErrorCode())) throw new AssertionError("expected unrequested-stop error: " + state);
        }
        // connect() records ACTIVE on the journal executor before it posts the
        // service launch (25219cd). Settle so the launch is actually requested,
        // as when the user cancels while Android is delivering the Service.
        void connectRequested() {
            controller.connect();
            settle();
            if (context.serviceRequests != 1) throw new AssertionError("expected one synthetic service request");
        }
        void revokedError() {
            phase(VpnState.Phase.ERROR);
            if (!"vpn_revoked".equals(state.getErrorCode())) throw new AssertionError("expected revoke error: " + state);
        }
        void enableSession(Host host) {
            store.enabled = true;
            backend.enabled = true;
            host.enabled = true;
        }
    }

    private static void pendingCancellation() {
        var r = new Rig();
        var host = new Host();
        int[] completed = {0};
        r.controller.connect();
        // Unlike connectRequested(), first check nothing launches before the journal write.
        if (r.context.serviceRequests != 0) throw new AssertionError("service requested before the journal write");
        r.settle();
        if (r.context.serviceRequests != 1) throw new AssertionError("expected one synthetic service request");
        r.controller.disconnect(() -> { completed[0]++; return Unit.INSTANCE; });
        r.controller.start(host);
        if (completed[0] != 0) throw new AssertionError("disconnect callback ran before cleanup");
        r.settle();
        r.phase(VpnState.Phase.STOPPED);
        if (host.finishes != 1 || completed[0] != 1)
            throw new AssertionError("cancelled pending host or callback did not finish once");
    }

    private static void otherHostCannotRevokeReplacement() {
        var r = new Rig();
        var oldHost = new Host();
        var nextHost = new Host();
        r.controller.start(oldHost);
        r.controller.start(nextHost);
        r.controller.fail(oldHost, "vpn_revoked");
        r.phase(VpnState.Phase.STARTING);
        r.controller.stop(nextHost);
        r.settle();
        r.unrequestedStopError();
        if (oldHost.finishes != 1 || nextHost.finishes != 1) throw new AssertionError("host cleanup did not finish once");
    }

    private static void sameHostLateFailureIsAmbiguous() {
        var r = new Rig();
        var reusedHost = new Host();
        r.controller.start(reusedHost);
        r.controller.stop(reusedHost);
        r.settle();
        r.unrequestedStopError();
        r.controller.start(reusedHost);
        // fail(host, code) carries no request generation. This direct call
        // demonstrates the limitation; it does not simulate Binder delivery.
        r.controller.fail(reusedHost, "vpn_revoked");
        r.settle();
        r.revokedError();
        System.out.println("KNOWN GAP: same-host fail cannot identify the old request");
    }

    private static void oldFailureCanClaimIdleController() {
        var r = new Rig();
        var oldHost = new Host();
        r.controller.start(oldHost);
        r.controller.stop(oldHost);
        r.settle();
        r.unrequestedStopError();
        r.controller.fail(oldHost, "vpn_revoked");
        r.settle();
        r.revokedError();
        System.out.println("KNOWN GAP: fail can claim an idle controller");
    }

    private static void failureCanOverridePendingCancellation() {
        var r = new Rig();
        var host = new Host();
        int[] completed = {0};
        r.connectRequested();
        r.controller.disconnect(() -> { completed[0]++; return Unit.INSTANCE; });
        r.controller.fail(host, "vpn_revoked");
        r.controller.start(host);
        if (completed[0] != 0) throw new AssertionError("disconnect callback ran before cleanup");
        r.settle();
        r.revokedError();
        if (completed[0] != 1) throw new AssertionError("pending cancellation callback was lost");
        System.out.println("KNOWN GAP: direct fail(vpn_revoked) can override a pending cancellation; " +
            "the service's owned-revocation path is checked separately");
    }

    private static void disconnectBeforeRevokeWins() {
        var r = new Rig();
        var host = new Host();
        int[] completed = {0};
        r.controller.start(host);
        r.controller.disconnect(() -> { completed[0]++; return Unit.INSTANCE; });
        r.controller.fail(host, "vpn_revoked");
        if (completed[0] != 0) throw new AssertionError("disconnect callback ran before cleanup");
        r.settle();
        r.phase(VpnState.Phase.STOPPED);
        if (completed[0] != 1 || host.finishes != 1)
            throw new AssertionError("explicit disconnect did not finish once");
    }

    private static void pendingCancellationSurvivesPreStartError(String code) {
        var r = new Rig();
        var host = new Host();
        int[] completed = {0, 0};
        r.connectRequested();
        r.controller.disconnect(() -> { completed[0]++; return Unit.INSTANCE; });
        // Mirrors the controller calls when Service prepare/foreground fails:
        // that branch calls fail and never calls start(host).
        r.controller.fail(host, code);
        r.controller.fail(host, code); // duplicate delivery while stopping
        r.controller.stop(host); // Service destruction while cleanup is pending
        r.controller.disconnect(() -> { completed[1]++; return Unit.INSTANCE; });
        if (completed[0] != 0 || completed[1] != 0) throw new AssertionError("cancellation callback ran before cleanup");
        r.settle();
        r.phase(VpnState.Phase.STOPPED);
        if (r.state.getErrorCode() != null || completed[0] != 1 || completed[1] != 1 || host.finishes != 1 ||
                r.backend.starts != 0 || r.backend.stops != 0 || host.watcherCloses != 0)
            throw new AssertionError("cancelled pre-start failure did not finish once: " + r.state);
    }

    private static void uncancelledPreStartErrorRemainsVisible(String code, boolean systemLaunch) {
        var r = new Rig();
        var host = new Host();
        if (!systemLaunch) r.connectRequested();
        r.controller.fail(host, code);
        r.settle();
        r.phase(VpnState.Phase.ERROR);
        if (!code.equals(r.state.getErrorCode()) || host.finishes != 1 || r.backend.starts != 0)
            throw new AssertionError("uncancelled pre-start failure was hidden: " + r.state);
    }

    private static void disconnectDuringRevokeCleanup() {
        var r = new Rig();
        var host = new Host();
        int[] completed = {0};
        r.controller.start(host);
        r.controller.fail(host, "vpn_revoked");
        r.controller.disconnect(() -> { completed[0]++; return Unit.INSTANCE; });
        if (completed[0] != 0) throw new AssertionError("disconnect callback ran before cleanup");
        r.settle();
        r.revokedError();
        if (completed[0] != 1 || host.finishes != 1)
            throw new AssertionError("disconnect during revoke did not finish once");
        System.out.println("CURRENT BEHAVIOR: disconnect during revoke cleanup retains the error");
    }

    private static void activeSessionCleanupFailureIsVisible(boolean failWatcher) {
        var r = new Rig();
        var host = new Host();
        r.enableSession(host);
        r.controller.start(host);
        r.settle();
        r.phase(VpnState.Phase.WAITING_NETWORK);
        if (r.backend.starts != 1 || host.descriptor == null || !host.descriptor.detached || !host.descriptor.closed)
            throw new AssertionError("synthetic session was not handed off and closed correctly");
        if (!java.util.Arrays.equals(r.store.lastMaterial.getPrivateKey(), new byte[2]) ||
            !java.util.Arrays.equals(r.store.lastMaterial.getPresharedKey(), new byte[2]))
            throw new AssertionError("synthetic key material was not cleared");
        r.backend.failStop = !failWatcher;
        host.failWatcherClose = failWatcher;
        int[] completed = {0};
        r.controller.disconnect(() -> { completed[0]++; return Unit.INSTANCE; });
        r.settle();
        r.phase(VpnState.Phase.ERROR);
        // disconnect(onStopped) runs its callback only after a clean stop (25219cd).
        if (!"vpn_cleanup".equals(r.state.getErrorCode()) || completed[0] != 0 ||
            r.backend.stops != 1 || host.watcherCloses != 1 || host.finishes != 1)
            throw new AssertionError("cleanup failure not retained: " + r.state + " completed=" + completed[0] + " stops=" + r.backend.stops + " watcherCloses=" + host.watcherCloses + " finishes=" + host.finishes);
    }

    public static void main(String[] args) {
        pendingCancellation();
        otherHostCannotRevokeReplacement();
        sameHostLateFailureIsAmbiguous();
        oldFailureCanClaimIdleController();
        failureCanOverridePendingCancellation();
        pendingCancellationSurvivesPreStartError("vpn_permission");
        pendingCancellationSurvivesPreStartError("vpn_foreground");
        System.out.println("Pending cancellation retained for pre-start vpn_permission and vpn_foreground failures");
        uncancelledPreStartErrorRemainsVisible("vpn_permission", false);
        uncancelledPreStartErrorRemainsVisible("vpn_foreground", false);
        uncancelledPreStartErrorRemainsVisible("vpn_permission", true);
        uncancelledPreStartErrorRemainsVisible("vpn_foreground", true);
        disconnectBeforeRevokeWins();
        disconnectDuringRevokeCleanup();
        activeSessionCleanupFailureIsVisible(false);
        activeSessionCleanupFailureIsVisible(true);
        System.out.println("Controlled VpnController baseline checks completed; gaps above are not fixes");
    }
}
