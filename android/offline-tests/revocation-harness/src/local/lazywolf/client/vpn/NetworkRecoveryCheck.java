package local.lazywolf.client.vpn;

import android.content.Context;
import android.net.Network;
import android.os.Handler;
import android.os.ParcelFileDescriptor;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import kotlin.Unit;
import kotlin.jvm.functions.Function1;
import local.lazywolf.client.storage.ProfileStore;

/** Controller recovery targets with fake native/FD/network; not a device test. */
public final class NetworkRecoveryCheck {
    static final class Host implements VpnHost {
        public boolean hasRecordedRevocation(long lease) { return false; }
        final List<String> order;
        Function1<? super NetworkSnapshot, Unit> listener;
        int opens, watchers, closes, finishes;
        Backend backend;
        boolean failUnderlyingAfterFailure;
        boolean deduplicateUnderlying = true;
        Network[] underlying;
        int permissionChecks, denyAtCheck = Integer.MAX_VALUE;
        boolean modelPreparePreconsent, otherVpnActive, reclaimedOtherVpn;
        public boolean isRecoveryAllowed() {
            // Conditional model of Android 10 AOSP VpnService.prepare(): a
            // pre-consented app can become prepared, revoking a different VPN.
            // This is not evidence of an actual device or OEM implementation.
            if (modelPreparePreconsent && otherVpnActive) {
                otherVpnActive = false;
                reclaimedOtherVpn = true;
            }
            return ++permissionChecks < denyAtCheck;
        }
        Host(List<String> order) { this.order = order; }
        @Override public ParcelFileDescriptor openTun(TunPlan plan) {
            order.add("open");
            // Conditional model of AOSP Builder.establish() returning null
            // when a different VPN is prepared. No Android API is called.
            if (otherVpnActive) return null;
            return new ParcelFileDescriptor(100 + ++opens);
        }
        @Override public StartableNetworkWatcher createNetworkWatcher(Function1<? super NetworkSnapshot, Unit> listener) {
            this.listener = listener;
            watchers++;
            return new StartableNetworkWatcher() {
                @Override public void start() { }
                @Override public void close() { closes++; }
            };
        }
        void event(String address) {
            if (listener == null) throw new AssertionError("watcher was not installed");
            listener.invoke(new NetworkSnapshot(null, address));
        }
        void explicitEvent(String address) {
            if (listener == null) throw new AssertionError("watcher was not installed");
            listener.invoke(new NetworkSnapshot(new Network[] {new Network()}, address));
        }
        @Override public void setUnderlying(Network[] networks) {
            // Model the Service contract that unchanged null follows routing
            // without touching an already-closed interface. This fake does not
            // itself verify the Android LwVpnService implementation.
            if (deduplicateUnderlying && java.util.Arrays.equals(underlying, networks)) return;
            if (failUnderlyingAfterFailure && backend.failed)
                throw new IllegalStateException("synthetic interface no longer exists");
            underlying = networks == null ? null : networks.clone();
        }
        @Override public void notifyState(VpnState state) { }
        @Override public void finish() { finishes++; }
        @Override public void systemStartAbandoned() { }
    }

    static final class Backend implements VpnBackend {
        final List<String> order;
        final List<Function1<? super String, Unit>> sinks = new ArrayList<>();
        final Set<Integer> descriptors = new HashSet<>();
        Function1<? super String, Unit> sink;
        int starts, stops;
        long revision, attemptRevision;
        boolean ready, failed, stopped, failStop, stopRequired, failStatusLinkage;
        Runnable onStart;
        String code = "start_network";
        Backend(List<String> order) { this.order = order; }
        @Override public void prepare() { }
        @Override public void setSink(Function1<? super String, Unit> next) {
            sink = next;
            if (next != null) sinks.add(next);
        }
        @Override public void networkChanged(String addresses) {
            revision++;
            ready = !addresses.isEmpty();
        }
        @Override public void start(int fd, String profile, byte[] privateKey, byte[] psk) {
            order.add("start");
            if (stopRequired) throw new AssertionError("native attempt started before prior Stop completed");
            if (!descriptors.add(fd)) throw new AssertionError("native attempt reused synthetic descriptor " + fd);
            starts++;
            failed = false;
            stopped = false;
            attemptRevision = revision;
            java.util.Arrays.fill(privateKey, (byte) 0);
            java.util.Arrays.fill(psk, (byte) 0);
            if (onStart != null) onStart.run();
        }
        @Override public void stop() {
            order.add("stop");
            stops++;
            if (failStop) throw new IllegalStateException("injected stop failure");
            stopRequired = false;
            failed = false;
            stopped = true;
        }
        @Override public String status() {
            if (failStatusLinkage) throw new UnsatisfiedLinkError("synthetic JNI status failure");
            return "{\"state\":\"" + (failed ? "failed" : stopped ? "stopped" : "waiting_network") + "\",\"error_code\":\"" +
                (failed ? code : "") + "\",\"attempt_network_revision\":" + attemptRevision +
                ",\"network_revision\":" + revision + ",\"no_network\":" + !ready + "}";
        }
        void markFailure(String code, long attempt) {
            this.code = code;
            this.attemptRevision = attempt;
            failed = true;
            stopRequired = true;
            // A real failed Go attempt has already consumed/closed its TUN.
        }
        void deliverFailure() {
            if (sink == null) throw new AssertionError("native sink missing");
            sink.invoke(status());
        }
        void failure(String code, long attempt) { markFailure(code, attempt); deliverFailure(); }
    }

    /**
     * Since 25219cd the controller persists the desired state through a
     * journal. Back it with in-memory storage on the harness worker, so the
     * controller neither reads a missing file (UNKNOWN, which masks every
     * outcome as vpn_cleanup) nor keeps a real executor thread alive.
     */
    static VpnController controller(ProfileStore store, RevocationOrderCheck.Worker worker, Backend backend) {
        var controller = new VpnController(new Context(), store, worker, backend);
        controller.setJournalOverride$app_debug(new DesiredConnectionJournal(
            new JournalControllerCheck.Storage(), () -> java.util.UUID.randomUUID()));
        controller.setJournalExecutor$app_debug(worker);
        return controller;
    }

    static final class Rig {        final List<String> order = new ArrayList<>();
        final RevocationOrderCheck.Worker worker = new RevocationOrderCheck.Worker();
        final ProfileStore store = new ProfileStore();
        final Backend backend = new Backend(order);
        final Host host = new Host(order);
        final VpnController controller = NetworkRecoveryCheck.controller(store, worker, backend);
        VpnState state;
        long lease;
        Rig() {
            if (!Handler.empty()) throw new AssertionError("main queue leaked");
            store.enabled = true;
            host.backend = backend;
            controller.observe(next -> { state = next; return Unit.INSTANCE; });
            controller.start(host, value -> { lease = value; return Unit.INSTANCE; });
            settle();
            host.event("192.0.2.1");
            settle();
            backend.attemptRevision = backend.revision; // native started after initial ready event
            if (backend.starts != 1) throw new AssertionError("first attempt did not start");
        }
        void settle() {
            for (int i = 0; i < 100; i++) {
                worker.drain(); Handler.drain();
                if (worker.empty() && Handler.empty()) return;
            }
            throw new AssertionError("queues did not settle");
        }
        void ready(String address) { host.event(address); settle(); }
        void fail(String code) { backend.failure(code, backend.attemptRevision); settle(); }
        void assertStarts(int count) {
            if (backend.starts != count || host.opens != count || store.secretOpens != count)
                throw new AssertionError("expected " + count + " fresh starts, got starts=" + backend.starts +
                    ", fds=" + host.opens + ", keys=" + store.secretOpens + ", state=" + state);
        }
        void assertCleanRetry() {
            int firstStop = order.indexOf("stop"), lastOpen = order.lastIndexOf("open");
            if (firstStop < 0 || lastOpen <= firstStop || host.watchers != 1)
                throw new AssertionError("retry did not stop before fresh TUN or replaced watcher: " + order);
        }
    }

    private static void networkBeforeFailure() {
        var r = new Rig(); long attempt = r.backend.attemptRevision;
        r.ready("192.0.2.2");
        r.backend.failure("start_network", attempt); r.settle();
        r.assertStarts(2); r.assertCleanRetry();
        r.controller.disconnect(null); r.settle();
    }

    private static void networkAfterFailure() {
        var r = new Rig(); r.fail("start_network"); r.assertStarts(1);
        r.ready(""); r.assertStarts(1);
        r.ready("192.0.2.2"); r.assertStarts(2); r.assertCleanRetry();
        r.controller.disconnect(null); r.settle();
    }

    private static void otherVpnBeforeRevokeMustNotBeReclaimed(boolean unsafePrepare) {
        var r = new Rig();
        r.fail("start_network");
        r.assertStarts(1);
        // Model a different VPN taking ownership while our Binder revoke has
        // not yet arrived. A permission check must not reclaim ownership.
        r.host.otherVpnActive = true;
        r.host.modelPreparePreconsent = unsafePrepare;
        r.ready("192.0.2.2");
        if (r.host.reclaimedOtherVpn || !r.host.otherVpnActive) {
            throw new AssertionError("automatic recovery called a modeled side-effecting prepare and displaced another VPN");
        }
        if (r.backend.starts != 1) throw new AssertionError("recovery started while another VPN owned the system");
        if (r.state.getPhase() != VpnState.Phase.ERROR || !"vpn_permission".equals(r.state.getErrorCode()) ||
                r.host.closes != 1 || r.host.finishes != 1 || r.backend.stops != 2 || r.backend.sink != null) {
            throw new AssertionError("not-prepared failure must clean resources and show the permission error: " + r.state);
        }
        r.controller.disconnect(null); r.settle();
    }

    /**
     * Negative control: a host that models prepare() as a side-effecting
     * ownership probe must be caught by the same check that the real host
     * passes. The product never calls prepare() during recovery
     * (LwVpnService.isRecoveryAllowed), so only this modeled host fails.
     */
    private static void unsafePrepareModelIsDetected() {
        try {
            otherVpnBeforeRevokeMustNotBeReclaimed(true);
        } catch (AssertionError expected) {
            if (String.valueOf(expected.getMessage()).startsWith("automatic recovery called a modeled side-effecting prepare")) {
                System.out.println("Expected failure: unsafe prepare model was detected");
                return;
            }
            throw expected;
        }
        throw new AssertionError("negative control passed: the unsafe prepare model was not detected");
    }

    private static void networkAfterTunClosedBeforeFailureCallback() {
        var r = new Rig(); long attempt = r.backend.attemptRevision;
        r.backend.markFailure("start_network", attempt);
        r.host.deduplicateUnderlying = false;
        r.host.failUnderlyingAfterFailure = true;
        r.ready("192.0.2.2");
        if (r.state.getPhase() == VpnState.Phase.ERROR)
            throw new AssertionError("event while failed status is pending terminated the lease: " + r.state);
        r.backend.deliverFailure(); r.settle();
        r.assertStarts(2); r.assertCleanRetry();
        r.controller.disconnect(null); r.settle();
    }

    private static void underlyingFailureIsTerminal() {
        var r = new Rig(); long attempt = r.backend.attemptRevision;
        r.backend.markFailure("start_network", attempt);
        r.host.deduplicateUnderlying = false;
        r.host.failUnderlyingAfterFailure = true;
        r.host.explicitEvent("192.0.2.2"); r.settle();
        r.assertStarts(1);
        if (r.state.getPhase() != VpnState.Phase.ERROR || !"vpn_network".equals(r.state.getErrorCode()))
            throw new AssertionError("host network error not reported: " + r.state);
    }

    private static void staleSinkCannotRestartOrStopReplacement() {
        var r = new Rig(); var oldSink = r.backend.sinks.get(0); long attempt = r.backend.attemptRevision;
        r.ready("192.0.2.2"); r.backend.failure("start_network", attempt); r.settle(); r.assertStarts(2);
        int stops = r.backend.stops;
        oldSink.invoke("{\"state\":\"failed\",\"error_code\":\"start_network\",\"attempt_network_revision\":0,\"network_revision\":999,\"no_network\":false}");
        r.settle(); r.assertStarts(2);
        if (r.backend.stops != stops) throw new AssertionError("old sink stopped replacement");
        r.controller.disconnect(null); r.settle();
    }

    private static void cancelledOrRevoked(boolean revoke) {
        var r = new Rig(); r.fail("start_network"); r.assertStarts(1);
        if (revoke) {
            if (!r.controller.revokeIfOwned(r.host, r.lease)) throw new AssertionError("owned revoke rejected");
        } else r.controller.disconnect(null);
        r.settle(); r.host.event("192.0.2.2"); r.settle(); r.assertStarts(1);
    }

    private static void cleanupFailureCannotRetry() {
        var r = new Rig(); r.backend.failStop = true; long attempt = r.backend.attemptRevision;
        r.ready("192.0.2.2"); r.backend.failure("start_network", attempt); r.settle(); r.assertStarts(1);
        if (r.state.getPhase() != VpnState.Phase.ERROR || !"vpn_cleanup".equals(r.state.getErrorCode()))
            throw new AssertionError("unconfirmed native stop not reported: " + r.state);
    }

    private static void terminalFailureNeverRetries() {
        var r = new Rig(); r.fail("start"); r.ready("192.0.2.2"); r.assertStarts(1);
        if (r.state.getPhase() != VpnState.Phase.ERROR) throw new AssertionError("terminal failure was hidden");
    }

    private static void nativeStatusLinkageFailureCleansUp() {
        var r = new Rig();
        r.backend.markFailure("start_network", r.backend.attemptRevision);
        String pending = r.backend.status();
        r.backend.failStatusLinkage = true;
        r.backend.sink.invoke(pending);
        r.settle(); r.assertStarts(1);
        if (r.state.getPhase() != VpnState.Phase.ERROR || !"vpn_core".equals(r.state.getErrorCode()) ||
                r.host.closes != 1 || r.backend.stops != 1 || r.backend.sink != null)
            throw new AssertionError("JNI status failure did not clean watcher/native/sink: " + r.state);
        r.host.event("192.0.2.2"); r.settle(); r.assertStarts(1);
    }

    private static void retryBudgetStopsAtThree() {
        var r = new Rig();
        for (int i = 0; i < 3; i++) {
            r.fail("start_network");
            r.ready("192.0.2." + (i + 2));
            r.assertStarts(i + 2);
        }
        r.fail("start_network"); r.ready("192.0.2.9"); r.assertStarts(4);
        r.controller.disconnect(null); r.settle();
    }

    private static void pendingDescriptorCleanupCanRetry() {
        if (!Handler.empty()) throw new AssertionError("main queue leaked");
        var order = new ArrayList<String>();
        var worker = new RevocationOrderCheck.Worker();
        var store = new ProfileStore(); store.enabled = true;
        var host = new Host(order); host.denyAtCheck = 4;
        var backend = new Backend(order);
        var controller = controller(store, worker, backend);
        var result = new VpnState[1];
        controller.observe(next -> { result[0] = next; return Unit.INSTANCE; });
        ParcelFileDescriptor.failNextClose(101);
        controller.start(host);
        worker.drain(); Handler.drain();
        if (backend.starts != 0 || ParcelFileDescriptor.closeCount(101) != 0 ||
                result[0].getPhase() != VpnState.Phase.ERROR || !"vpn_cleanup".equals(result[0].getErrorCode()))
            throw new AssertionError("failed fd cleanup was not retained: " + result[0]);
        controller.disconnect(null);
        for (int i = 0; i < 100 && (!worker.empty() || !Handler.empty()); i++) { worker.drain(); Handler.drain(); }
        if (backend.starts != 0 || ParcelFileDescriptor.closeCount(101) != 1 || backend.stops != 1 ||
                result[0].getPhase() != VpnState.Phase.STOPPED)
            throw new AssertionError("retry failed to release retained descriptor exactly once: " + result[0]);
    }

    private static void cancelDuringNativeStart() {
        if (!Handler.empty()) throw new AssertionError("main queue leaked");
        var order = new ArrayList<String>();
        var worker = new RevocationOrderCheck.Worker();
        var store = new ProfileStore(); store.enabled = true;
        var host = new Host(order);
        var backend = new Backend(order);
        var controller = controller(store, worker, backend);
        var result = new VpnState[1];
        controller.observe(next -> { result[0] = next; return Unit.INSTANCE; });
        backend.onStart = () -> controller.disconnect(null); // synthetic main cancellation during native call
        controller.start(host);
        for (int i = 0; i < 100 && (!worker.empty() || !Handler.empty()); i++) { worker.drain(); Handler.drain(); }
        if (backend.starts != 1 || backend.stops != 1 || ParcelFileDescriptor.closeCount(101) != 0 ||
                result[0].getPhase() != VpnState.Phase.STOPPED)
            throw new AssertionError("cancel during native start did not drain Go-owned descriptor: " + result[0]);
    }

    private static void compatibleStartWhileWaitingDoesNotRestart() {
        var r = new Rig(); r.fail("start_network"); r.assertStarts(1);
        r.controller.start(r.host, null, true); r.settle(); r.assertStarts(1);
        r.ready("192.0.2.2"); r.assertStarts(2);
        r.controller.disconnect(null); r.settle();
    }

    private static void revokedDuringFdHandoff(boolean afterTransfer) {
        if (!Handler.empty()) throw new AssertionError("main queue leaked");
        var order = new ArrayList<String>();
        var worker = new RevocationOrderCheck.Worker();
        var store = new ProfileStore(); store.enabled = true;
        var host = new Host(order); host.denyAtCheck = afterTransfer ? 5 : 4;
        var backend = new Backend(order);
        var controller = controller(store, worker, backend);
        var result = new VpnState[1];
        controller.observe(next -> { result[0] = next; return Unit.INSTANCE; });
        controller.start(host);
        for (int i = 0; i < 100 && (!worker.empty() || !Handler.empty()); i++) {
            worker.drain(); Handler.drain();
        }
        if (!worker.empty() || !Handler.empty()) throw new AssertionError("queues did not settle");
        int expectedStarts = afterTransfer ? 1 : 0;
        int expectedJavaCloses = afterTransfer ? 0 : 1;
        if (host.opens != 1 || backend.starts != expectedStarts || backend.stops != 1 ||
                ParcelFileDescriptor.closeCount(101) != expectedJavaCloses ||
                result[0].getPhase() != VpnState.Phase.ERROR || !"vpn_revoked".equals(result[0].getErrorCode()))
            throw new AssertionError("incorrect revoke/FD handoff: opens=" + host.opens + ", starts=" +
                backend.starts + ", native stops=" + backend.stops + ", java closes=" +
                ParcelFileDescriptor.closeCount(101) + ", state=" + result[0]);
    }

    /**
     * Some cases construct a controller with its real journal executor, a
     * non-daemon thread, so the JVM must be ended explicitly or a passing
     * case never exits.
     */
    public static void main(String[] args) {
        try {
            run(args);
        } catch (Throwable failure) {
            failure.printStackTrace();
            System.exit(1);
        }
        System.exit(0);
    }

    private static void run(String[] args) {
        switch (args[0]) {
            case "before": networkBeforeFailure(); break;
            case "after": networkAfterFailure(); break;
            case "other_vpn_before_revoke": otherVpnBeforeRevokeMustNotBeReclaimed(false); break;
            case "other_vpn_unsafe_model": unsafePrepareModelIsDetected(); break;
            case "event_after_fd_closed": networkAfterTunClosedBeforeFailureCallback(); break;
            case "underlying_error": underlyingFailureIsTerminal(); break;
            case "stale_sink": staleSinkCannotRestartOrStopReplacement(); break;
            case "stop": cancelledOrRevoked(false); break;
            case "revoke": cancelledOrRevoked(true); break;
            case "cleanup_failure": cleanupFailureCannotRetry(); break;
            case "terminal": terminalFailureNeverRetries(); break;
            case "status_linkage": nativeStatusLinkageFailureCleansUp(); break;
            case "budget": retryBudgetStopsAtThree(); break;
            case "revoke_before_handoff": revokedDuringFdHandoff(false); break;
            case "revoke_after_handoff": revokedDuringFdHandoff(true); break;
            case "fd_close_retry": pendingDescriptorCleanupCanRetry(); break;
            case "cancel_during_start": cancelDuringNativeStart(); break;
            case "system_while_waiting": compatibleStartWhileWaitingDoesNotRestart(); break;
            default: throw new IllegalArgumentException("unknown recovery case");
        }
    }
}
