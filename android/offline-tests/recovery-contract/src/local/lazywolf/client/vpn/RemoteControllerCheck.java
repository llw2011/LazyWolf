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
public final class RemoteControllerCheck {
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

    static final class Backend implements RemoteLifecycleBackend {
        final List<String> order;
        final List<Function1<? super String, Unit>> sinks = new ArrayList<>();
        final Set<Integer> descriptors = new HashSet<>();
        Function1<? super String, Unit> sink;
        int starts, stops;
        long revision, attemptRevision;
        boolean ready, failed, stopped, failStop, stopRequired, failStatusLinkage;
        Runnable onStart;
        kotlin.jvm.functions.Function0<Unit> death;
        boolean failSinkOnce, dieOnNetwork, failNetwork;
        @Override public void setDeathListener(kotlin.jvm.functions.Function0<Unit> value) { death=value; }
        @Override public void releaseAfterStop() { }
        @SuppressWarnings("unchecked") static <T extends Throwable> void throwAny(Throwable t) throws T { throw (T)t; }
        String code = "start_network";
        Backend(List<String> order) { this.order = order; }
        @Override public void prepare() { }
        @Override public void setSink(Function1<? super String, Unit> next) {
            if(next==null && failSinkOnce) { failSinkOnce=false; throw new IllegalStateException("sink timeout"); }
            sink = next;
            if (next != null) sinks.add(next);
        }
        @Override public void networkChanged(String addresses) {
            if(failNetwork) { failNetwork=false; throw new IllegalStateException("network timeout"); }
            if(dieOnNetwork) { dieOnNetwork=false; Backend.<RuntimeException>throwAny(new NativeWorkerDiedException()); }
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
            sink=null;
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

    static final class Rig {
        final List<String> order = new ArrayList<>();
        final RevocationOrderCheck.Worker worker = new RevocationOrderCheck.Worker();
        final RevocationOrderCheck.Worker journalWorker = new RevocationOrderCheck.Worker();
        final JournalControllerCheck.Storage intentStore = new JournalControllerCheck.Storage();
        final ProfileStore store = new ProfileStore();
        final Backend backend = new Backend(order);
        final Host host = new Host(order);
        final VpnController controller = new VpnController(new Context(), store, worker, backend);
        VpnState state;
        long lease;
        Rig() {
            if (!Handler.empty()) throw new AssertionError("main queue leaked");
            store.enabled = true;
            host.backend = backend;
            controller.setJournalOverride$app_debug(new DesiredConnectionJournal(intentStore, () -> java.util.UUID.randomUUID()));
            controller.setJournalExecutor$app_debug(journalWorker);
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
                journalWorker.drain(); worker.drain(); Handler.drain();
                if (journalWorker.empty() && worker.empty() && Handler.empty()) return;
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

    static int checks;
    static void check(boolean ok,String why) { checks++; if(!ok) throw new AssertionError(why); }
    static void deathRecoversOnce() {
        var r=new Rig(); var old=r.backend.death;
        check(old!=null,"missing death listener"); old.invoke(); r.settle();
        check(r.backend.starts==2 && r.host.opens==2 && r.host.watchers==1,"death failed to reopen once");
        old.invoke(); r.settle(); check(r.backend.starts==2,"stale callback reopened");
        r.backend.death.invoke(); r.settle();
        check(r.backend.starts==2 && r.state.getPhase()==VpnState.Phase.ERROR,"second death not bounded");
        r.controller.disconnect(null); r.settle();
    }
    static void networkCallDeath() {
        var r=new Rig(); r.backend.dieOnNetwork=true; r.ready("192.0.2.3");
        check(r.backend.starts==2 && r.host.opens==2,"death during network did not recover");
        r.controller.disconnect(null); r.settle();
    }
    static void stopBeforeLateDeath() {
        var r=new Rig(); var old=r.backend.death; r.controller.disconnect(null); old.invoke(); r.settle();
        check(r.backend.starts==1 && r.state.getPhase()==VpnState.Phase.STOPPED,"late death restarted stopped session");
    }
    static void sinkFailureThenStop() {
        var r=new Rig(); r.backend.failSinkOnce=true; r.controller.disconnect(null); r.settle();
        check(r.backend.stops==1 && r.state.getPhase()==VpnState.Phase.STOPPED,"confirmed remote stop did not clear sink debt");
    }
    static void waitingNetworkThenStop() {
        var r=new Rig(); r.fail("start_network");
        check(r.backend.stops==1,"failed attempt not stopped"); r.ready("");
        r.controller.disconnect(null); r.settle();
        check(r.backend.stops==2 && r.state.getPhase()==VpnState.Phase.STOPPED,"waiting remote network not stopped");
    }
    static void waitingTimeoutPreservesDebt() {
        var r=new Rig(); r.fail("start_network");
        r.backend.failStop=true; r.backend.failNetwork=true; r.ready("");
        check(r.state.getPhase()==VpnState.Phase.ERROR && "vpn_cleanup".equals(r.state.getErrorCode()),
            "unconfirmed remote stop lost cleanup debt");
        int before=r.backend.stops; r.backend.failStop=false; r.controller.disconnect(null); r.settle();
        check(r.backend.stops>before && r.state.getPhase()==VpnState.Phase.STOPPED,"explicit cleanup retry failed");
    }
    public static void main(String[] args) {
        deathRecoversOnce(); networkCallDeath(); stopBeforeLateDeath(); sinkFailureThenStop(); waitingNetworkThenStop(); waitingTimeoutPreservesDebt();
        System.out.println("PASS RemoteControllerCheck: "+checks+" assertions");
    }
}
