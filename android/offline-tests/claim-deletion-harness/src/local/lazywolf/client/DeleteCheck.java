package local.lazywolf.client;

import android.os.Handler;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import kotlin.Unit;
import kotlin.jvm.functions.Function1;
import local.lazywolf.client.storage.ProfileStore;

/** Executes the compiled coordinator with isolated, deterministic fakes. */
public final class DeleteCheck {
    static final class Worker extends AbstractExecutorService {
        final ArrayDeque<Runnable> work = new ArrayDeque<>();
        boolean reject;
        @Override public void execute(Runnable task) { if (reject) throw new RejectedExecutionException(); work.add(task); }
        void drain() { while (!work.isEmpty()) work.remove().run(); }
        @Override public void shutdown() { reject = true; }
        @Override public List<Runnable> shutdownNow() { reject = true; var result = new ArrayList<>(work); work.clear(); return result; }
        @Override public boolean isShutdown() { return reject; }
        @Override public boolean isTerminated() { return reject && work.isEmpty(); }
        @Override public boolean awaitTermination(long timeout, TimeUnit unit) { return isTerminated(); }
    }
    static final class Gate implements ProfileDeleteGate {
        Function1<? super Boolean, Unit> callback;
        int requests, releases, clears;
        @Override public void disconnectForDeletion(Function1<? super Boolean, Unit> cb) { requests++; callback = cb; }
        @Override public void endProfileEdit() { releases++; }
        @Override public void clearSessionDetails() { clears++; }
        void deliver(boolean ok) { callback.invoke(ok); }
    }
    static final class Rig {
        final Worker worker = new Worker();
        final ProfileStore store = new ProfileStore();
        final ClaimCoordinator coordinator = new ClaimCoordinator(store, worker);
        ClaimCoordinator.State state;
        Rig() {
            coordinator.observe(s -> { state = s; return Unit.INSTANCE; });
            Handler.drain(); worker.drain(); Handler.drain();
            if (state.getPhase() != ClaimCoordinator.Phase.SAVED) throw new AssertionError(state);
        }
    }
    static void require(boolean b, String message) { if (!b) throw new AssertionError(message); }
    public static void main(String[] args) {
        {
            Rig r = new Rig(); Gate g = new Gate();
            r.coordinator.deleteSavedAfterDisconnect(g);
            r.coordinator.deleteSavedAfterDisconnect(g);
            require(g.requests == 1 && r.state.getDeletingConnection() && r.store.deletes == 0, "reservation wait");
            g.deliver(false);
            require(r.state.getDeleteBlocked() && !r.state.getDeletingConnection() && r.store.present && g.releases == 0, "failed stop must retain profile");
        }
        {
            Rig r = new Rig(); Gate g = new Gate();
            r.coordinator.deleteSavedAfterDisconnect(g); g.deliver(true);
            require(g.releases == 0 && r.store.deletes == 0 && r.state.getDeletingConnection(), "reservation released before worker");
            g.deliver(true); // duplicate callback is ignored
            r.worker.drain();
            require(g.releases == 0 && r.store.deletes == 1, "reservation released before main completion");
            Handler.drain();
            require(g.releases == 1 && g.clears == 1 && !r.store.present && r.state.getPhase() == ClaimCoordinator.Phase.EMPTY, "completion");
        }
        {
            Rig r = new Rig(); Gate g = new Gate();
            r.worker.reject = true;
            r.coordinator.deleteSavedAfterDisconnect(g); g.deliver(true);
            require(g.releases == 1 && g.clears == 0 && r.store.present && r.state.getDeleteBlocked(), "worker rejection");
        }
        System.out.println("Deletion reservation checks passed with isolated fake store and gate");
    }
}
