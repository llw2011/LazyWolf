import java.io.IOException;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

public final class RecoveryMachineTest {
    private static int assertions;
    private static void check(boolean x, String message) { assertions++; if (!x) throw new AssertionError(message); }
    private static final class FakeJournal implements RecoveryMachine.Journal {
        enum Fault { NONE, BEFORE_WRITE, AFTER_WRITE, READ }
        RecoveryMachine.Record value = new RecoveryMachine.Record(RecoveryMachine.Status.EMPTY, null);
        Fault next = Fault.NONE;
        @Override public synchronized RecoveryMachine.Record read() throws Exception {
            if (next == Fault.READ) { next = Fault.NONE; throw new IOException("read failure"); }
            return value;
        }
        @Override public synchronized void write(RecoveryMachine.Record nextValue) throws Exception {
            Fault f = next; next = Fault.NONE;
            if (f == Fault.BEFORE_WRITE) throw new IOException("before write");
            value = nextValue;
            if (f == Fault.AFTER_WRITE) throw new IOException("after write");
        }
    }
    private static void ordinaryRecoveryAndNullDelivery() {
        FakeJournal j = new FakeJournal(); RecoveryMachine first = new RecoveryMachine(j);
        RecoveryMachine.Start start = first.userConnect();
        check(start.result == RecoveryMachine.Result.STARTED, "user starts");
        check(first.bindResult(start.binding, true) == RecoveryMachine.Result.ACTIVE, "initial bind completes");
        RecoveryMachine restarted = new RecoveryMachine(j);
        RecoveryMachine.Start resumed = restarted.stickyDelivery();
        check(resumed.result == RecoveryMachine.Result.STARTED, "null sticky can request current journal session");
        check(start.binding.session.equals(resumed.binding.session), "session survives, source is not asserted");
        check(first.bindResult(start.binding, true) == RecoveryMachine.Result.DUPLICATE, "old machine remains separate test object");
        check(restarted.bindResult(start.binding, true) == RecoveryMachine.Result.STALE, "old process callback fenced");
        check(restarted.stickyDelivery().result == RecoveryMachine.Result.DUPLICATE, "duplicate sticky delivery ignored");
        check(restarted.bindResult(resumed.binding, true) == RecoveryMachine.Result.ACTIVE, "new process bind completes");
    }
    private static void bindGeneration() {
        FakeJournal j = new FakeJournal(); RecoveryMachine m = new RecoveryMachine(j);
        RecoveryMachine.Binding old = m.userConnect().binding;
        RecoveryMachine.Binding fresh = m.replaceBinding(old).binding;
        check(fresh != null && fresh.generation > old.generation, "new bind generation");
        check(m.bindResult(old, true) == RecoveryMachine.Result.STALE, "old connected callback ignored");
        for (int i = 0; i < 3; i++)
            check(m.bindingDied(old) == RecoveryMachine.Result.STALE, "old disconnect/death/null callback ignored");
        check(m.bindResult(fresh, true) == RecoveryMachine.Result.ACTIVE, "new bind survives old callbacks");
        check(m.active(), "new connection remains active");
    }
    private static void stopsAndOldNotification() {
        FakeJournal j = new FakeJournal(); RecoveryMachine m = new RecoveryMachine(j);
        RecoveryMachine.Binding old = m.userConnect().binding;
        check(m.notificationStop(old.session) == RecoveryMachine.Result.STOPPED, "stop during pending bind");
        check(m.bindResult(old, true) == RecoveryMachine.Result.STALE, "late connect fenced");
        check(new RecoveryMachine(j).stickyDelivery().result == RecoveryMachine.Result.BLOCKED, "committed stop survives rebuild");
        RecoveryMachine.Binding fresh = m.userConnect().binding;
        check(!fresh.session.equals(old.session), "new session differs");
        check(m.notificationStop(old.session) == RecoveryMachine.Result.STALE, "old notification cannot stop new session");
        check(m.bindingDied(old) == RecoveryMachine.Result.STALE, "old session death cannot stop new binding");
        check(m.bindResult(fresh, true) == RecoveryMachine.Result.ACTIVE, "new session unaffected");
        RecoveryMachine cold = new RecoveryMachine(j);
        check(cold.notificationStop(fresh.session) == RecoveryMachine.Result.STOPPED, "cold notification matches durable session before bind");
        check(cold.stickyDelivery().result == RecoveryMachine.Result.BLOCKED, "cold stop blocks later sticky");
        RecoveryMachine other = new RecoveryMachine(j);
        check(other.notificationStop(old.session) == RecoveryMachine.Result.STALE, "stale cold notification rejected");
    }
    private static void observedRevoke() {
        FakeJournal j = new FakeJournal(); RecoveryMachine m = new RecoveryMachine(j);
        RecoveryMachine.Binding b = m.userConnect().binding;
        check(m.observedStop(UUID.randomUUID()) == RecoveryMachine.Result.STALE, "old revoke cannot cancel active session");
        check(m.observedStop(b.session) == RecoveryMachine.Result.STOPPED, "observed revoke commits disarm");
        check(m.bindResult(b, true) == RecoveryMachine.Result.STALE, "revoke fences pending attach");
        check(new RecoveryMachine(j).stickyDelivery().result == RecoveryMachine.Result.BLOCKED, "revoke tombstone survives reconstruction");
    }
    private static void failureCases() {
        FakeJournal j = new FakeJournal(); RecoveryMachine m = new RecoveryMachine(j);
        RecoveryMachine.Binding b = m.userConnect().binding;
        check(m.bindResult(b, false) == RecoveryMachine.Result.STOPPED, "failed attach disarms");
        check(new RecoveryMachine(j).stickyDelivery().result == RecoveryMachine.Result.BLOCKED, "attach failure persists");

        m = new RecoveryMachine(j); b = m.userConnect().binding; j.next = FakeJournal.Fault.BEFORE_WRITE;
        check(m.bindResult(b, false) == RecoveryMachine.Result.UNCERTAIN, "failed attach and disarm not acknowledged");
        check(!m.healthy() && m.bindResult(b, true) == RecoveryMachine.Result.UNCERTAIN, "same process fails closed");
        RecoveryMachine restarted = new RecoveryMachine(j);
        check(restarted.stickyDelivery().result == RecoveryMachine.Result.STARTED,
            "COUNTEREXAMPLE: failed disarm permits old ARMED after death");

        j = new FakeJournal(); m = new RecoveryMachine(j); b = m.userConnect().binding;
        j.next = FakeJournal.Fault.AFTER_WRITE;
        check(m.notificationStop(b.session) == RecoveryMachine.Result.UNCERTAIN, "write after commit but ack failed is uncertain");
        check(new RecoveryMachine(j).stickyDelivery().result == RecoveryMachine.Result.BLOCKED, "after-write failure may still persist stop");
        j = new FakeJournal(); j.next = FakeJournal.Fault.READ; m = new RecoveryMachine(j);
        check(m.stickyDelivery().result == RecoveryMachine.Result.UNCERTAIN && !m.healthy(), "unreadable record fails closed");
        j = new FakeJournal(); m = new RecoveryMachine(j); j.next = FakeJournal.Fault.BEFORE_WRITE;
        check(m.userConnect().result == RecoveryMachine.Result.UNCERTAIN, "new session write failure blocks start");
        check(new RecoveryMachine(j).stickyDelivery().result == RecoveryMachine.Result.BLOCKED, "no record after failed initial write");
        j = new FakeJournal(); m = new RecoveryMachine(j); j.next = FakeJournal.Fault.AFTER_WRITE;
        check(m.userConnect().result == RecoveryMachine.Result.UNCERTAIN, "arm acknowledged uncertain after write");
        check(new RecoveryMachine(j).stickyDelivery().result == RecoveryMachine.Result.STARTED,
            "COUNTEREXAMPLE: arm write may persist even when caller saw failure");
    }
    private static void noSystemEventIdentity() {
        FakeJournal j = new FakeJournal(); RecoveryMachine m = new RecoveryMachine(j);
        RecoveryMachine.Binding a = m.userConnect().binding; m.notificationStop(a.session);
        RecoveryMachine.Binding b = m.userConnect().binding;
        RecoveryMachine hypotheticalOldEvent = new RecoveryMachine(j);
        RecoveryMachine hypotheticalCurrentEvent = new RecoveryMachine(j);
        // External history labels do not arrive in stickyDelivery(). Both worlds present the same inputs.
        RecoveryMachine.Start old = hypotheticalOldEvent.stickyDelivery();
        RecoveryMachine.Start current = hypotheticalCurrentEvent.stickyDelivery();
        check(old.result == current.result && old.binding.session.equals(b.session) && current.binding.session.equals(b.session),
            "COUNTEREXAMPLE: an unlabeled old event and new event are indistinguishable");
        // This does not assert that Android delivers the hypothetical old event.
    }
    private static void concurrentStopVersusBind() throws Exception {
        for (int iteration = 0; iteration < 100; iteration++) {
            FakeJournal j = new FakeJournal(); RecoveryMachine m = new RecoveryMachine(j);
            RecoveryMachine.Binding b = m.userConnect().binding;
            CountDownLatch ready = new CountDownLatch(2), go = new CountDownLatch(1);
            AtomicReference<RecoveryMachine.Result> bind = new AtomicReference<>(), stop = new AtomicReference<>();
            AtomicReference<Throwable> error = new AtomicReference<>();
            Thread t1 = new Thread(() -> { try { ready.countDown(); go.await(); bind.set(m.bindResult(b, true)); } catch (Throwable t) { error.compareAndSet(null, t); } });
            Thread t2 = new Thread(() -> { try { ready.countDown(); go.await(); stop.set(m.notificationStop(b.session)); } catch (Throwable t) { error.compareAndSet(null, t); } });
            t1.start(); t2.start(); ready.await(); go.countDown(); t1.join(); t2.join();
            check(error.get() == null && stop.get() == RecoveryMachine.Result.STOPPED, "concurrent stop committed");
            check(bind.get() == RecoveryMachine.Result.ACTIVE || bind.get() == RecoveryMachine.Result.STALE, "bind result serialized");
            check(!m.active() && new RecoveryMachine(j).stickyDelivery().result == RecoveryMachine.Result.BLOCKED, "no reactivation after completed stop");
        }
    }
    private static void deterministicStopVersusBindOrders() {
        FakeJournal j = new FakeJournal(); RecoveryMachine m = new RecoveryMachine(j);
        RecoveryMachine.Binding b = m.userConnect().binding;
        check(m.bindResult(b, true) == RecoveryMachine.Result.ACTIVE, "bind then stop: bind completes");
        check(m.notificationStop(b.session) == RecoveryMachine.Result.STOPPED, "bind then stop: stop commits");
        check(!m.active() && new RecoveryMachine(j).stickyDelivery().result == RecoveryMachine.Result.BLOCKED,
            "bind then stop: no recovery after commit");

        j = new FakeJournal(); m = new RecoveryMachine(j); b = m.userConnect().binding;
        check(m.notificationStop(b.session) == RecoveryMachine.Result.STOPPED, "stop then bind: stop commits");
        check(m.bindResult(b, true) == RecoveryMachine.Result.STALE, "stop then bind: late bind ignored");
        check(!m.active() && new RecoveryMachine(j).stickyDelivery().result == RecoveryMachine.Result.BLOCKED,
            "stop then bind: no recovery after commit");
    }
    public static void main(String[] args) throws Exception {
        ordinaryRecoveryAndNullDelivery(); bindGeneration(); stopsAndOldNotification(); observedRevoke(); failureCases();
        noSystemEventIdentity(); deterministicStopVersusBindOrders(); concurrentStopVersusBind();
        System.out.println("PASS: " + assertions + " assertions; JVM state model with fake journal, not Android lifecycle");
    }
}
