import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

public final class RecoveryModelTest {
    private static int checks;
    private static void check(boolean x, String message) {
        checks++;
        if (!x) throw new AssertionError(message);
    }
    private static long armThenDie(RecoveryModel m) {
        long lease = m.userConnectAndArm();
        m.unexpectedProcessDeath();
        check(!m.isProcessAlive() && !m.isConnected(), "death drops volatile state");
        return lease;
    }
    private static void systemRestart() {
        RecoveryModel m = new RecoveryModel();
        long lease = armThenDie(m);
        check(m.systemRestartDelivery(lease, false, true) == RecoveryModel.Delivery.RECOVERY_STARTED, "restart starts");
        check(m.finishRecovery(lease, true, true) == RecoveryModel.Completion.CONNECTED, "valid recovery");
        check(m.isConnected() && m.starts() == 1 && m.establishes() == 1, "one connection");
    }
    private static void canceledBeforeAndDuringRecovery() {
        for (RecoveryModel.Cancellation why : RecoveryModel.Cancellation.values()) {
            RecoveryModel before = new RecoveryModel();
            long lease = armThenDie(before);
            before.cancel(lease, why);
            check(before.systemRestartDelivery(lease, false, true) == RecoveryModel.Delivery.STALE, why + " preempts delivery");
            check(before.starts() == 0 && before.establishes() == 0, why + " no side effects");
            RecoveryModel during = new RecoveryModel();
            lease = armThenDie(during);
            check(during.systemRestartDelivery(lease, false, true) == RecoveryModel.Delivery.RECOVERY_STARTED, "start before cancel");
            during.cancel(lease, why);
            check(during.finishRecovery(lease, true, true) == RecoveryModel.Completion.STALE, why + " fences finish");
            check(!during.isConnected() && during.establishes() == 0, why + " no establish");
        }
    }
    private static void staleEventsCannotCancelNewConnection() {
        RecoveryModel m = new RecoveryModel();
        long old = armThenDie(m);
        check(m.systemRestartDelivery(old, false, true) == RecoveryModel.Delivery.RECOVERY_STARTED, "old pending");
        long fresh = m.userConnectAndArm();
        m.cancel(old, RecoveryModel.Cancellation.REVOKE);
        check(m.finishRecovery(old, true, true) == RecoveryModel.Completion.STALE, "old completion fenced");
        check(m.systemRestartDelivery(old, false, true) == RecoveryModel.Delivery.STALE, "old delivery fenced");
        check(m.isConnected() && fresh != old, "new connection survives old revoke");
    }
    private static void forbiddenOrFailedRecoveryStops() {
        RecoveryModel m = new RecoveryModel();
        long lease = armThenDie(m);
        check(m.systemRestartDelivery(lease, false, false) == RecoveryModel.Delivery.START_REJECTED, "background start rejected");
        check(m.systemRestartDelivery(lease, false, true) == RecoveryModel.Delivery.STALE, "no retry after rejected start");
        check(m.starts() == 0 && m.establishes() == 0, "rejection has no start");

        m = new RecoveryModel(); lease = armThenDie(m);
        check(m.systemRestartDelivery(lease, true, true) == RecoveryModel.Delivery.USER_STOPPED, "user stop wins");
        check(m.systemRestartDelivery(lease, false, true) == RecoveryModel.Delivery.STALE, "user stop remains effective");

        m = new RecoveryModel(); lease = armThenDie(m);
        m.systemRestartDelivery(lease, false, true);
        check(m.systemRestartDelivery(lease, true, true) == RecoveryModel.Delivery.USER_STOPPED, "user stop wins over duplicate pending start");
        check(m.finishRecovery(lease, true, true) == RecoveryModel.Completion.STALE, "user stop fences queued finish");

        m = new RecoveryModel(); lease = armThenDie(m);
        m.systemRestartDelivery(lease, false, true);
        check(m.finishRecovery(lease, false, true) == RecoveryModel.Completion.OTHER_VPN_OR_REVOKED, "other VPN remains owner");
        check(!m.isConnected() && m.establishes() == 1, "one owner gate, no takeover");
        check(m.systemRestartDelivery(lease, false, true) == RecoveryModel.Delivery.STALE, "no repeated takeover");

        m = new RecoveryModel(); lease = armThenDie(m);
        m.systemRestartDelivery(lease, false, true);
        check(m.finishRecovery(lease, true, false) == RecoveryModel.Completion.FAILED, "establish failure");
        check(m.systemRestartDelivery(lease, false, true) == RecoveryModel.Delivery.STALE, "no unbounded failure loop");
    }
    private static void duplicateDeliveries() throws Exception {
        final RecoveryModel m = new RecoveryModel();
        final long lease = armThenDie(m);
        final int threads = 32;
        final CountDownLatch go = new CountDownLatch(1), done = new CountDownLatch(threads);
        final AtomicReference<Throwable> error = new AtomicReference<Throwable>();
        for (int i = 0; i < threads; i++) {
            new Thread(() -> {
                try { go.await(); m.systemRestartDelivery(lease, false, true); }
                catch (Throwable t) { error.compareAndSet(null, t); }
                finally { done.countDown(); }
            }).start();
        }
        go.countDown(); done.await();
        check(error.get() == null, "all deliveries executed");
        check(m.starts() == 1 && m.isPending(), "concurrent delivery starts once");
        check(m.finishRecovery(lease, true, true) == RecoveryModel.Completion.CONNECTED, "pending recovery finishes");
        check(m.systemRestartDelivery(lease, false, true) == RecoveryModel.Delivery.DUPLICATE, "connected delivery deduplicated");
        check(m.starts() == 1 && m.establishes() == 1, "only one recovery and establish");
    }
    public static void main(String[] args) throws Exception {
        systemRestart(); canceledBeforeAndDuringRecovery(); staleEventsCannotCancelNewConnection();
        forbiddenOrFailedRecoveryStops(); duplicateDeliveries();
        System.out.println("PASS: " + checks + " assertions (pure JVM reference model only)");
    }
}
