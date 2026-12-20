package local.lazywolf.client;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;
import kotlin.Unit;

/** Run the actual app coordinator with deterministic main, disk and network queues. */
public final class DeviceAccessCheck {
    private static final class Queue extends ArrayDeque<Runnable> implements Executor {
        public void execute(Runnable task) { add(task); }
        void step() { remove().run(); }
    }
    private final Queue main = new Queue(), network = new Queue(), disk = new Queue();
    private final List<Boolean> gate = new ArrayList<>();
    private final List<String> writes = new ArrayList<>();
    private Boolean valid = true;
    private boolean writable = true;
    private int reads;
    private final DeviceAccessCoordinator access = new DeviceAccessCoordinator(main, network, disk, json -> {
        ++reads;
        if (valid == null) throw new IllegalStateException("unreachable");
        return valid ? "snapshot" : null;
    }, (json, denied) -> {
        writes.add(json + " " + denied);
        return writable;
    }, denied -> {
        gate.add(denied);
        return Unit.INSTANCE;
    }, () -> snapshot -> Unit.INSTANCE);

    private static void check(boolean value) {
        if (!value) throw new AssertionError("Unexpected device access state");
    }
    private void reply(Boolean answer) {
        valid = answer;
        network.step();
        main.step();
    }
    private void store() { disk.step(); main.step(); }

    private void routine() {
        access.check(false);
        check(network.isEmpty());
        access.bind("a", false, false);
        access.check(false);
        access.check(false);
        check(network.size() == 1 && access.getState().getChecking());
        reply(true);
        check(!access.getState().getDenied() && !access.getState().getChecking());
        access.check(false);
        reply(null);
        check(access.getState().getUnavailable() && !access.getState().getDenied());
        check(reads == 2 && gate.isEmpty() && writes.isEmpty() && network.isEmpty());
    }

    private void revokeAndRestore() {
        access.bind("a", false, false);
        access.check(false);
        network.step(); // The successful HTTP reply is already on its way.
        access.check(true);
        access.check(true);
        main.step();
        check(access.getState().getChecking() && network.size() == 1);
        access.check(true);
        reply(false);
        check(access.getState().getDenied() && gate.equals(List.of(true)) && network.isEmpty());
        store();
        check(writes.equals(List.of("a true")));
        access.bind("a", false, false); // Old claim metadata must not unlock it.
        access.check(false);
        reply(null);
        check(access.getState().getDenied() && gate.size() == 1 && disk.isEmpty());
        access.check(false);
        reply(true);
        check(access.getState().getDenied());
        store();
        check(!access.getState().getDenied() && gate.equals(List.of(true, false)));
        check(writes.equals(List.of("a true", "a false")));
    }

    private void replaced() {
        access.bind("old", false, false);
        access.check(true);
        valid = false;
        network.step();
        access.bind("old", false, true);
        access.check(false);
        check(network.isEmpty());
        access.bind(null, false, false);
        access.bind("new", false, false);
        main.step();
        check(gate.isEmpty() && disk.isEmpty() && !access.getState().getDenied());
        access.check(false);
        access.bind("next", false, false);
        network.step();
        check(reads == 1 && main.isEmpty());
    }

    private void coldStart() {
        access.bind("a", true, false);
        check(access.getState().getDenied());
        access.check(false);
        reply(null);
        check(access.getState().getDenied() && access.getState().getUnavailable());
        writable = false;
        access.check(false);
        reply(true);
        store();
        check(access.getState().getDenied() && gate.equals(List.of(true)));
        writable = true;
        access.check(false);
        reply(true);
        store();
        check(!access.getState().getDenied() && gate.equals(List.of(true, false)));
    }

    private void directRefusalWins() {
        access.bind("device", false, false);
        access.check(false, () -> { throw new AssertionError("Late connect after refusal"); });
        network.step();
        access.refused();
        main.step();
        check(access.getState().getDenied() && gate.equals(List.of(true)));
        store();
        check(network.isEmpty() && writes.equals(List.of("device true")));
        access.bind("edited-device", false, false);
        check(access.getState().getDenied());
    }

    private void cancelAndReconnect() {
        access.bind("device", false, false);
        access.check(false, () -> { throw new AssertionError("Connected after leaving"); });
        access.cancelConnect();
        reply(true);
        access.check(false);
        access.catalogReceived();
        reply(null);
        check(!access.getState().getUnavailable());
        access.check(false);
        reply(null);
        check(access.getState().getUnavailable());
        access.catalogReceived();
        check(!access.getState().getUnavailable());
        access.check(false, () -> { throw new AssertionError("Connected during deletion"); });
        access.bind("device", false, true);
        network.step();
        check(main.isEmpty());
    }

    public static void main(String[] args) {
        new DeviceAccessCheck().directRefusalWins();
        new DeviceAccessCheck().cancelAndReconnect();
        new DeviceAccessCheck().routine();
        new DeviceAccessCheck().revokeAndRestore();
        new DeviceAccessCheck().replaced();
        new DeviceAccessCheck().coldStart();
        System.out.println("Device access checks passed");
    }
}
