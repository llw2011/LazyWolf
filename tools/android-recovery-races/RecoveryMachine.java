import java.util.UUID;

/** Executable policy model; no Android, service, persistent storage or network operations. */
final class RecoveryMachine {
    enum Result { STARTED, ACTIVE, STOPPED, STALE, DUPLICATE, BLOCKED, UNCERTAIN }
    enum Status { EMPTY, ARMED, STOPPED }
    static final class Record {
        final Status status; final UUID session;
        Record(Status status, UUID session) { this.status = status; this.session = session; }
    }
    interface Journal {
        Record read() throws Exception;
        void write(Record value) throws Exception;
    }
    static final class Binding {
        final UUID session; final UUID process; final long request; final long generation;
        Binding(UUID s, UUID p, long r, long g) { session = s; process = p; request = r; generation = g; }
    }
    static final class Start {
        final Result result; final Binding binding;
        Start(Result result, Binding binding) { this.result = result; this.binding = binding; }
    }

    private final Journal journal;
    private final UUID process = UUID.randomUUID();
    private Record record;
    private boolean healthy = true;
    private long requestSequence, bindGeneration;
    private Binding current;
    private boolean active;

    RecoveryMachine(Journal journal) {
        this.journal = journal;
        try { record = journal.read(); if (record == null) throw new IllegalStateException(); }
        catch (Exception e) { healthy = false; }
    }

    /** Explicit new user request creates a fresh persistent session. */
    synchronized Start userConnect() {
        if (!healthy) return new Start(Result.UNCERTAIN, null);
        current = null; active = false; requestSequence++;
        Record next = new Record(Status.ARMED, UUID.randomUUID());
        if (!save(next)) return new Start(Result.UNCERTAIN, null);
        return beginBinding();
    }

    /** No session parameter: this deliberately models a null sticky delivery. */
    synchronized Start stickyDelivery() {
        if (!healthy) return new Start(Result.UNCERTAIN, null);
        if (record.status != Status.ARMED || record.session == null) return new Start(Result.BLOCKED, null);
        if (current != null) return new Start(Result.DUPLICATE, null);
        requestSequence++;
        return beginBinding();
    }

    /** Used by the controller to replace a pending binding in the same request. */
    synchronized Start replaceBinding(Binding binding) {
        if (!matches(binding)) return new Start(Result.STALE, null);
        if (active) return new Start(Result.BLOCKED, null);
        return beginBinding();
    }
    private Start beginBinding() {
        current = new Binding(record.session, process, requestSequence, ++bindGeneration);
        active = false;
        return new Start(Result.STARTED, current);
    }

    synchronized Result bindResult(Binding binding, boolean succeeded) {
        if (!healthy) return Result.UNCERTAIN;
        if (!matches(binding)) return Result.STALE;
        if (active) return Result.DUPLICATE;
        if (!succeeded) return stopCurrent();
        active = true;
        return Result.ACTIVE;
    }
    synchronized Result bindingDied(Binding binding) {
        if (!healthy) return Result.UNCERTAIN;
        if (!matches(binding)) return Result.STALE;
        return stopCurrent();
    }
    /** Notification uses durable UUID, even when no binding exists after process death. */
    synchronized Result notificationStop(UUID session) {
        if (!healthy) return Result.UNCERTAIN;
        if (record.status != Status.ARMED || session == null || !session.equals(record.session)) return Result.STALE;
        return stopCurrent();
    }
    /** Represents an observed explicit app stop or revoke; not an Android callback guarantee. */
    synchronized Result observedStop(UUID session) { return notificationStop(session); }

    private Result stopCurrent() {
        current = null; active = false; requestSequence++;
        return save(new Record(Status.STOPPED, record.session)) ? Result.STOPPED : Result.UNCERTAIN;
    }
    private boolean matches(Binding binding) {
        return binding != null && current != null && binding.session.equals(current.session) &&
            binding.process.equals(current.process) && binding.request == current.request &&
            binding.generation == current.generation;
    }
    private boolean save(Record value) {
        try { journal.write(value); record = value; return true; }
        catch (Exception e) { healthy = false; current = null; active = false; return false; }
    }
    synchronized boolean active() { return active; }
    synchronized boolean healthy() { return healthy; }
    synchronized UUID session() { return record == null ? null : record.session; }
}
