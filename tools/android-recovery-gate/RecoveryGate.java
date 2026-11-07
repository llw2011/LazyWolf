import java.io.IOException;
import java.util.UUID;

/** Non-production JVM prototype. One process and one Gate own a journal at a time. */
final class RecoveryGate {
    enum Status { EMPTY, ARMED, DISARMED }
    enum Result { START, CONNECTED, STOPPED, STALE, DUPLICATE, BLOCKED, IO_UNCERTAIN }

    static final class Record {
        final Status status;
        final UUID session;
        final long revision;
        Record(Status status, UUID session, long revision) {
            this.status = status; this.session = session; this.revision = revision;
        }
    }

    private final RecoveryJournal journal;
    private Record record;
    private boolean healthy = true;
    private boolean pending;
    private boolean connected;

    RecoveryGate(RecoveryJournal journal) {
        this.journal = journal;
        try { record = journal.read(); }
        catch (IOException | RuntimeException e) { healthy = false; }
    }

    synchronized UUID armFromUser() {
        if (!healthy) return null;
        long next;
        try { next = Math.addExact(record.revision, 1); }
        catch (ArithmeticException e) { healthy = false; return null; }
        Record armed = new Record(Status.ARMED, UUID.randomUUID(), next);
        if (!commit(armed)) return null;
        pending = false;
        connected = false;
        return armed.session;
    }

    /** Caller must establish the evidence for eventSession; Android sticky null has none. */
    synchronized Result requestRecovery(UUID eventSession) {
        if (!healthy) return Result.IO_UNCERTAIN;
        if (record.status != Status.ARMED) return Result.BLOCKED;
        if (eventSession == null || !eventSession.equals(record.session)) return Result.STALE;
        if (pending || connected) return Result.DUPLICATE;
        pending = true;
        return Result.START;
    }

    /** Injected results only: no Android VPN or foreground service operations are performed. */
    synchronized Result finishRecovery(UUID session, boolean platformOwner, boolean startAllowed) {
        if (!healthy) return Result.IO_UNCERTAIN;
        if (record.status != Status.ARMED || session == null || !session.equals(record.session) || !pending)
            return Result.STALE;
        if (!platformOwner || !startAllowed) return disarm(session);
        pending = false;
        connected = true;
        return Result.CONNECTED;
    }

    /** Disconnect, deletion, revoke and observed user stop share this operation. */
    synchronized Result disarm(UUID session) {
        if (!healthy) return Result.IO_UNCERTAIN;
        if (record.status != Status.ARMED || session == null || !session.equals(record.session)) return Result.STALE;
        // Invalidate callbacks before attempting I/O; completion is acknowledged only on commit.
        pending = false;
        connected = false;
        if (!commit(new Record(Status.DISARMED, session, record.revision))) return Result.IO_UNCERTAIN;
        return Result.STOPPED;
    }

    private boolean commit(Record next) {
        try { journal.write(next); record = next; return true; }
        catch (IOException | RuntimeException e) { healthy = false; pending = false; connected = false; return false; }
    }

    synchronized boolean healthy() { return healthy; }
    synchronized boolean connected() { return connected; }
}
