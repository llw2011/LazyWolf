import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.AccessDeniedException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

public final class RecoveryGateTest {
    private static int assertions;
    private static Path root;
    private static void ok(boolean value, String name) {
        assertions++;
        if (!value) throw new AssertionError(name);
    }
    private static Path journal(String test) { return root.resolve(test).resolve("lease.dat"); }
    private static RecoveryGate gate(Path path) { return new RecoveryGate(new RecoveryJournal(path)); }
    private static RecoveryGate faulted(Path path, RecoveryJournal.Stage point) {
        return new RecoveryGate(new RecoveryJournal(path, stage -> { if (stage == point) throw new IOException("injected"); }));
    }
    private static void restartAndDisarm() {
        Path p = journal("restart");
        RecoveryGate a = gate(p);
        ok(a.requestRecovery(UUID.randomUUID()) == RecoveryGate.Result.BLOCKED, "missing journal blocks");
        UUID session = a.armFromUser(); ok(session != null, "user arm commits");
        RecoveryGate b = gate(p);
        ok(b.requestRecovery(null) == RecoveryGate.Result.STALE, "null event has no evidence");
        ok(b.requestRecovery(session) == RecoveryGate.Result.START, "rebuild reads real journal");
        ok(b.requestRecovery(session) == RecoveryGate.Result.DUPLICATE, "pending delivery deduplicates");
        ok(b.finishRecovery(session, true, true) == RecoveryGate.Result.CONNECTED, "injected outcome accepted");
        ok(b.requestRecovery(session) == RecoveryGate.Result.DUPLICATE, "connected delivery deduplicates");
        ok(b.disarm(session) == RecoveryGate.Result.STOPPED, "disarm is committed");
        ok(gate(p).requestRecovery(session) == RecoveryGate.Result.BLOCKED, "disarm survives rebuild");
    }
    private static void precedenceAndEpochs() {
        for (String cause : new String[]{"disconnect", "delete", "revoke", "user-stop"}) {
            Path p = journal(cause); RecoveryGate g = gate(p); UUID old = g.armFromUser();
            ok(g.requestRecovery(old) == RecoveryGate.Result.START, cause + " begins");
            ok(g.disarm(old) == RecoveryGate.Result.STOPPED, cause + " committed");
            ok(g.finishRecovery(old, true, true) == RecoveryGate.Result.STALE, cause + " fences late completion");
            ok(gate(p).requestRecovery(old) == RecoveryGate.Result.BLOCKED, cause + " survives process rebuild");
        }
        Path p = journal("epochs"); RecoveryGate g = gate(p); UUID old = g.armFromUser();
        ok(g.disarm(old) == RecoveryGate.Result.STOPPED, "old session stopped");
        UUID fresh = g.armFromUser(); ok(fresh != null && !fresh.equals(old), "fresh unique session");
        ok(g.disarm(old) == RecoveryGate.Result.STALE, "stale revoke cannot stop fresh session");
        ok(g.requestRecovery(old) == RecoveryGate.Result.STALE, "old token cannot recover fresh session");
        ok(g.requestRecovery(fresh) == RecoveryGate.Result.START, "new session still armed");
        ok(g.finishRecovery(old, true, true) == RecoveryGate.Result.STALE, "old completion ignored");
        ok(g.finishRecovery(fresh, true, true) == RecoveryGate.Result.CONNECTED, "new completion wins");
    }
    private static void platformRejections() {
        for (int variant = 0; variant < 2; variant++) {
            Path p = journal("deny" + variant); RecoveryGate g = gate(p); UUID s = g.armFromUser();
            ok(g.requestRecovery(s) == RecoveryGate.Result.START, "request accepted for platform check");
            ok(g.finishRecovery(s, variant != 0, variant != 1) == RecoveryGate.Result.STOPPED, "denial disarms");
            ok(!g.connected() && gate(p).requestRecovery(s) == RecoveryGate.Result.BLOCKED, "denial persists");
        }
    }
    private static void corruption() throws IOException {
        Path p = journal("corruption"); RecoveryGate g = gate(p); UUID s = g.armFromUser();
        byte[] contents = Files.readAllBytes(p); contents[12] ^= 1; Files.write(p, contents);
        RecoveryGate bad = gate(p);
        ok(!bad.healthy(), "checksum corruption detected");
        ok(bad.requestRecovery(s) == RecoveryGate.Result.IO_UNCERTAIN, "corruption blocks restart");
        ok(bad.armFromUser() == null, "corruption not silently overwritten");
        Files.write(p, new byte[513]);
        ok(!gate(p).healthy(), "oversized record blocked");
        Files.write(p, "not a valid record".getBytes(StandardCharsets.US_ASCII));
        ok(!gate(p).healthy(), "truncated record blocked");
    }
    private static void failures() throws IOException {
        for (RecoveryJournal.Stage point : new RecoveryJournal.Stage[] {
                RecoveryJournal.Stage.BEFORE_TEMP_WRITE, RecoveryJournal.Stage.AFTER_TEMP_SYNC,
                RecoveryJournal.Stage.AFTER_RENAME }) {
            Path p = journal("failure-" + point); RecoveryGate first = gate(p); UUID s = first.armFromUser();
            byte[] before = Files.readAllBytes(p);
            RecoveryGate g = faulted(p, point);
            ok(g.disarm(s) == RecoveryGate.Result.IO_UNCERTAIN, point + " must not acknowledge stop");
            ok(!g.healthy() && g.requestRecovery(s) == RecoveryGate.Result.IO_UNCERTAIN, point + " local failure closed");
            RecoveryGate restarted = gate(p);
            if (point == RecoveryJournal.Stage.AFTER_RENAME) {
                ok(restarted.requestRecovery(s) == RecoveryGate.Result.BLOCKED, "rename happened despite missing acknowledgement");
            } else {
                ok(Arrays.equals(before, Files.readAllBytes(p)), "failed pre-rename write leaves old file intact");
                ok(restarted.requestRecovery(s) == RecoveryGate.Result.START,
                    "KNOWN LIMIT: old armed state can survive failed disarm and process death");
            }
        }
        Path p = journal("arm-fails");
        RecoveryGate g = faulted(p, RecoveryJournal.Stage.BEFORE_TEMP_WRITE);
        ok(g.armFromUser() == null && !g.healthy(), "failed arm never acknowledged");
        ok(gate(p).requestRecovery(UUID.randomUUID()) == RecoveryGate.Result.BLOCKED, "no armed record created");
    }
    private static void unreadableJournal() throws IOException {
        Path p = journal("unreadable");
        RecoveryGate initial = gate(p); UUID session = initial.armFromUser();
        byte[] before = Files.readAllBytes(p);
        RecoveryGate denied = new RecoveryGate(new RecoveryJournal(p, stage -> {
            if (stage == RecoveryJournal.Stage.BEFORE_READ) throw new AccessDeniedException(p.toString());
        }));
        ok(!denied.healthy(), "read access error is not an empty journal");
        ok(denied.armFromUser() == null, "unreadable journal cannot be overwritten by arm");
        ok(denied.requestRecovery(session) == RecoveryGate.Result.IO_UNCERTAIN, "unreadable journal blocks recovery");
        ok(Arrays.equals(before, Files.readAllBytes(p)), "unreadable journal contents preserved");
        Path directoryPath = root.resolve("directory-not-record");
        Files.createDirectory(directoryPath);
        RecoveryGate directory = gate(directoryPath);
        ok(!directory.healthy() && directory.armFromUser() == null, "directory is not an empty journal");
    }
    private static void concurrentDuplicatesAndCancellation() throws Exception {
        Path p = journal("concurrent"); RecoveryGate g = gate(p); UUID s = g.armFromUser();
        final int n = 32; CountDownLatch go = new CountDownLatch(1), done = new CountDownLatch(n);
        AtomicInteger starts = new AtomicInteger(); AtomicReference<Throwable> error = new AtomicReference<>();
        for (int i = 0; i < n; i++) new Thread(() -> {
            try { go.await(); if (g.requestRecovery(s) == RecoveryGate.Result.START) starts.incrementAndGet(); }
            catch (Throwable t) { error.compareAndSet(null, t); }
            finally { done.countDown(); }
        }).start();
        go.countDown(); done.await();
        ok(error.get() == null && starts.get() == 1, "32 concurrent duplicate requests start once");
        ok(g.disarm(s) == RecoveryGate.Result.STOPPED, "stop commits after pending start");
        ok(g.finishRecovery(s, true, true) == RecoveryGate.Result.STALE, "late result cannot reconnect");
        ok(gate(p).requestRecovery(s) == RecoveryGate.Result.BLOCKED, "concurrent case remains stopped");
    }
    public static void main(String[] args) throws Exception {
        root = Files.createTempDirectory("lw-gate-prototype-");
        try {
            restartAndDisarm(); precedenceAndEpochs(); platformRejections(); corruption(); failures(); unreadableJournal();
            concurrentDuplicatesAndCancellation();
            System.out.println("PASS: " + assertions + " assertions; real local journal, JVM prototype only");
        } finally {
            try (Stream<Path> paths = Files.walk(root)) {
                paths.sorted(Comparator.reverseOrder()).forEach(path -> {
                    try { Files.deleteIfExists(path); } catch (IOException e) { throw new RuntimeException(e); }
                });
            }
        }
    }
}
