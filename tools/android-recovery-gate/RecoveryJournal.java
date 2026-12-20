import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.UUID;

/** Single-writer, app-private, unencrypted and non-secret record, on a local filesystem. */
final class RecoveryJournal {
    enum Stage { BEFORE_READ, BEFORE_TEMP_WRITE, AFTER_TEMP_SYNC, AFTER_RENAME }
    interface Faults { void at(Stage stage) throws IOException; }
    private final Path path;
    private final Faults faults;
    RecoveryJournal(Path path) { this(path, stage -> {}); }
    RecoveryJournal(Path path, Faults faults) { this.path = path; this.faults = faults; }

    RecoveryGate.Record read() throws IOException {
        // exists() returns false for both missing and inaccessible files.
        // Only an explicit missing-path error is an empty journal.
        faults.at(Stage.BEFORE_READ);
        final InputStream opened;
        try { opened = Files.newInputStream(path); }
        catch (NoSuchFileException missing) {
            return new RecoveryGate.Record(RecoveryGate.Status.EMPTY, null, 0);
        }
        byte[] raw;
        try (InputStream input = opened) {
            byte[] bounded = new byte[513];
            int used = 0;
            while (used < bounded.length) {
                int count = input.read(bounded, used, bounded.length - used);
                if (count == -1) break;
                if (count == 0) throw new IOException("journal read made no progress");
                used += count;
            }
            if (used > 512) throw new IOException("record too large");
            raw = java.util.Arrays.copyOf(bounded, used);
        }
        String text = new String(raw, StandardCharsets.US_ASCII);
        String[] fields = text.split("\\n", -1);
        if (fields.length != 6 || !fields[0].equals("LWRECOVERY1") || !fields[5].isEmpty())
            throw new IOException("invalid record format");
        String body = fields[0] + "\n" + fields[1] + "\n" + fields[2] + "\n" + fields[3] + "\n";
        if (!fields[4].equals(hex(hash(body.getBytes(StandardCharsets.US_ASCII)))))
            throw new IOException("record checksum mismatch");
        try {
            RecoveryGate.Status status = RecoveryGate.Status.valueOf(fields[1]);
            UUID session = UUID.fromString(fields[2]);
            long revision = Long.parseLong(fields[3]);
            if ((status != RecoveryGate.Status.ARMED && status != RecoveryGate.Status.DISARMED) || revision <= 0
                    || !session.toString().equals(fields[2]) || !Long.toString(revision).equals(fields[3]))
                throw new IOException("invalid record values");
            return new RecoveryGate.Record(status, session, revision);
        } catch (IllegalArgumentException e) { throw new IOException("invalid record values", e); }
    }

    void write(RecoveryGate.Record record) throws IOException {
        String body = "LWRECOVERY1\n" + record.status + "\n" + record.session + "\n" + record.revision + "\n";
        byte[] encoded = (body + hex(hash(body.getBytes(StandardCharsets.US_ASCII))) + "\n").getBytes(StandardCharsets.US_ASCII);
        Path parent = path.toAbsolutePath().getParent();
        Files.createDirectories(parent);
        Path temporary = parent.resolve(path.getFileName().toString() + "." + UUID.randomUUID() + ".tmp");
        try {
            faults.at(Stage.BEFORE_TEMP_WRITE);
            try (FileChannel out = FileChannel.open(temporary, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(encoded);
                while (buffer.hasRemaining()) out.write(buffer);
                out.force(true);
            }
            faults.at(Stage.AFTER_TEMP_SYNC);
            try { Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
            catch (AtomicMoveNotSupportedException e) { throw new IOException("atomic rename unsupported", e); }
            faults.at(Stage.AFTER_RENAME);
        } finally { Files.deleteIfExists(temporary); }
    }

    private static byte[] hash(byte[] bytes) throws IOException {
        try { return MessageDigest.getInstance("SHA-256").digest(bytes); }
        catch (NoSuchAlgorithmException e) { throw new IOException(e); }
    }
    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) result.append(String.format("%02x", b & 0xff));
        return result.toString();
    }
}
