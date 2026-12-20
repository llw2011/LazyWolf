package android.os;

/** Synthetic descriptor, with no operating-system file descriptor. */
public final class ParcelFileDescriptor implements java.io.Closeable {
    public boolean detached;
    public boolean closed;
    private final int token;
    private static final java.util.Map<Integer, Integer> actualCloses = new java.util.HashMap<>();
    private static final java.util.Set<Integer> failCloseOnce = new java.util.HashSet<>();
    public ParcelFileDescriptor() { this(73); }
    public ParcelFileDescriptor(int token) { this.token = token; }
    public static ParcelFileDescriptor adoptFd(int token) { return new ParcelFileDescriptor(token); }
    public static int closeCount(int token) { return actualCloses.getOrDefault(token, 0); }
    public static void failNextClose(int token) { failCloseOnce.add(token); }
    public int detachFd() {
        if (detached || closed) throw new IllegalStateException("synthetic descriptor unavailable");
        detached = true;
        return token;
    }
    @Override public void close() throws java.io.IOException {
        if (!closed && !detached && failCloseOnce.remove(token)) throw new java.io.IOException("synthetic close failure");
        if (!closed && !detached) actualCloses.merge(token, 1, Integer::sum);
        closed = true;
    }
}
