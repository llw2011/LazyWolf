package android.os;

import java.util.ArrayDeque;

/** Explicitly drained queue for callbacks posted by the real controller. */
public final class Handler {
    private static final ArrayDeque<Runnable> QUEUE = new ArrayDeque<>();
    public Handler(Looper ignored) { }
    public boolean post(Runnable task) { QUEUE.addLast(task); return true; }
    public static void drain() {
        while (!QUEUE.isEmpty()) QUEUE.removeFirst().run();
    }
    public static boolean empty() { return QUEUE.isEmpty(); }
}
