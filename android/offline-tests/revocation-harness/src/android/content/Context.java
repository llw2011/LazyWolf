package android.content;

/** Records service requests without starting anything. */
public class Context {
    public int serviceRequests;
    public Runnable onStart;
    public boolean failStart;
    public final java.util.List<Intent> serviceIntents = new java.util.ArrayList<>();
    public ComponentName startForegroundService(Intent intent) {
        serviceRequests++;
        serviceIntents.add(intent);
        if (onStart != null) onStart.run();
        if (failStart) throw new SecurityException("synthetic start failure");
        return new ComponentName();
    }
}
